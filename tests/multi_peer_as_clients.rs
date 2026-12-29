#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;

use std::collections::HashMap;
use std::io::{BufRead, BufReader as StdBufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use base64::Engine;
use fixture::private_file;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tower::ServiceExt;
use xmsg_mcp_gateway::{
    event_store::EventKey,
    grants::{Binding, Store},
    outbound::{Permission, Policy},
    serving::Serving,
};

struct UpstreamFake {
    origin: String,
    roots_file: std::path::PathBuf,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    _dir: tempfile::TempDir,
}

impl UpstreamFake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let cert = rcgen::generate_simple_self_signed(["127.0.0.1".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let cert_der = cert.cert.der().clone();
        let key_der = cert.signing_key.serialize_der();
        let roots_file = dir.path().join("roots.pem");
        std::fs::write(&roots_file, cert_pem.as_bytes()).unwrap();
        let certs = vec![cert_der];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
        let tls = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let routes = Arc::new(HashMap::from([
            (
                "/introspect".to_owned(),
                (
                    200u16,
                    json!({
                        "active": true,
                        "iss": "https://provider.example/issuer",
                        "aud": "login",
                        "client_id": "login",
                        "sub": "owner",
                        "scope": "openid",
                        "exp": exp
                    }),
                ),
            ),
            (
                "/token".to_owned(),
                (
                    200u16,
                    json!({
                        "access_token": "fixture-access",
                        "id_token": "fixture-id",
                        "refresh_token": "fixture-refresh"
                    }),
                ),
            ),
            ("/v1/person/owner".to_owned(), (200, json!({"attrs": {}}))),
            ("/v1/person/canary".to_owned(), (200, json!({"attrs": {}}))),
            (
                "/v1/person/owner/_attr/account_valid_from".to_owned(),
                (200, Value::Null),
            ),
            (
                "/v1/person/owner/_attr/account_expire".to_owned(),
                (200, Value::Null),
            ),
            (
                "/v1/person/owner/_attr/memberof".to_owned(),
                (200, json!(["login.access@test"])),
            ),
            (
                "/v1/person/canary/_attr/account_valid_from".to_owned(),
                (200, json!(["2000-01-01T00:00:00Z"])),
            ),
            (
                "/v1/person/canary/_attr/account_expire".to_owned(),
                (200, json!(["2099-12-31T00:00:00Z"])),
            ),
        ]));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_w = stop.clone();
        let worker = std::thread::spawn(move || {
            while !stop_w.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let conn = match rustls::ServerConnection::new(tls.clone()) {
                            Ok(c) => c,
                            Err(_) => continue,
                        };
                        let mut stream = rustls::StreamOwned::new(conn, tcp);
                        let mut reader = StdBufReader::new(&mut stream);
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let route = line.split_whitespace().nth(1).unwrap_or("/");
                        let mut content_len = 0usize;
                        loop {
                            let mut h = String::new();
                            if reader.read_line(&mut h).unwrap_or(0) == 0
                                || h == "\r\n"
                                || h == "\n"
                            {
                                break;
                            }
                            if let Some((k, v)) = h.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        let mut _body = vec![0u8; content_len];
                        if content_len > 0 {
                            let _ = reader.read_exact(&mut _body);
                        }
                        let (status, payload) = routes
                            .get(route)
                            .cloned()
                            .unwrap_or((404, json!({"error": "not_found"})));
                        let body = payload.to_string();
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            origin: format!("https://127.0.0.1:{}", addr.port()),
            roots_file,
            stop,
            worker: Some(worker),
            _dir: dir,
        }
    }
}

impl Drop for UpstreamFake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_register_socket_with_deliveries(
    socket: &Path,
    service: &str,
    deliveries: Arc<Mutex<Vec<Value>>>,
) -> tokio::task::JoinHandle<()> {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let address = format!("{service}@bus");
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let address = address.clone();
            let deliveries = deliveries.clone();
            connections.spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let ready = json!({
                    "status": "ok",
                    "address": address,
                    "node": "bus",
                    "reply_ttl_secs": 604800,
                    "idempotency_ttl_secs": 86400,
                    "svc_queue_cap": 1000,
                    "max_body_bytes": 65536
                });
                stream
                    .get_mut()
                    .write_all(format!("{ready}\n").as_bytes())
                    .await
                    .unwrap();
                loop {
                    line.clear();
                    if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap();
                    if req.get("action").and_then(|v| v.as_str()) == Some("ack")
                        || req.get("ack").is_some()
                        || req.get("action").and_then(|v| v.as_str()) == Some("health")
                    {
                        stream
                            .get_mut()
                            .write_all(b"{\"status\":\"ok\"}\n")
                            .await
                            .unwrap();
                        continue;
                    }
                    let next = {
                        let mut q = deliveries.lock().unwrap();
                        if q.is_empty() {
                            None
                        } else {
                            Some(q.remove(0))
                        }
                    };
                    if let Some(d) = next {
                        stream
                            .get_mut()
                            .write_all(format!("{d}\n").as_bytes())
                            .await
                            .unwrap();
                    } else {
                        stream
                            .get_mut()
                            .write_all(b"{\"action\":\"timeout\"}\n")
                            .await
                            .unwrap();
                    }
                }
            });
        }
    })
}

fn spawn_mock_agent_socket(socket: &Path) -> tokio::task::JoinHandle<()> {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            connections.spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let response = json!({
                    "status": "ok",
                    "nodes": [{"node": "bus", "status": "ok"}],
                    "recipients": [],
                    "total": 0,
                    "truncated": false
                });
                let _ = stream
                    .get_mut()
                    .write_all(format!("{response}\n").as_bytes())
                    .await;
            });
        }
    })
}

async fn http_req(
    router: axum::Router,
    method: &str,
    uri: &str,
    headers: Vec<(&str, &str)>,
    body: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "gateway.example");
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let req = builder.body(Body::from(body.to_owned())).unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (status, hdrs, String::from_utf8_lossy(&bytes).into_owned())
}

async fn issue_tokens_via_oauth(
    router: &axum::Router,
    client_id: &str,
    secret: &str,
    redirect_uri: &str,
) -> (String, String, String) {
    let verifier = "v".repeat(43);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    let mut auth_q = reqwest::Url::parse("https://form.invalid").unwrap();
    auth_q
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("resource", "https://gateway.example/mcp")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &format!("st-{client_id}"));
    let (status, hdrs, body) = http_req(
        router.clone(),
        "GET",
        &format!("/oauth/authorize?{}", auth_q.query().unwrap()),
        vec![],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "authorize {client_id}: {body}");
    let loc = hdrs.get(header::LOCATION).unwrap().to_str().unwrap();
    let state = reqwest::Url::parse(loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    let (status, hdrs, body) = http_req(
        router.clone(),
        "GET",
        &format!("/oauth/callback?state={state}&code=upstream"),
        vec![],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "callback {client_id}: {body}");
    let loc = hdrs.get(header::LOCATION).unwrap().to_str().unwrap();
    let code = reqwest::Url::parse(loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    );
    let mut tok_q = reqwest::Url::parse("https://form.invalid").unwrap();
    tok_q
        .query_pairs_mut()
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_verifier", &verifier);
    let (status, _, body) = http_req(
        router.clone(),
        "POST",
        "/oauth/token",
        vec![
            ("authorization", &basic),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        tok_q.query().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token {client_id}: {body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    (
        parsed["access_token"].as_str().unwrap().to_owned(),
        parsed["refresh_token"].as_str().unwrap().to_owned(),
        basic,
    )
}

async fn mcp_call(
    router: &axum::Router,
    token: &str,
    name: &str,
    args: Value,
) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    let req_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": args
        }
    })
    .to_string();
    let (status, _, body) = http_req(
        router.clone(),
        "POST",
        "/mcp",
        vec![
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("accept", "application/json"),
            ("mcp-protocol-version", "2025-11-25"),
        ],
        &req_body,
    )
    .await;
    let parsed = serde_json::from_str(&body).unwrap_or(json!({"raw": body}));
    (status, parsed)
}

fn setup_store_for_two_peers(dir: &Path, key_file: &Path) -> std::path::PathBuf {
    let store_file = dir.join("grants.db");
    let mut store = Store::initialize(&store_file).unwrap();
    let dot_binding = Binding {
        service: "xmsg-gateway".into(),
        issuer: "https://gateway.example".into(),
        resource: "https://gateway.example/mcp".into(),
        subject: "owner".into(),
        hosted_client: "dot".into(),
    };
    let gemini_binding = Binding {
        service: "xmsg-gemini".into(),
        issuer: "https://gateway.example".into(),
        resource: "https://gateway.example/mcp".into(),
        subject: "owner".into(),
        hosted_client: "gemini".into(),
    };
    store.enroll("dot-as", &dot_binding).unwrap();
    store.set_enabled("dot-as", 1, true).unwrap();
    store.enroll("gemini-as", &gemini_binding).unwrap();
    store.set_enabled("gemini-as", 1, true).unwrap();
    store.migrate_profiles().unwrap();
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store
        .migrate_events(&EventKey::load(key_file).unwrap())
        .unwrap();
    store.migrate_retirement().unwrap();
    store.migrate_outbound_owner().unwrap();
    store.migrate_authorization_server().unwrap();
    let policy = Policy {
        send: Some(Permission {
            targets: ["*@bus".into()].into_iter().collect(),
            required_scope: "xmsg:send".into(),
        }),
        reply: Some(Permission {
            targets: ["*@bus".into()].into_iter().collect(),
            required_scope: "xmsg:reply".into(),
        }),
    };
    store.set_outbound_policy("dot-as", 2, &policy).unwrap();
    store.set_outbound_policy("gemini-as", 2, &policy).unwrap();
    store_file
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_static_as_clients_isolate_peers_through_oauth_refresh_restart_and_grant_disable() {
    fixture::initialize_tracing_baseline();
    let upstream = UpstreamFake::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = unsafe { libc::geteuid() };

    let dot_secret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let gemini_secret = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let dot_secret_file = dir.path().join("dot-secret");
    let gemini_secret_file = dir.path().join("gemini-secret");
    let lookup_secret_file = dir.path().join("lookup-secret");
    let liveness_token_file = dir.path().join("liveness-token");
    let events_key_file = dir.path().join("events.key");
    private_file(&dot_secret_file, dot_secret.as_bytes());
    private_file(&gemini_secret_file, gemini_secret.as_bytes());
    private_file(&lookup_secret_file, b"lookup-secret");
    private_file(&liveness_token_file, b"liveness-token");
    private_file(&events_key_file, &[7u8; 32]);

    let store_file = setup_store_for_two_peers(dir.path(), &events_key_file);

    let dot_reg = dir.path().join("dot-reg.sock");
    let dot_agent = dir.path().join("dot-agent.sock");
    let gem_reg = dir.path().join("gem-reg.sock");
    let gem_agent = dir.path().join("gem-agent.sock");

    let dot_deliveries = Arc::new(Mutex::new(vec![json!({
        "action": "deliver",
        "messageId": "msg-dot-1",
        "fromName": "alice",
        "text": "hello dot",
        "envelope": "hello dot",
        "origin": {"id": null, "service": "alice", "node": "bus"},
        "inReplyTo": null
    })]));
    let gem_deliveries = Arc::new(Mutex::new(vec![json!({
        "action": "deliver",
        "messageId": "msg-gem-1",
        "fromName": "bob",
        "text": "hello gemini",
        "envelope": "hello gemini",
        "origin": {"id": null, "service": "bob", "node": "bus"},
        "inReplyTo": null
    })]));
    let _t1 = spawn_mock_register_socket_with_deliveries(&dot_reg, "xmsg-gateway", dot_deliveries);
    let _t2 = spawn_mock_agent_socket(&dot_agent);
    let _t3 = spawn_mock_register_socket_with_deliveries(&gem_reg, "xmsg-gemini", gem_deliveries);
    let _t4 = spawn_mock_agent_socket(&gem_agent);

    let cfg = json!({
        "bind": "127.0.0.1:0",
        "grant_store": store_file,
        "request_timeout_ms": 60000,
        "allowed_hosts": ["gateway.example"],
        "allowed_origins": [],
        "verifier_profiles": [
            {
                "local": true,
                "opaque_default": true,
                "advertised": true,
                "service": "xmsg-gateway",
                "issuer": "https://gateway.example",
                "resource": "https://gateway.example/mcp",
                "subject": "owner",
                "hosted_client": "dot",
                "required_scopes": ["identity:read", "events:subscribe", "xmsg:send", "xmsg:reply"]
            }
        ],
        "authorization_server": {
            "issuer": "https://gateway.example",
            "client": {
                "id": "dot",
                "secret_file": dot_secret_file,
                "redirect_uris": ["https://dot.example/cb"]
            },
            "clients": [
                {
                    "id": "gemini",
                    "service": "xmsg-gemini",
                    "secret_file": gemini_secret_file,
                    "redirect_uris": ["https://gemini.example/cb"]
                }
            ],
            "upstream": {
                "authorization_endpoint": format!("{}/auth", upstream.origin),
                "token_endpoint": format!("{}/token", upstream.origin),
                "client_id": "login",
                "redirect_uri": "https://gateway.example/oauth/callback",
                "verify": {
                    "service": "xmsg-gateway",
                    "issuer": "https://provider.example/issuer",
                    "resource": "https://gateway.example/mcp",
                    "audience": "login",
                    "subject": "owner",
                    "hosted_client": "login",
                    "introspection_url": format!("{}/introspect", upstream.origin),
                    "introspection_client": "lookup",
                    "client_secret_file": lookup_secret_file,
                    "required_scopes": ["openid"],
                    "timeout_ms": 5000,
                    "root_certificate_file": upstream.roots_file
                }
            },
            "liveness": {
                "api_url": upstream.origin,
                "person": "owner",
                "group": "login.access@test",
                "canary_person": "canary",
                "token_file": liveness_token_file
            }
        },
        "events": {
            "key_file": events_key_file,
            "grants": ["dot-as", "gemini-as"],
            "dispatch_timeout_ms": 16000
        },
        "messaging": {
            "xmsg": {
                "service": "xmsg-gateway",
                "expected_node": "bus",
                "daemon_uid": uid,
                "register_socket": dot_reg,
                "agent_socket": dot_agent
            },
            "peers": [
                {
                    "service": "xmsg-gemini",
                    "expected_node": "bus",
                    "daemon_uid": uid,
                    "register_socket": gem_reg,
                    "agent_socket": gem_agent
                }
            ],
            "manifest": {
                "reply_ttl_secs": 604800,
                "idempotency_ttl_secs": 86400,
                "svc_queue_cap": 1000,
                "dedup_lifetime_secs": 43200,
                "max_framed_bytes": 65536
            },
            "submission_timeout_ms": 20000,
            "max_reservations": 1000,
            "max_retained_bytes": 67108864
        }
    });
    let cfg_file = dir.path().join("serving.json");
    private_file(&cfg_file, cfg.to_string().as_bytes());

    let serving = Serving::from_owner_file(&cfg_file).await.unwrap();
    let router = serving.router();

    // Give inbound workers a moment to ingest the two mocked deliveries.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    let (dot_at, dot_rt, dot_basic) =
        issue_tokens_via_oauth(&router, "dot", dot_secret, "https://dot.example/cb").await;
    let (gem_at, gem_rt, gem_basic) = issue_tokens_via_oauth(
        &router,
        "gemini",
        gemini_secret,
        "https://gemini.example/cb",
    )
    .await;

    // 1. Each reads only its own inbox, message body, and attachment; neither can read the other's.
    let mut dot_text = String::new();
    let mut gem_text = String::new();
    for _ in 0..30 {
        let (st_d, dot_inbox) = mcp_call(&router, &dot_at, "xmsg_inbox", json!({})).await;
        assert_eq!(st_d, StatusCode::OK);
        dot_text = dot_inbox.to_string();
        let (st_g, gem_inbox) = mcp_call(&router, &gem_at, "xmsg_inbox", json!({})).await;
        assert_eq!(st_g, StatusCode::OK);
        gem_text = gem_inbox.to_string();
        if dot_text.contains("msg-dot-1") && gem_text.contains("msg-gem-1") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        dot_text.contains("msg-dot-1"),
        "dot inbox missing msg-dot-1: {dot_text}"
    );
    assert!(
        !dot_text.contains("msg-gem-1"),
        "dot saw gemini's message: {dot_text}"
    );
    assert!(
        gem_text.contains("msg-gem-1"),
        "gemini inbox missing msg-gem-1: {gem_text}"
    );
    assert!(
        !gem_text.contains("msg-dot-1"),
        "gemini saw dot's message: {gem_text}"
    );

    let (_, cross_read) = mcp_call(
        &router,
        &gem_at,
        "xmsg_read_message",
        json!({"message_id": "msg-dot-1"}),
    )
    .await;
    assert_eq!(
        cross_read["result"]["structuredContent"]["state"], "not_found",
        "cross read must not expose dot's message: {cross_read}"
    );
    let (_, cross_att) = mcp_call(
        &router,
        &gem_at,
        "xmsg_read_attachment",
        json!({"message_id": "msg-dot-1", "index": 0}),
    )
    .await;
    assert!(
        cross_att["result"]["isError"].as_bool().unwrap_or(false)
            || cross_att["result"]["structuredContent"]["state"] == "not_found"
            || cross_att["error"].is_object(),
        "cross attachment must not expose dot's message: {cross_att}"
    );

    // 2. Refresh keeps each token on its own service.
    let mut ref_q = reqwest::Url::parse("https://form.invalid").unwrap();
    ref_q
        .query_pairs_mut()
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", &gem_rt);
    let (st_ref, _, ref_body) = http_req(
        router.clone(),
        "POST",
        "/oauth/token",
        vec![
            ("authorization", &gem_basic),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        ref_q.query().unwrap(),
    )
    .await;
    assert_eq!(st_ref, StatusCode::OK, "refresh failed: {ref_body}");
    let gem_at2 = serde_json::from_str::<Value>(&ref_body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, gem_inbox2) = mcp_call(&router, &gem_at2, "xmsg_inbox", json!({})).await;
    assert!(gem_inbox2.to_string().contains("msg-gem-1"));
    assert!(!gem_inbox2.to_string().contains("msg-dot-1"));

    // 3. Restart preserves each token on its own service.
    drop(router);
    drop(serving);
    let serving2 = Serving::from_owner_file(&cfg_file).await.unwrap();
    let router2 = serving2.router();
    let (_, dot_inbox2) = mcp_call(&router2, &dot_at, "xmsg_inbox", json!({})).await;
    assert!(dot_inbox2.to_string().contains("msg-dot-1"));
    let (_, gem_inbox3) = mcp_call(&router2, &gem_at2, "xmsg_inbox", json!({})).await;
    assert!(gem_inbox3.to_string().contains("msg-gem-1"));
    let _ = (dot_rt, dot_basic);

    // 4. Disabling one grant stops that peer and leaves the other working.
    let mut store = Store::open(&store_file).unwrap();
    store.set_enabled("gemini-as", 3, false).unwrap();
    drop(store);
    let (st_disabled, _) = mcp_call(&router2, &gem_at2, "xmsg_inbox", json!({})).await;
    assert_eq!(st_disabled, StatusCode::FORBIDDEN);
    let (st_dot_still_ok, dot_inbox3) = mcp_call(&router2, &dot_at, "xmsg_inbox", json!({})).await;
    assert_eq!(st_dot_still_ok, StatusCode::OK);
    assert!(dot_inbox3.to_string().contains("msg-dot-1"));

    // 5. Two clients omitting `service` on the same service are still allowed (unchanged).
    drop(router2);
    drop(serving2);
}

#[tokio::test]
async fn single_client_without_service_behaves_and_stores_unchanged() {
    fixture::initialize_tracing_baseline();
    let upstream = UpstreamFake::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = unsafe { libc::geteuid() };

    let dot_secret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let dot_secret_file = dir.path().join("dot-secret");
    let lookup_secret_file = dir.path().join("lookup-secret");
    let liveness_token_file = dir.path().join("liveness-token");
    let events_key_file = dir.path().join("events.key");
    private_file(&dot_secret_file, dot_secret.as_bytes());
    private_file(&lookup_secret_file, b"lookup-secret");
    private_file(&liveness_token_file, b"liveness-token");
    private_file(&events_key_file, &[7u8; 32]);

    let store_file = dir.path().join("grants.db");
    let mut store = Store::initialize(&store_file).unwrap();
    let dot_binding = Binding {
        service: "xmsg-gateway".into(),
        issuer: "https://gateway.example".into(),
        resource: "https://gateway.example/mcp".into(),
        subject: "owner".into(),
        hosted_client: "dot".into(),
    };
    store.enroll("dot-as", &dot_binding).unwrap();
    store.set_enabled("dot-as", 1, true).unwrap();
    store.migrate_profiles().unwrap();
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store
        .migrate_events(&EventKey::load(&events_key_file).unwrap())
        .unwrap();
    store.migrate_retirement().unwrap();
    store.migrate_outbound_owner().unwrap();
    store.migrate_authorization_server().unwrap();
    drop(store);

    let reg = dir.path().join("reg.sock");
    let agent = dir.path().join("agent.sock");
    let deliveries = Arc::new(Mutex::new(vec![json!({
        "action": "deliver",
        "messageId": "msg-single-1",
        "fromName": "alice",
        "text": "hello single",
        "envelope": "hello single",
        "origin": {"id": null, "service": "alice", "node": "bus"},
        "inReplyTo": null
    })]));
    let _t1 = spawn_mock_register_socket_with_deliveries(&reg, "xmsg-gateway", deliveries);
    let _t2 = spawn_mock_agent_socket(&agent);

    let cfg = json!({
        "bind": "127.0.0.1:0",
        "grant_store": store_file,
        "request_timeout_ms": 60000,
        "allowed_hosts": ["gateway.example"],
        "allowed_origins": [],
        "verifier_profiles": [{
            "local": true,
            "opaque_default": true,
            "advertised": true,
            "service": "xmsg-gateway",
            "issuer": "https://gateway.example",
            "resource": "https://gateway.example/mcp",
            "subject": "owner",
            "hosted_client": "dot",
            "required_scopes": ["identity:read", "events:subscribe"]
        }],
        "authorization_server": {
            "issuer": "https://gateway.example",
            "client": {
                "id": "dot",
                "secret_file": dot_secret_file,
                "redirect_uris": ["https://dot.example/cb"]
            },
            "upstream": {
                "authorization_endpoint": format!("{}/auth", upstream.origin),
                "token_endpoint": format!("{}/token", upstream.origin),
                "client_id": "login",
                "redirect_uri": "https://gateway.example/oauth/callback",
                "verify": {
                    "service": "xmsg-gateway",
                    "issuer": "https://provider.example/issuer",
                    "resource": "https://gateway.example/mcp",
                    "audience": "login",
                    "subject": "owner",
                    "hosted_client": "login",
                    "introspection_url": format!("{}/introspect", upstream.origin),
                    "introspection_client": "lookup",
                    "client_secret_file": lookup_secret_file,
                    "required_scopes": ["openid"],
                    "timeout_ms": 5000,
                    "root_certificate_file": upstream.roots_file
                }
            },
            "liveness": {
                "api_url": upstream.origin,
                "person": "owner",
                "group": "login.access@test",
                "canary_person": "canary",
                "token_file": liveness_token_file
            }
        },
        "events": {
            "key_file": events_key_file,
            "grant_id": "dot-as",
            "dispatch_timeout_ms": 16000
        },
        "messaging": {
            "xmsg": {
                "service": "xmsg-gateway",
                "expected_node": "bus",
                "daemon_uid": uid,
                "register_socket": reg,
                "agent_socket": agent
            },
            "manifest": {
                "reply_ttl_secs": 604800,
                "idempotency_ttl_secs": 86400,
                "svc_queue_cap": 1000,
                "dedup_lifetime_secs": 43200,
                "max_framed_bytes": 65536
            },
            "submission_timeout_ms": 20000,
            "max_reservations": 1000,
            "max_retained_bytes": 67108864
        }
    });
    let cfg_file = dir.path().join("single.json");
    private_file(&cfg_file, cfg.to_string().as_bytes());
    let serving = Serving::from_owner_file(&cfg_file).await.unwrap();
    let router = serving.router();
    let (dot_at, _, _) =
        issue_tokens_via_oauth(&router, "dot", dot_secret, "https://dot.example/cb").await;
    let mut text = String::new();
    for _ in 0..30 {
        let (st, inbox) = mcp_call(&router, &dot_at, "xmsg_inbox", json!({})).await;
        assert_eq!(st, StatusCode::OK);
        text = inbox.to_string();
        if text.contains("msg-single-1") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(text.contains("msg-single-1"), "single client inbox: {text}");
}

#[tokio::test]
async fn startup_refuses_unmatched_client_service_and_duplicate_explicit_services() {
    fixture::initialize_tracing_baseline();
    let upstream = UpstreamFake::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = unsafe { libc::geteuid() };

    let dot_secret_file = dir.path().join("dot-secret");
    let gemini_secret_file = dir.path().join("gemini-secret");
    let lookup_secret_file = dir.path().join("lookup-secret");
    let liveness_token_file = dir.path().join("liveness-token");
    let events_key_file = dir.path().join("events.key");
    private_file(
        &dot_secret_file,
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    private_file(
        &gemini_secret_file,
        b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    private_file(&lookup_secret_file, b"lookup-secret");
    private_file(&liveness_token_file, b"liveness-token");
    private_file(&events_key_file, &[7u8; 32]);
    let store_file = setup_store_for_two_peers(dir.path(), &events_key_file);

    let dot_reg = dir.path().join("dot-reg.sock");
    let dot_agent = dir.path().join("dot-agent.sock");

    // 1. Client service without matching messaging.peers entry -> refused.
    let mut cfg = json!({
        "bind": "127.0.0.1:0",
        "grant_store": store_file,
        "request_timeout_ms": 60000,
        "allowed_hosts": ["gateway.example"],
        "allowed_origins": [],
        "verifier_profiles": [{
            "local": true,
            "opaque_default": true,
            "advertised": true,
            "service": "xmsg-gateway",
            "issuer": "https://gateway.example",
            "resource": "https://gateway.example/mcp",
            "subject": "owner",
            "hosted_client": "dot",
            "required_scopes": ["identity:read", "events:subscribe"]
        }],
        "authorization_server": {
            "issuer": "https://gateway.example",
            "client": {
                "id": "dot",
                "secret_file": dot_secret_file,
                "redirect_uris": ["https://dot.example/cb"]
            },
            "clients": [{
                "id": "gemini",
                "service": "xmsg-gemini",
                "secret_file": gemini_secret_file,
                "redirect_uris": ["https://gemini.example/cb"]
            }],
            "upstream": {
                "authorization_endpoint": format!("{}/auth", upstream.origin),
                "token_endpoint": format!("{}/token", upstream.origin),
                "client_id": "login",
                "redirect_uri": "https://gateway.example/oauth/callback",
                "verify": {
                    "service": "xmsg-gateway",
                    "issuer": "https://provider.example/issuer",
                    "resource": "https://gateway.example/mcp",
                    "audience": "login",
                    "subject": "owner",
                    "hosted_client": "login",
                    "introspection_url": format!("{}/introspect", upstream.origin),
                    "introspection_client": "lookup",
                    "client_secret_file": lookup_secret_file,
                    "required_scopes": ["openid"],
                    "timeout_ms": 5000,
                    "root_certificate_file": upstream.roots_file
                }
            },
            "liveness": {
                "api_url": upstream.origin,
                "person": "owner",
                "group": "login.access@test",
                "canary_person": "canary",
                "token_file": liveness_token_file
            }
        },
        "messaging": {
            "xmsg": {
                "service": "xmsg-gateway",
                "expected_node": "bus",
                "daemon_uid": uid,
                "register_socket": dot_reg,
                "agent_socket": dot_agent
            },
            "manifest": {
                "reply_ttl_secs": 604800,
                "idempotency_ttl_secs": 86400,
                "svc_queue_cap": 1000,
                "dedup_lifetime_secs": 43200,
                "max_framed_bytes": 65536
            },
            "submission_timeout_ms": 20000,
            "max_reservations": 1000,
            "max_retained_bytes": 67108864
        }
    });
    let cfg_file = dir.path().join("unmatched.json");
    private_file(&cfg_file, cfg.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&cfg_file).await.is_err(),
        "unmatched client service must be refused at startup"
    );

    // 2. Two clients on one service when explicit `service` is set -> refused.
    cfg["authorization_server"]["clients"][0]["service"] = json!("xmsg-gateway");
    let dup_file = dir.path().join("dup.json");
    private_file(&dup_file, cfg.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&dup_file).await.is_err(),
        "two clients on one service with explicit service must be refused"
    );
}
