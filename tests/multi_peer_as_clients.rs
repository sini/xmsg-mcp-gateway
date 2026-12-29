#[allow(dead_code)]
#[path = "common/event_callback.rs"]
mod event_callback;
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
    auth::{Verifier, VerifierConfig},
    event_store::EventKey,
    events::{Events, Subscribe, EVENT_NAME},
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
                "/introspect-dot".to_owned(),
                (
                    200u16,
                    json!({
                        "active": true,
                        "iss": "https://gateway.example",
                        "aud": "login-dot",
                        "client_id": "dot",
                        "sub": "owner",
                        "scope": "identity:read events:subscribe",
                        "exp": exp
                    }),
                ),
            ),
            (
                "/introspect-gem".to_owned(),
                (
                    200u16,
                    json!({
                        "active": true,
                        "iss": "https://gateway.example",
                        "aud": "login-gem",
                        "client_id": "gemini",
                        "sub": "owner",
                        "scope": "identity:read events:subscribe",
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
                    "max_body_bytes": 65536,
                    "max_attachment_bytes": 65536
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
                    "id": "mock-sent-1",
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
    store.migrate_attachments().unwrap();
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

    let dot_deliveries = Arc::new(Mutex::new(vec![
        json!({
            "action": "deliver",
            "messageId": "msg-dot-1",
            "fromName": "alice",
            "text": "hello dot",
            "envelope": "hello dot",
            "origin": {"id": null, "service": "alice", "node": "bus"},
            "inReplyTo": null
        }),
        json!({
            "action": "deliver",
            "messageId": "msg-dot-2",
            "fromName": "alice",
            "text": "reply to dot",
            "envelope": "reply to dot",
            "origin": {"id": null, "service": "alice", "node": "bus"},
            "inReplyTo": "msg-dot-1"
        }),
    ]));
    let gem_deliveries = Arc::new(Mutex::new(vec![
        json!({
            "action": "deliver",
            "messageId": "msg-gem-1",
            "fromName": "bob",
            "text": "hello gemini",
            "envelope": "hello gemini",
            "origin": {"id": null, "service": "bob", "node": "bus"},
            "inReplyTo": null
        }),
        json!({
            "action": "deliver",
            "messageId": "msg-gem-2",
            "fromName": "bob",
            "text": "reply to gemini",
            "envelope": "reply to gemini",
            "origin": {"id": null, "service": "bob", "node": "bus"},
            "inReplyTo": "msg-gem-1"
        }),
    ]));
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

    // 1. Each reads only its own inbox, replies, message body, attachment, and cursors; both directions refused.
    let mut dot_text = String::new();
    let mut gem_text = String::new();
    for _ in 0..30 {
        let (st_d, dot_inbox) = mcp_call(&router, &dot_at, "xmsg_inbox", json!({})).await;
        assert_eq!(st_d, StatusCode::OK);
        dot_text = dot_inbox.to_string();
        let (st_g, gem_inbox) = mcp_call(&router, &gem_at, "xmsg_inbox", json!({})).await;
        assert_eq!(st_g, StatusCode::OK);
        gem_text = gem_inbox.to_string();
        if dot_text.contains("msg-dot-1")
            && dot_text.contains("msg-dot-2")
            && gem_text.contains("msg-gem-1")
            && gem_text.contains("msg-gem-2")
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        dot_text.contains("msg-dot-1") && dot_text.contains("msg-dot-2"),
        "dot inbox missing own messages/replies: {dot_text}"
    );
    assert!(
        !dot_text.contains("msg-gem-1") && !dot_text.contains("msg-gem-2"),
        "dot saw gemini's message: {dot_text}"
    );
    assert!(
        gem_text.contains("msg-gem-1") && gem_text.contains("msg-gem-2"),
        "gemini inbox missing own messages/replies: {gem_text}"
    );
    assert!(
        !gem_text.contains("msg-dot-1") && !gem_text.contains("msg-dot-2"),
        "gemini saw dot's message: {gem_text}"
    );

    // Cursors from one peer are refused for the other peer.
    let (_, dot_page) = mcp_call(&router, &dot_at, "xmsg_inbox", json!({"limit": 1})).await;
    let dot_cursor = dot_page["result"]["structuredContent"]["next"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, gem_page) = mcp_call(&router, &gem_at, "xmsg_inbox", json!({"limit": 1})).await;
    let gem_cursor = gem_page["result"]["structuredContent"]["next"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, dot_bad_cursor) =
        mcp_call(&router, &dot_at, "xmsg_inbox", json!({"after": gem_cursor})).await;
    assert_eq!(
        dot_bad_cursor["error"]["code"], -32602,
        "dot using gemini cursor must be refused: {dot_bad_cursor}"
    );
    let (_, gem_bad_cursor) =
        mcp_call(&router, &gem_at, "xmsg_inbox", json!({"after": dot_cursor})).await;
    assert_eq!(
        gem_bad_cursor["error"]["code"], -32602,
        "gemini using dot cursor must be refused: {gem_bad_cursor}"
    );

    // Bidirectional read_message and read_attachment (exact refusal state=not_found).
    for (label, token, other_id) in [
        ("gemini reading dot msg", &gem_at, "msg-dot-1"),
        ("gemini reading dot reply", &gem_at, "msg-dot-2"),
        ("dot reading gemini msg", &dot_at, "msg-gem-1"),
        ("dot reading gemini reply", &dot_at, "msg-gem-2"),
    ] {
        let (_, cross_read) = mcp_call(
            &router,
            token,
            "xmsg_read_message",
            json!({"message_id": other_id}),
        )
        .await;
        assert_eq!(
            cross_read["result"]["structuredContent"]["state"], "not_found",
            "{label}: {cross_read}"
        );
        let (_, cross_att) = mcp_call(
            &router,
            token,
            "xmsg_read_attachment",
            json!({"message_id": other_id, "index": 0}),
        )
        .await;
        assert_eq!(
            cross_att["result"]["isError"],
            json!(false),
            "{label} attachment error flag: {cross_att}"
        );
        assert_eq!(
            cross_att["result"]["structuredContent"]["state"], "not_found",
            "{label} attachment exact refusal: {cross_att}"
        );
    }

    // Bidirectional xmsg_reply and xmsg_message_status isolation.
    let (st_dr, dot_reply_res) = mcp_call(
        &router,
        &dot_at,
        "xmsg_reply",
        json!({"message_id": "msg-dot-1", "text": "ack dot", "request_id": "req-dot-reply-1"}),
    )
    .await;
    assert_eq!(st_dr, StatusCode::OK, "dot reply failed: {dot_reply_res}");
    assert_ne!(
        dot_reply_res["result"]["isError"],
        json!(true),
        "{dot_reply_res}"
    );

    let (st_gr, gem_reply_res) = mcp_call(
        &router,
        &gem_at,
        "xmsg_reply",
        json!({"message_id": "msg-gem-1", "text": "ack gem", "request_id": "req-gem-reply-1"}),
    )
    .await;
    assert_eq!(
        st_gr,
        StatusCode::OK,
        "gemini reply failed: {gem_reply_res}"
    );
    assert_ne!(
        gem_reply_res["result"]["isError"],
        json!(true),
        "{gem_reply_res}"
    );

    let (st_dot_cross_reply, dot_cross_reply) = mcp_call(
        &router,
        &dot_at,
        "xmsg_reply",
        json!({"message_id": "msg-gem-1", "text": "cross", "request_id": "req-dot-cross"}),
    )
    .await;
    assert_eq!(
        st_dot_cross_reply,
        StatusCode::FORBIDDEN,
        "dot replying to gemini msg must be refused: {dot_cross_reply}"
    );
    let (st_gem_cross_reply, gem_cross_reply) = mcp_call(
        &router,
        &gem_at,
        "xmsg_reply",
        json!({"message_id": "msg-dot-1", "text": "cross", "request_id": "req-gem-cross"}),
    )
    .await;
    assert_eq!(
        st_gem_cross_reply,
        StatusCode::FORBIDDEN,
        "gemini replying to dot msg must be refused: {gem_cross_reply}"
    );

    let (_, dot_cross_status) = mcp_call(
        &router,
        &dot_at,
        "xmsg_message_status",
        json!({"request_id": "req-gem-reply-1"}),
    )
    .await;
    assert_eq!(
        dot_cross_status["result"]["structuredContent"]["state"], "not_found",
        "dot reading gemini reply status must be refused: {dot_cross_status}"
    );
    let (_, gem_cross_status) = mcp_call(
        &router,
        &gem_at,
        "xmsg_message_status",
        json!({"request_id": "req-dot-reply-1"}),
    )
    .await;
    assert_eq!(
        gem_cross_status["result"]["structuredContent"]["state"], "not_found",
        "gemini reading dot reply status must be refused: {gem_cross_status}"
    );

    // 1b. Events: two clients subscribed, each gets only its own subscription and cannot touch the other's.
    let cb_secret_dot = format!(
        "whsec_{}",
        base64::engine::general_purpose::STANDARD.encode([11u8; 32])
    );
    let cb_secret_gem = format!(
        "whsec_{}",
        base64::engine::general_purpose::STANDARD.encode([22u8; 32])
    );
    let cb_dot = event_callback::CallbackFixture::new(&cb_secret_dot);
    let cb_gem = event_callback::CallbackFixture::new(&cb_secret_gem);
    let ev_key = EventKey::load(&events_key_file).unwrap();
    let dot_ev_verifier = Verifier::from_config(VerifierConfig {
        service: "xmsg-gateway".into(),
        issuer: "https://gateway.example".into(),
        resource: "https://gateway.example/mcp".into(),
        audience: Some("login-dot".into()),
        subject: "owner".into(),
        hosted_client: "dot".into(),
        introspection_url: format!("{}/introspect-dot", upstream.origin),
        introspection_client: "lookup".into(),
        client_secret_file: lookup_secret_file.clone(),
        required_scopes: vec!["identity:read".into(), "events:subscribe".into()],
        timeout_ms: 5000,
        root_certificate_file: Some(upstream.roots_file.clone()),
        provider_addresses: Vec::new(),
    })
    .unwrap();
    let gem_ev_verifier = Verifier::from_config(VerifierConfig {
        service: "xmsg-gemini".into(),
        issuer: "https://gateway.example".into(),
        resource: "https://gateway.example/mcp".into(),
        audience: Some("login-gem".into()),
        subject: "owner".into(),
        hosted_client: "gemini".into(),
        introspection_url: format!("{}/introspect-gem", upstream.origin),
        introspection_client: "lookup".into(),
        client_secret_file: lookup_secret_file.clone(),
        required_scopes: vec!["identity:read".into(), "events:subscribe".into()],
        timeout_ms: 5000,
        root_certificate_file: Some(upstream.roots_file.clone()),
        provider_addresses: Vec::new(),
    })
    .unwrap();
    let dot_ev_id = dot_ev_verifier.verify("fixture-dot").await.unwrap();
    let gem_ev_id = gem_ev_verifier.verify("fixture-gem").await.unwrap();
    let dot_events = Events::with_transport(
        store_file.clone(),
        ev_key.clone(),
        Arc::new(dot_ev_verifier),
        "dot-as".into(),
        cb_dot.transport.clone(),
    );
    let gem_events = Events::with_transport(
        store_file.clone(),
        ev_key,
        Arc::new(gem_ev_verifier),
        "gemini-as".into(),
        cb_gem.transport.clone(),
    );
    let dot_sub_req: Subscribe = serde_json::from_value(json!({
        "name": EVENT_NAME,
        "arguments": {},
        "delivery": {"mode": "webhook", "url": cb_dot.url, "secret": cb_secret_dot},
        "cursor": null
    }))
    .unwrap();
    let gem_sub_req: Subscribe = serde_json::from_value(json!({
        "name": EVENT_NAME,
        "arguments": {},
        "delivery": {"mode": "webhook", "url": cb_gem.url, "secret": cb_secret_gem},
        "cursor": null
    }))
    .unwrap();
    let dot_sub = dot_events
        .subscribe(
            &dot_ev_id,
            "fixture-dot",
            "bus",
            "xmsg-gateway@bus",
            dot_sub_req,
        )
        .await
        .unwrap();
    let gem_sub = gem_events
        .subscribe(
            &gem_ev_id,
            "fixture-gem",
            "bus",
            "xmsg-gemini@bus",
            gem_sub_req,
        )
        .await
        .unwrap();
    assert_ne!(dot_sub["id"], gem_sub["id"]);
    // Cross-cursor subscribe is rejected.
    let dot_with_gem_cursor: Subscribe = serde_json::from_value(json!({
        "name": EVENT_NAME,
        "arguments": {},
        "delivery": {"mode": "webhook", "url": cb_dot.url, "secret": cb_secret_dot},
        "cursor": gem_sub["cursor"]
    }))
    .unwrap();
    assert!(
        dot_events
            .subscribe(
                &dot_ev_id,
                "fixture-dot",
                "bus",
                "xmsg-gateway@bus",
                dot_with_gem_cursor
            )
            .await
            .is_err(),
        "dot must not accept gemini's event cursor"
    );
    // Subscription state/delivery with server-issued tokens is covered in
    // src/authorization_server/tests.rs::two_clients_events_subscribe_renew_and_deliver_with_server_tokens.
    // Default-scope client still sees Events in initialize capabilities and 200 OK on events/list.
    let (st_init, _, init_body) = http_req(
        router.clone(),
        "POST",
        "/mcp",
        vec![
            ("authorization", &format!("Bearer {dot_at}")),
            ("content-type", "application/json"),
            ("accept", "application/json"),
            ("mcp-protocol-version", "2025-11-25"),
        ],
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}).to_string(),
    )
    .await;
    assert_eq!(st_init, StatusCode::OK);
    let init_json: Value = serde_json::from_str(&init_body).unwrap();
    assert!(
        init_json["result"]["capabilities"]["tools"].is_object()
            && init_json["result"]["capabilities"]["events"].is_object(),
        "default-scope client must advertise events capability: {init_json}"
    );
    let (st_ev_list, _, _) = http_req(
        router.clone(),
        "POST",
        "/mcp",
        vec![
            ("authorization", &format!("Bearer {dot_at}")),
            ("content-type", "application/json"),
            ("accept", "application/json"),
            ("mcp-protocol-version", "2025-11-25"),
        ],
        &json!({"jsonrpc":"2.0","id":2,"method":"events/list","params":{}}).to_string(),
    )
    .await;
    assert_eq!(st_ev_list, StatusCode::OK);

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

    // 3. Restart preserves each token on its own service, and dot's refresh token works after restart.
    drop(router);
    drop(serving);
    let serving2 = Serving::from_owner_file(&cfg_file).await.unwrap();
    let router2 = serving2.router();
    let (_, dot_inbox2) = mcp_call(&router2, &dot_at, "xmsg_inbox", json!({})).await;
    assert!(dot_inbox2.to_string().contains("msg-dot-1"));
    let (_, gem_inbox3) = mcp_call(&router2, &gem_at2, "xmsg_inbox", json!({})).await;
    assert!(gem_inbox3.to_string().contains("msg-gem-1"));

    let mut dot_ref_q = reqwest::Url::parse("https://form.invalid").unwrap();
    dot_ref_q
        .query_pairs_mut()
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", &dot_rt);
    let (st_dot_ref, _, dot_ref_body) = http_req(
        router2.clone(),
        "POST",
        "/oauth/token",
        vec![
            ("authorization", &dot_basic),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        dot_ref_q.query().unwrap(),
    )
    .await;
    assert_eq!(
        st_dot_ref,
        StatusCode::OK,
        "dot refresh after restart failed: {dot_ref_body}"
    );
    let dot_at2 = serde_json::from_str::<Value>(&dot_ref_body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, dot_inbox_ref) = mcp_call(&router2, &dot_at2, "xmsg_inbox", json!({})).await;
    assert!(dot_inbox_ref.to_string().contains("msg-dot-1"));
    assert!(!dot_inbox_ref.to_string().contains("msg-gem-1"));

    // 4. Disabling one grant while it has a buffered event stops that event from being delivered
    // while the other peer's buffered event and MCP calls continue unaffected.
    let now_buf = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    {
        let conn = rusqlite::Connection::open(&store_file).unwrap();
        for (ev_id, up_id, grant_id, mailbox, fp) in [
            (
                "evt-dot-buf",
                "up-dot-buf",
                "dot-as",
                "xmsg-gateway@bus",
                "fp-dot-buf",
            ),
            (
                "evt-gem-buf",
                "up-gem-buf",
                "gemini-as",
                "xmsg-gemini@bus",
                "fp-gem-buf",
            ),
        ] {
            conn.execute(
                "INSERT INTO custody_items(
                    bus, upstream_id, event_id, grant_id, grant_revision,
                    mailbox, owner, origin, text, envelope, in_reply_to,
                    fingerprint, received_at, expires_at, held
                ) VALUES('bus', ?1, ?2, ?3, 3, ?4, 'owner', '{\"id\":null,\"service\":\"sender\",\"node\":\"bus\"}', 'buffered text', NULL, NULL, ?5, ?6, ?7, 1)",
                rusqlite::params![up_id, ev_id, grant_id, mailbox, fp, now_buf, now_buf + 3600],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO custody_outbox(event_id, state, attempts, next_attempt) VALUES(?1, 'pending', 0, 0)",
                [ev_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO event_occurrences(event_id) VALUES(?1)",
                [ev_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO event_authorizations(event_id, acceptance_class, dispatch_revision) VALUES(?1, 'current', 3)",
                [ev_id],
            )
            .unwrap();
        }
    }
    let mut store = Store::open(&store_file).unwrap();
    store.set_enabled("gemini-as", 3, false).unwrap();
    drop(store);

    let mut dot_attempted = false;
    let mut gem_held = false;
    let mut last_dot = (String::new(), 0i64, Option::<String>::None);
    for _ in 0..60 {
        let conn = rusqlite::Connection::open(&store_file).unwrap();
        let (dot_state, dot_attempts, dot_err): (String, i64, Option<String>) = conn
            .query_row(
                "SELECT o.state, o.attempts, o.last_error
                 FROM custody_outbox o
                 JOIN custody_items c ON c.event_id = o.event_id
                 WHERE c.grant_id = 'dot-as' AND c.upstream_id = 'msg-dot-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        last_dot = (dot_state.clone(), dot_attempts, dot_err.clone());
        let (gem_state, gem_attempts): (String, i64) = conn
            .query_row(
                "SELECT state, attempts FROM custody_outbox WHERE event_id='evt-gem-buf'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        dot_attempted = dot_state != "held"
            && (dot_attempts > 0 || dot_err.is_some() || dot_state != "pending");
        gem_held = gem_state == "held" && gem_attempts == 0;
        if dot_attempted && gem_held {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        gem_held,
        "disabled gemini buffered event must move to held with 0 attempts"
    );
    assert!(
        dot_attempted,
        "live dot event worker must still process dot's buffered event: {last_dot:?}"
    );

    let (st_disabled, _) = mcp_call(&router2, &gem_at2, "xmsg_inbox", json!({})).await;
    assert_eq!(st_disabled, StatusCode::FORBIDDEN);
    let (st_dot_still_ok, dot_inbox3) = mcp_call(&router2, &dot_at2, "xmsg_inbox", json!({})).await;
    assert_eq!(st_dot_still_ok, StatusCode::OK);
    assert!(
        dot_inbox3.to_string().contains("msg-dot-1"),
        "dot_inbox3 missing msg-dot-1: {dot_inbox3}"
    );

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
    store.migrate_attachments().unwrap();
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
    let gem_reg = dir.path().join("gem-reg.sock");
    let gem_agent = dir.path().join("gem-agent.sock");
    let _t1 = spawn_mock_register_socket_with_deliveries(
        &dot_reg,
        "xmsg-gateway",
        Arc::new(Mutex::new(Vec::new())),
    );
    let _t2 = spawn_mock_agent_socket(&dot_agent);
    let _t3 = spawn_mock_register_socket_with_deliveries(
        &gem_reg,
        "xmsg-gemini",
        Arc::new(Mutex::new(Vec::new())),
    );
    let _t4 = spawn_mock_agent_socket(&gem_agent);

    // 0. Valid control starts cleanly with open sockets and matching store.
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
            "peers": [{
                "service": "xmsg-gemini",
                "expected_node": "bus",
                "daemon_uid": uid,
                "register_socket": gem_reg,
                "agent_socket": gem_agent
            }],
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
    let valid_file = dir.path().join("valid.json");
    private_file(&valid_file, cfg.to_string().as_bytes());
    let valid_serving = Serving::from_owner_file(&valid_file)
        .await
        .expect("valid control must start");
    drop(valid_serving);

    // 1. Primary client's service mismatch (with matching store & peers so only the primary check refuses) -> refused.
    let primary_store_file = dir.path().join("primary-grants.db");
    let mut primary_store = Store::initialize(&primary_store_file).unwrap();
    primary_store.migrate_profiles().unwrap();
    let primary_gem_binding = Binding {
        service: "xmsg-gemini".into(),
        issuer: "https://gateway.example".into(),
        resource: "https://gateway.example/mcp".into(),
        subject: "owner".into(),
        hosted_client: "dot".into(),
    };
    primary_store
        .enroll("dot-as", &primary_gem_binding)
        .unwrap();
    primary_store.set_enabled("dot-as", 1, true).unwrap();
    primary_store.migrate_custody().unwrap();
    primary_store.migrate_outbound().unwrap();
    primary_store
        .migrate_events(&EventKey::load(&events_key_file).unwrap())
        .unwrap();
    primary_store.migrate_retirement().unwrap();
    primary_store.migrate_outbound_owner().unwrap();
    primary_store.migrate_authorization_server().unwrap();
    primary_store.migrate_attachments().unwrap();
    drop(primary_store);

    let mut primary_mismatch = cfg.clone();
    primary_mismatch["grant_store"] = json!(primary_store_file);
    primary_mismatch["authorization_server"]["client"]["service"] = json!("xmsg-gemini");
    primary_mismatch["authorization_server"]
        .as_object_mut()
        .unwrap()
        .remove("clients");
    let primary_file = dir.path().join("primary-mismatch.json");
    private_file(&primary_file, primary_mismatch.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&primary_file).await.is_err(),
        "primary client service mismatch must be refused at startup"
    );

    // 2. Client service without matching messaging.peers entry -> refused.
    let mut unmatched = cfg.clone();
    unmatched["messaging"]
        .as_object_mut()
        .unwrap()
        .remove("peers");
    let unmatched_file = dir.path().join("unmatched.json");
    private_file(&unmatched_file, unmatched.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&unmatched_file).await.is_err(),
        "unmatched client service must be refused at startup"
    );

    // 3. Two clients on one service when explicit `service` is set, with a matching store -> refused.
    let dup_store_file = dir.path().join("dup-grants.db");
    let mut dup_store = Store::initialize(&dup_store_file).unwrap();
    dup_store.migrate_profiles().unwrap();
    for (grant_id, hosted_client) in [("dot-as", "dot"), ("gemini-as", "gemini")] {
        let binding = Binding {
            service: "xmsg-gateway".into(),
            issuer: "https://gateway.example".into(),
            resource: "https://gateway.example/mcp".into(),
            subject: "owner".into(),
            hosted_client: hosted_client.into(),
        };
        dup_store.enroll(grant_id, &binding).unwrap();
        dup_store.set_enabled(grant_id, 1, true).unwrap();
    }
    dup_store.migrate_custody().unwrap();
    dup_store.migrate_outbound().unwrap();
    dup_store
        .migrate_events(&EventKey::load(&events_key_file).unwrap())
        .unwrap();
    dup_store.migrate_retirement().unwrap();
    dup_store.migrate_outbound_owner().unwrap();
    dup_store.migrate_authorization_server().unwrap();
    dup_store.migrate_attachments().unwrap();
    drop(dup_store);

    cfg["grant_store"] = json!(dup_store_file);
    cfg["authorization_server"]["clients"][0]["service"] = json!("xmsg-gateway");
    cfg["messaging"].as_object_mut().unwrap().remove("peers");
    let dup_file = dir.path().join("dup.json");
    private_file(&dup_file, cfg.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&dup_file).await.is_err(),
        "two clients on one service with explicit service must be refused"
    );

    // 4. With messaging.peers present, a client whose implicit service matches nothing -> refused.
    let implicit_store_file = dir.path().join("implicit-grants.db");
    let mut implicit_store = Store::initialize(&implicit_store_file).unwrap();
    implicit_store.migrate_profiles().unwrap();
    let implicit_binding = Binding {
        service: "xmsg-gateway".into(),
        issuer: "https://gateway.example".into(),
        resource: "https://gateway.example/mcp".into(),
        subject: "owner".into(),
        hosted_client: "dot".into(),
    };
    implicit_store.enroll("dot-as", &implicit_binding).unwrap();
    implicit_store.set_enabled("dot-as", 1, true).unwrap();
    implicit_store.migrate_custody().unwrap();
    implicit_store.migrate_outbound().unwrap();
    implicit_store
        .migrate_events(&EventKey::load(&events_key_file).unwrap())
        .unwrap();
    implicit_store.migrate_retirement().unwrap();
    implicit_store.migrate_outbound_owner().unwrap();
    implicit_store.migrate_authorization_server().unwrap();
    implicit_store.migrate_attachments().unwrap();
    drop(implicit_store);

    let other_reg = dir.path().join("other-reg.sock");
    let other_agent = dir.path().join("other-agent.sock");
    let _t5 = spawn_mock_register_socket_with_deliveries(
        &other_reg,
        "xmsg-other",
        Arc::new(Mutex::new(Vec::new())),
    );
    let _t6 = spawn_mock_agent_socket(&other_agent);
    let mut implicit_unmatched: Value =
        serde_json::from_slice(&std::fs::read(&valid_file).unwrap()).unwrap();
    implicit_unmatched["grant_store"] = json!(implicit_store_file);
    implicit_unmatched["authorization_server"]
        .as_object_mut()
        .unwrap()
        .remove("clients");
    implicit_unmatched["messaging"]["xmsg"]["service"] = json!("xmsg-other");
    implicit_unmatched["messaging"]["xmsg"]["register_socket"] = json!(other_reg);
    implicit_unmatched["messaging"]["xmsg"]["agent_socket"] = json!(other_agent);
    let implicit_file = dir.path().join("implicit-unmatched.json");
    private_file(&implicit_file, implicit_unmatched.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&implicit_file).await.is_err(),
        "with peers present, client whose implicit service matches nothing must be refused"
    );

    // 5. Two implicit clients (both omitting `service`) refused with no peers, with peers, and with Events.
    let mut two_implicit = cfg.clone();
    two_implicit["authorization_server"]["clients"][0]
        .as_object_mut()
        .unwrap()
        .remove("service");
    let two_implicit_no_peers_file = dir.path().join("two-implicit-no-peers.json");
    private_file(
        &two_implicit_no_peers_file,
        two_implicit.to_string().as_bytes(),
    );
    assert!(
        Serving::from_owner_file(&two_implicit_no_peers_file)
            .await
            .is_err(),
        "two implicit clients without peers must be refused"
    );

    let mut two_implicit_with_peers = two_implicit.clone();
    two_implicit_with_peers["messaging"]["peers"] = json!([{
        "service": "xmsg-gemini",
        "expected_node": "bus",
        "daemon_uid": uid,
        "register_socket": gem_reg,
        "agent_socket": gem_agent
    }]);
    let two_implicit_peers_file = dir.path().join("two-implicit-peers.json");
    private_file(
        &two_implicit_peers_file,
        two_implicit_with_peers.to_string().as_bytes(),
    );
    assert!(
        Serving::from_owner_file(&two_implicit_peers_file)
            .await
            .is_err(),
        "two implicit clients with peers must be refused"
    );

    let mut two_implicit_with_events = two_implicit;
    two_implicit_with_events["events"] = json!({
        "key_file": events_key_file,
        "grants": ["dot-as", "gemini-as"],
        "dispatch_timeout_ms": 16000
    });
    let two_implicit_events_file = dir.path().join("two-implicit-events.json");
    private_file(
        &two_implicit_events_file,
        two_implicit_with_events.to_string().as_bytes(),
    );
    assert!(
        Serving::from_owner_file(&two_implicit_events_file)
            .await
            .is_err(),
        "two implicit clients with Events must be refused"
    );

    // 6. One client with an explicit service that matches no session -> refused.
    let mut single_explicit_unmatched = cfg.clone();
    single_explicit_unmatched["grant_store"] = json!(primary_store_file);
    single_explicit_unmatched["verifier_profiles"][0]["service"] = json!("xmsg-gemini");
    single_explicit_unmatched["authorization_server"]["upstream"]["verify"]["service"] =
        json!("xmsg-gemini");
    single_explicit_unmatched["authorization_server"]["client"]["service"] = json!("xmsg-gemini");
    single_explicit_unmatched["authorization_server"]
        .as_object_mut()
        .unwrap()
        .remove("clients");
    single_explicit_unmatched["messaging"]
        .as_object_mut()
        .unwrap()
        .remove("peers");
    let single_explicit_file = dir.path().join("single-explicit-unmatched.json");
    private_file(
        &single_explicit_file,
        single_explicit_unmatched.to_string().as_bytes(),
    );
    assert!(
        Serving::from_owner_file(&single_explicit_file)
            .await
            .is_err(),
        "one client with an explicit service matching no session must be refused"
    );
}

#[tokio::test]
async fn per_client_scopes_limit_tools_independently_of_server_scopes() {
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
    let _t1 = spawn_mock_register_socket_with_deliveries(
        &dot_reg,
        "xmsg-gateway",
        Arc::new(Mutex::new(Vec::new())),
    );
    let _t2 = spawn_mock_agent_socket(&dot_agent);
    let gem_deliveries = Arc::new(Mutex::new(vec![json!({
        "action": "deliver",
        "messageId": "msg-gem-1",
        "fromName": "bob",
        "text": "hello gemini",
        "envelope": "hello gemini",
        "origin": {"id": null, "service": "bob", "node": "bus"},
        "inReplyTo": null
    })]));
    let _t3 = spawn_mock_register_socket_with_deliveries(&gem_reg, "xmsg-gemini", gem_deliveries);
    let _t4 = spawn_mock_agent_socket(&gem_agent);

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
            "required_scopes": ["identity:read", "events:subscribe", "xmsg:send", "xmsg:reply"]
        }],
        "authorization_server": {
            "issuer": "https://gateway.example",
            "client": {
                "id": "dot",
                "secret_file": dot_secret_file,
                "redirect_uris": ["https://dot.example/cb"],
                "scopes": ["xmsg:send"]
            },
            "clients": [{
                "id": "gemini",
                "service": "xmsg-gemini",
                "secret_file": gemini_secret_file,
                "redirect_uris": ["https://gemini.example/cb"],
                "scopes": ["identity:read"]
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
            "peers": [{
                "service": "xmsg-gemini",
                "expected_node": "bus",
                "daemon_uid": uid,
                "register_socket": gem_reg,
                "agent_socket": gem_agent
            }],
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
    let cfg_file = dir.path().join("scopes.json");
    private_file(&cfg_file, cfg.to_string().as_bytes());
    let serving = Serving::from_owner_file(&cfg_file).await.unwrap();
    let router = serving.router();

    let (dot_at, _, _) =
        issue_tokens_via_oauth(&router, "dot", dot_secret, "https://dot.example/cb").await;
    let (gem_at, _, _) = issue_tokens_via_oauth(
        &router,
        "gemini",
        gemini_secret,
        "https://gemini.example/cb",
    )
    .await;

    let list_tools = |token: &str| {
        let router = router.clone();
        let auth = format!("Bearer {token}");
        async move {
            let body =
                json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string();
            let (st, _, resp) = http_req(
                router,
                "POST",
                "/mcp",
                vec![
                    ("authorization", &auth),
                    ("content-type", "application/json"),
                    ("accept", "application/json"),
                    ("mcp-protocol-version", "2025-11-25"),
                ],
                &body,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let v: Value = serde_json::from_str(&resp).unwrap();
            v["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        }
    };

    let mut dot_tools = list_tools(&dot_at).await;
    dot_tools.sort();
    let mut gem_tools = list_tools(&gem_at).await;
    gem_tools.sort();
    assert_eq!(
        dot_tools,
        vec!["xmsg_identity", "xmsg_list", "xmsg_send"],
        "send-only client tool list mismatch: {dot_tools:?}"
    );
    assert_eq!(
        gem_tools,
        vec![
            "xmsg_ack",
            "xmsg_identity",
            "xmsg_inbox",
            "xmsg_message_status",
            "xmsg_read_attachment",
            "xmsg_read_message",
        ],
        "identity:read client tool list mismatch: {gem_tools:?}"
    );

    // Send-only client: identity, list, send allowed; every mailbox tool refused with 403 FORBIDDEN.
    let (st_dot_id, _) = mcp_call(&router, &dot_at, "xmsg_identity", json!({})).await;
    assert_eq!(st_dot_id, StatusCode::OK);
    let (st_dot_list, _) = mcp_call(&router, &dot_at, "xmsg_list", json!({})).await;
    assert_eq!(st_dot_list, StatusCode::OK);
    let (st_dot_send, _) = mcp_call(
        &router,
        &dot_at,
        "xmsg_send",
        json!({"to": "alice@bus", "text": "hi", "request_id": "req-dot-send-1"}),
    )
    .await;
    assert_eq!(st_dot_send, StatusCode::OK);
    for (tool, args) in [
        ("xmsg_inbox", json!({})),
        ("xmsg_read_message", json!({"message_id": "msg-dot-1"})),
        (
            "xmsg_read_attachment",
            json!({"message_id": "msg-dot-1", "index": 0}),
        ),
        ("xmsg_ack", json!({"message_id": "msg-dot-1"})),
        (
            "xmsg_message_status",
            json!({"request_id": "req-dot-send-1"}),
        ),
    ] {
        let (st, body) = mcp_call(&router, &dot_at, tool, args).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "send-only client must be refused on {tool}: {st} {body}"
        );
    }

    // identity:read client: identity and all mailbox tools allowed; send/reply/list refused with 403 FORBIDDEN.
    let (st_gem_id, _) = mcp_call(&router, &gem_at, "xmsg_identity", json!({})).await;
    assert_eq!(st_gem_id, StatusCode::OK);
    for _ in 0..30 {
        let (st, inbox) = mcp_call(&router, &gem_at, "xmsg_inbox", json!({})).await;
        assert_eq!(st, StatusCode::OK);
        if inbox.to_string().contains("msg-gem-1") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for (tool, args) in [
        ("xmsg_read_message", json!({"message_id": "msg-gem-1"})),
        (
            "xmsg_read_attachment",
            json!({"message_id": "msg-gem-1", "index": 0}),
        ),
        ("xmsg_ack", json!({"message_id": "msg-gem-1"})),
        (
            "xmsg_message_status",
            json!({"request_id": "req-gem-missing"}),
        ),
    ] {
        let (st, body) = mcp_call(&router, &gem_at, tool, args).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "identity:read client must be allowed on {tool}: {st} {body}"
        );
    }
    for (tool, args) in [
        ("xmsg_list", json!({})),
        (
            "xmsg_send",
            json!({"to": "alice@bus", "text": "hi", "request_id": "req-gem-denied"}),
        ),
        (
            "xmsg_reply",
            json!({"message_id": "msg-gem-1", "text": "hi", "request_id": "req-gem-reply-denied"}),
        ),
    ] {
        let (st, body) = mcp_call(&router, &gem_at, tool, args).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "identity:read client must be refused on {tool}: {st} {body}"
        );
    }

    // Clients without events:subscribe must not see events capability in initialize and must be refused on events/list.
    for (label, tok) in [("send-only", &dot_at), ("identity:read", &gem_at)] {
        let auth = format!("Bearer {tok}");
        let (st_init, _, init_body) = http_req(
            router.clone(),
            "POST",
            "/mcp",
            vec![
                ("authorization", &auth),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                ("mcp-protocol-version", "2025-11-25"),
            ],
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}).to_string(),
        )
        .await;
        assert_eq!(st_init, StatusCode::OK, "{label} initialize: {init_body}");
        let init_json: Value = serde_json::from_str(&init_body).unwrap();
        assert!(
            init_json["result"]["capabilities"]["tools"].is_object(),
            "{label} initialize missing tools capability: {init_json}"
        );
        assert!(
            init_json["result"]["capabilities"].get("events").is_none(),
            "{label} client without events:subscribe must not advertise events capability: {init_json}"
        );
        let (st_list, _, list_body) = http_req(
            router.clone(),
            "POST",
            "/mcp",
            vec![
                ("authorization", &auth),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                ("mcp-protocol-version", "2025-11-25"),
            ],
            &json!({"jsonrpc":"2.0","id":2,"method":"events/list","params":{}}).to_string(),
        )
        .await;
        assert_eq!(
            st_list,
            StatusCode::FORBIDDEN,
            "{label} client without events:subscribe must be refused on events/list: {list_body}"
        );
    }
}

#[tokio::test]
async fn single_client_legacy_configs_still_start() {
    fixture::initialize_tracing_baseline();
    let upstream = UpstreamFake::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = unsafe { libc::geteuid() };

    let dot_secret_file = dir.path().join("dot-secret");
    let lookup_secret_file = dir.path().join("lookup-secret");
    let liveness_token_file = dir.path().join("liveness-token");
    let events_key_file = dir.path().join("events.key");
    private_file(
        &dot_secret_file,
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    private_file(&lookup_secret_file, b"lookup-secret");
    private_file(&liveness_token_file, b"liveness-token");
    private_file(&events_key_file, &[7u8; 32]);

    let reg = dir.path().join("reg.sock");
    let agent = dir.path().join("agent.sock");
    let _t1 = spawn_mock_register_socket_with_deliveries(
        &reg,
        "xmsg-gateway",
        Arc::new(Mutex::new(Vec::new())),
    );
    let _t2 = spawn_mock_agent_socket(&agent);

    let init_store = |name: &str, service: &str| {
        let store_file = dir.path().join(name);
        let mut store = Store::initialize(&store_file).unwrap();
        let binding = Binding {
            service: service.into(),
            issuer: "https://gateway.example".into(),
            resource: "https://gateway.example/mcp".into(),
            subject: "owner".into(),
            hosted_client: "dot".into(),
        };
        store.enroll("dot-as", &binding).unwrap();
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
        store.migrate_attachments().unwrap();
        store_file
    };

    let base_cfg = |store_file: &Path,
                    profile_service: &str,
                    client_scopes: Option<Value>,
                    with_events: bool| {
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
                "service": profile_service,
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
                        "service": profile_service,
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
        if let Some(scopes) = client_scopes {
            cfg["authorization_server"]["client"]["scopes"] = scopes;
        }
        if with_events {
            cfg["events"] = json!({
                "key_file": events_key_file,
                "grant_id": "dot-as",
                "dispatch_timeout_ms": 16000
            });
        }
        cfg
    };

    // 2a. Local binding `service` differs from `messaging.xmsg.service` (single-client, no peers).
    let store_a = init_store("a.db", "gateway-binding");
    let cfg_a = base_cfg(&store_a, "gateway-binding", None, false);
    let file_a = dir.path().join("a.json");
    private_file(&file_a, cfg_a.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&file_a).await.is_ok(),
        "single-client config with differing binding service must still start"
    );

    // 2b. `client.scopes` omits `identity:read`.
    let store_b = init_store("b.db", "xmsg-gateway");
    let cfg_b = base_cfg(
        &store_b,
        "xmsg-gateway",
        Some(json!(["events:subscribe"])),
        false,
    );
    let file_b = dir.path().join("b.json");
    private_file(&file_b, cfg_b.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&file_b).await.is_ok(),
        "single-client config whose client.scopes omits identity:read must still start"
    );

    // 2c. `client.scopes` omits `events:subscribe` while Events is on.
    let store_c = init_store("c.db", "xmsg-gateway");
    let cfg_c = base_cfg(
        &store_c,
        "xmsg-gateway",
        Some(json!(["identity:read"])),
        true,
    );
    let file_c = dir.path().join("c.json");
    private_file(&file_c, cfg_c.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&file_c).await.is_ok(),
        "single-client config whose client.scopes omits events:subscribe with Events on must still start"
    );
}

#[tokio::test]
async fn local_client_and_unmatched_remote_profile_with_single_xmsg_are_refused_at_startup() {
    fixture::initialize_tracing_baseline();
    let upstream = UpstreamFake::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = unsafe { libc::geteuid() };

    let dot_secret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let lookup_secret = "ccccccccccccccccccccccccccccccccccccccccccc";
    let remote_secret = "ddddddddddddddddddddddddddddddddddddddddddd";
    let dot_secret_file = dir.path().join("dot-secret");
    let lookup_secret_file = dir.path().join("lookup-secret");
    let remote_secret_file = dir.path().join("remote-secret");
    let liveness_token_file = dir.path().join("liveness-token");
    let events_key_file = dir.path().join("events.key");
    private_file(&dot_secret_file, dot_secret.as_bytes());
    private_file(&lookup_secret_file, lookup_secret.as_bytes());
    private_file(&remote_secret_file, remote_secret.as_bytes());
    private_file(&liveness_token_file, b"liveness-secret");
    private_file(&events_key_file, &[9u8; 32]);

    let store_file = dir.path().join("grants.db");
    let mut store = Store::initialize(&store_file).unwrap();
    store.migrate_profiles().unwrap();
    for (grant_id, service, issuer, subject, hosted_client) in [
        (
            "dot-as",
            "xmsg-gateway",
            "https://gateway.example",
            "owner",
            "dot",
        ),
        (
            "remote-grant",
            "xmsg-remote",
            "https://remote.example/issuer",
            "remote-owner",
            "remote-client",
        ),
    ] {
        let binding = Binding {
            service: service.into(),
            issuer: issuer.into(),
            resource: "https://gateway.example/mcp".into(),
            subject: subject.into(),
            hosted_client: hosted_client.into(),
        };
        store.enroll(grant_id, &binding).unwrap();
        store.set_enabled(grant_id, 1, true).unwrap();
    }
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store
        .migrate_events(&EventKey::load(&events_key_file).unwrap())
        .unwrap();
    store.migrate_retirement().unwrap();
    store.migrate_outbound_owner().unwrap();
    store.migrate_authorization_server().unwrap();
    store.migrate_attachments().unwrap();
    drop(store);

    let gw_reg = dir.path().join("gw-reg.sock");
    let gw_agent = dir.path().join("gw-agent.sock");
    let rem_reg = dir.path().join("rem-reg.sock");
    let rem_agent = dir.path().join("rem-agent.sock");
    let _t1 = spawn_mock_register_socket_with_deliveries(
        &gw_reg,
        "xmsg-gateway",
        Arc::new(Mutex::new(Vec::new())),
    );
    let _t2 = spawn_mock_agent_socket(&gw_agent);
    let _t3 = spawn_mock_register_socket_with_deliveries(
        &rem_reg,
        "xmsg-remote",
        Arc::new(Mutex::new(Vec::new())),
    );
    let _t4 = spawn_mock_agent_socket(&rem_agent);

    let mut cfg = json!({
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
                "required_scopes": ["identity:read"]
            },
            {
                "service": "xmsg-remote",
                "issuer": "https://remote.example/issuer",
                "resource": "https://gateway.example/mcp",
                "audience": "remote-aud",
                "subject": "remote-owner",
                "hosted_client": "remote-client",
                "introspection_url": format!("{}/introspect", upstream.origin),
                "introspection_client": "remote-lookup",
                "client_secret_file": remote_secret_file,
                "required_scopes": ["identity:read"],
                "timeout_ms": 5000,
                "root_certificate_file": upstream.roots_file
            }
        ],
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
        "messaging": {
            "xmsg": {
                "service": "xmsg-gateway",
                "expected_node": "bus",
                "daemon_uid": uid,
                "register_socket": gw_reg,
                "agent_socket": gw_agent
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
    let file = dir.path().join("cfg.json");
    private_file(&file, cfg.to_string().as_bytes());

    assert!(
        Serving::from_owner_file(&file).await.is_err(),
        "local client + unmatched remote profile with single messaging.xmsg must be refused"
    );

    cfg["messaging"]["peers"] = json!([{
        "service": "xmsg-remote",
        "expected_node": "bus",
        "daemon_uid": uid,
        "register_socket": rem_reg,
        "agent_socket": rem_agent
    }]);
    private_file(&file, cfg.to_string().as_bytes());
    assert!(
        Serving::from_owner_file(&file).await.is_ok(),
        "local client + matching remote profile with peers must start cleanly"
    );
}
