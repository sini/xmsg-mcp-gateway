#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use base64::Engine;
use fixture::{request, Fixture};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Notify;
use tower::ServiceExt;
use xmsg_mcp_gateway::{
    grants::Store,
    outbound::{Permission, Policy},
    serving::Serving,
};

fn spawn_mock_register_socket(socket: &Path, service: &str) -> tokio::task::JoinHandle<()> {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let address = format!("{service}@bus");
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let address = address.clone();
            connections.spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let ready = json!({
                    "status": "ok",
                    "address": address,
                    "node": "bus",
                    "reply_ttl_secs": 604800,
                    "idempotency_ttl_secs": 604800,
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
                    if stream.read_line(&mut line).await.unwrap() == 0 {
                        break;
                    }
                    stream
                        .get_mut()
                        .write_all(b"{\"action\":\"timeout\"}\n")
                        .await
                        .unwrap();
                }
            });
        }
    })
}

fn spawn_controllable_agent_socket(
    socket: &Path,
    hold: Option<(Arc<Notify>, Arc<Notify>)>,
) -> tokio::task::JoinHandle<()> {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let hold = hold.clone();
            connections.spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap() == 0 {
                    return;
                }
                if let Some((entered, release)) = hold {
                    entered.notify_one();
                    release.notified().await;
                }
                let req: Value = serde_json::from_str(line.trim()).unwrap_or(json!({}));
                let response = if matches!(
                    req.get("action").and_then(|v| v.as_str()),
                    Some("send" | "send_service")
                ) || req.get("to").is_some()
                {
                    json!({"status":"ok","message_id":"msg-1","address":"receiver@bus","outcome":"delivered"})
                } else if req.get("action").and_then(|v| v.as_str()) == Some("list") {
                    json!({
                        "status": "ok",
                        "nodes": [{"node": "bus", "status": "ok"}],
                        "recipients": [{
                            "address": "receiver@bus",
                            "node": "bus",
                            "kind": "service",
                            "harness": "svc",
                            "status": "live",
                            "label": "receiver",
                            "user": "fixture-user"
                        }],
                        "total": 1,
                        "truncated": false
                    })
                } else {
                    json!({"status":"ok","sessions":[]})
                };
                stream
                    .get_mut()
                    .write_all(format!("{response}\n").as_bytes())
                    .await
                    .unwrap();
            });
        }
    })
}

fn xmsg_peer_config(
    service: &str,
    register_socket: &Path,
    agent_socket: &Path,
) -> serde_json::Value {
    json!({
        "service": service,
        "expected_node": "bus",
        "daemon_uid": xmsg::client::current_uid(),
        "register_socket": register_socket,
        "agent_socket": agent_socket,
        "operation_timeout_ms": 5000
    })
}

fn migrate_all(store: &mut Store, key_file: &Path) {
    fixture::private_file(key_file, &[8; 32]);
    let key = xmsg_mcp_gateway::event_store::EventKey::load(key_file).unwrap();
    store.migrate_profiles().unwrap();
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store.migrate_events(&key).unwrap();
    store.migrate_retirement().unwrap();
    store.migrate_outbound_owner().unwrap();
}

fn send_policy() -> Policy {
    Policy {
        send: Some(Permission {
            targets: ["receiver@bus".into()].into(),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    }
}

async fn setup_two_peers(
    fixture: &mut Fixture,
    hold_a: Option<(Arc<Notify>, Arc<Notify>)>,
    extra_messaging: Value,
    extra_events: Value,
) -> (Serving, String, Vec<tokio::task::JoinHandle<()>>) {
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    let mut second_binding = fixture.binding.clone();
    second_binding.service = "peer-b".into();
    second_binding.issuer = "https://peer-b-issuer.example/".into();
    second_binding.subject = "peer-b-owner".into();
    second_binding.hosted_client = "peer-b-client".into();
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
        store
            .set_outbound_policy("grant", 2, &send_policy())
            .unwrap();
        store.enroll("grant-b", &second_binding).unwrap();
        store.set_enabled("grant-b", 1, true).unwrap();
        store
            .set_outbound_policy("grant-b", 2, &send_policy())
            .unwrap();
    }

    let reg_a = directory.join("register-a.sock");
    let agent_a = directory.join("agent-a.sock");
    let reg_b = directory.join("register-b.sock");
    let agent_b = directory.join("agent-b.sock");
    let tasks = vec![
        spawn_mock_register_socket(&reg_a, "gateway"),
        spawn_mock_register_socket(&reg_b, "peer-b"),
        spawn_controllable_agent_socket(&agent_a, hold_a),
        spawn_controllable_agent_socket(&agent_b, None),
    ];

    let mut profile_a = fixture.config["verifier"].clone();
    profile_a["opaque_default"] = json!(true);
    profile_a["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    let mut profile_b = fixture.config["verifier"].clone();
    profile_b["service"] = json!(second_binding.service);
    profile_b["issuer"] = json!(second_binding.issuer);
    profile_b["subject"] = json!(second_binding.subject);
    profile_b["hosted_client"] = json!(second_binding.hosted_client);
    profile_b["required_scopes"] = json!(["identity:read", "events:subscribe"]);

    fixture.config.as_object_mut().unwrap().remove("verifier");
    fixture.config["verifier_profiles"] = json!([profile_a, profile_b]);
    fixture.config["request_timeout_ms"] = json!(60000);
    let mut events_cfg = json!({
        "grants": ["grant", "grant-b"],
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
    if let Some(obj) = extra_events.as_object() {
        for (k, v) in obj {
            events_cfg[k] = v.clone();
        }
    }
    fixture.config["events"] = events_cfg;

    let mut msg_cfg = json!({
        "peers": [
            xmsg_peer_config("gateway", &reg_a, &agent_a),
            xmsg_peer_config("peer-b", &reg_b, &agent_b)
        ],
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 604800,
            "svc_queue_cap": 1000,
            "dedup_lifetime_secs": 604800,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 5000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });
    if let Some(obj) = extra_messaging.as_object() {
        for (k, v) in obj {
            msg_cfg[k] = v.clone();
        }
    }
    fixture.config["messaging"] = msg_cfg;

    let token_b = {
        let mut tokens = fixture.tokens.lock().unwrap();
        tokens.get_mut("good-token").unwrap()["scope"] = json!("identity:read events:subscribe");
        let mut claims = tokens["good-token"].clone();
        claims["iss"] = json!(second_binding.issuer);
        claims["sub"] = json!(second_binding.subject);
        claims["client_id"] = json!(second_binding.hosted_client);
        claims["scope"] = json!("identity:read events:subscribe");
        let token = format!(
            "e30.{}.signature",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        tokens.insert(token.clone(), claims);
        token
    };
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    (serving, token_b, tasks)
}

#[tokio::test]
async fn per_peer_concurrency_cap_returns_retry_after_without_starving_other_peers() {
    let mut fixture = Fixture::new();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (serving, token_b, tasks) = setup_two_peers(
        &mut fixture,
        Some((entered.clone(), release.clone())),
        json!({"per_peer_max_in_flight": 1}),
        json!({}),
    )
    .await;

    let router = serving.router();
    let first_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "gateway.example")
        .header("content-type", "application/json")
        .header("authorization", "Bearer good-token")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}).to_string(),
        ))
        .unwrap();
    let in_flight_task = tokio::spawn(async move { router.oneshot(first_req).await.unwrap() });
    entered.notified().await;

    // Second request for Peer A hits Peer A's concurrency cap -> 503 + Retry-After + typed JSON-RPC error.
    let second_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "gateway.example")
        .header("content-type", "application/json")
        .header("authorization", "Bearer good-token")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}).to_string(),
        ))
        .unwrap();
    let refused = serving.router().oneshot(second_req).await.unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        refused
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    let body_bytes = to_bytes(refused.into_body(), 65536).await.unwrap();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(body["error"]["code"], -32004);
    assert!(
        !body["error"]["data"]
            .as_object()
            .unwrap()
            .contains_key("submitted"),
        "read 503 must omit submitted: {body}"
    );
    assert!(
        !body["error"]["data"]
            .as_object()
            .unwrap()
            .contains_key("retry"),
        "read 503 must omit retry: {body}"
    );
    assert_eq!(body["error"]["data"]["retryable"], json!(true));
    assert_eq!(
        body["error"]["data"]["reason"],
        json!("peer_concurrency_limit")
    );

    // Peer B is unaffected and succeeds.
    let (status_b, _, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}),
    )
    .await;
    assert_eq!(status_b, StatusCode::OK);

    release.notify_one();
    let first_resp = in_flight_task.await.unwrap();
    assert_eq!(first_resp.status(), StatusCode::OK);

    for t in tasks {
        t.abort();
    }
}

#[tokio::test]
async fn per_peer_storage_caps_refuse_new_intake_without_eviction_or_cross_peer_starvation() {
    let mut fixture = Fixture::new();
    let (serving, token_b, tasks) = setup_two_peers(
        &mut fixture,
        None,
        json!({"per_peer_max_reservations": 1}),
        json!({"per_peer_max_items": 1}),
    )
    .await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        connection
            .execute(
                "INSERT INTO outbound_reservations(
                    owner, operation, request_id, payload_hash, sender,
                    grant_id, grant_revision, idempotency_key, target, correlation,
                    framed_text, created_at, retry_until, state, receipt,
                    submission_revision, revision_changed
                ) VALUES(
                    'owner', 'send', 'req-existing-a', 'digest-a', 'gateway@bus',
                    'grant', 3, 'idem-existing-a', 'receiver@bus', NULL,
                    'existing', ?1, ?2, 'confirmed', 'rcpt-existing-a',
                    3, 0
                )",
                rusqlite::params![now, now + 3600],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO custody_items(
                    bus, upstream_id, event_id, grant_id, grant_revision,
                    mailbox, owner, origin, text, envelope, in_reply_to,
                    fingerprint, received_at, expires_at, held
                ) VALUES('bus', 'up-a-existing', 'evt-a-existing', 'grant', 3, 'gateway@bus', 'owner', '\"sender@bus\"', 'existing', NULL, NULL, 'fp-existing', ?1, ?2, 1)",
                rusqlite::params![now, now + 3600],
            )
            .unwrap();
    }

    // New send for Peer A is refused with 503 + Retry-After + typed peer_storage_limit.
    let send_req_a = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "gateway.example")
        .header("content-type", "application/json")
        .header("authorization", "Bearer good-token")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"new message","request_id":"req-new-a"}}}).to_string(),
        ))
        .unwrap();
    let resp_a = serving.router().oneshot(send_req_a).await.unwrap();
    let status_a = resp_a.status();
    let retry_after_a = resp_a
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body_a_bytes = to_bytes(resp_a.into_body(), 65536).await.unwrap();
    assert_eq!(
        status_a,
        StatusCode::SERVICE_UNAVAILABLE,
        "body={}",
        String::from_utf8_lossy(&body_a_bytes)
    );
    assert_eq!(retry_after_a.as_deref(), Some("1"));
    let body_a: Value = serde_json::from_slice(&body_a_bytes).unwrap();
    assert_eq!(body_a["error"]["code"], -32004);
    assert_eq!(body_a["error"]["data"]["submitted"], json!(false));
    assert_eq!(body_a["error"]["data"]["retry"], json!("same request_id"));
    assert_eq!(body_a["error"]["data"]["retryable"], json!(true));
    assert_eq!(
        body_a["error"]["data"]["reason"],
        json!("peer_storage_limit")
    );

    // Existing reservation and custody item for Peer A are NOT evicted.
    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        let res_count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM outbound_reservations WHERE request_id='req-existing-a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(res_count, 1);
        let cust_count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM custody_items WHERE event_id='evt-a-existing'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cust_count, 1);
    }

    // Peer B is unaffected and can still send.
    let (status_b, _, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"peer b send","request_id":"req-b-1"}}}),
    )
    .await;
    assert_eq!(status_b, StatusCode::OK);

    for t in tasks {
        t.abort();
    }
}

#[tokio::test]
async fn registration_caps_and_zero_peer_bounds_are_refused() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
    }
    let reg_sock = directory.join("register.sock");
    let agent_sock = directory.join("agent.sock");
    let reg_task = spawn_mock_register_socket(&reg_sock, "gateway");

    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["messaging"] = json!({
        "xmsg": xmsg_peer_config("gateway", &reg_sock, &agent_sock),
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 604800,
            "svc_queue_cap": 1000,
            "dedup_lifetime_secs": 604800,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 5000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576,
        "per_peer_max_in_flight": 0
    });
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();
    assert!(Serving::from_owner_file(&fixture.config_file)
        .await
        .is_err());

    reg_task.abort();
}

fn spawn_backpressure_register_socket(
    socket: &Path,
    service: &str,
    pending: Arc<std::sync::Mutex<std::collections::VecDeque<Value>>>,
    acked: Arc<std::sync::Mutex<Vec<String>>>,
) -> tokio::task::JoinHandle<()> {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let address = format!("{service}@bus");
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let address = address.clone();
            let pending = pending.clone();
            let acked = acked.clone();
            connections.spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let ready = json!({
                    "status": "ok",
                    "address": address,
                    "node": "bus",
                    "reply_ttl_secs": 604800,
                    "idempotency_ttl_secs": 604800,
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
                    if stream.read_line(&mut line).await.unwrap() == 0 {
                        break;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap();
                    if req.get("action").and_then(|v| v.as_str()) == Some("ack") {
                        if let Some(id) = req.get("messageId").and_then(|v| v.as_str()) {
                            acked.lock().unwrap().push(id.to_owned());
                        }
                        stream
                            .get_mut()
                            .write_all(b"{\"status\":\"ok\"}\n")
                            .await
                            .unwrap();
                        continue;
                    }
                    let next = pending.lock().unwrap().pop_front();
                    if let Some(delivery) = next {
                        stream
                            .get_mut()
                            .write_all(format!("{delivery}\n").as_bytes())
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

#[tokio::test]
async fn per_peer_custody_cap_applies_backpressure_and_delivers_after_capacity_frees() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        connection
            .execute(
                "INSERT INTO custody_items(
                    bus, upstream_id, event_id, grant_id, grant_revision,
                    mailbox, owner, origin, text, envelope, in_reply_to,
                    fingerprint, received_at, expires_at, held
                ) VALUES('bus', 'up-full-1', 'evt-full-1', 'grant', 1, 'gateway@bus', 'owner', '\"sender@bus\"', 'existing', NULL, NULL, 'fp-full-1', ?1, ?2, 1)",
                rusqlite::params![now, now + 3600],
            )
            .unwrap();
    }

    let reg_sock = directory.join("register-bp.sock");
    let agent_sock = directory.join("agent-bp.sock");
    let pending = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
        json!({
            "action": "deliver",
            "messageId": "up-backpressure-2",
            "fromName": "sender",
            "text": "queued while full",
            "envelope": "env",
            "origin": {"id": null, "service": "sender", "node": "bus"},
            "inReplyTo": null
        }),
    ])));
    let acked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let reg_task =
        spawn_backpressure_register_socket(&reg_sock, "gateway", pending.clone(), acked.clone());
    let agent_task = spawn_controllable_agent_socket(&agent_sock, None);

    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["events"] = json!({
        "grant_id": "grant",
        "key_file": key_file,
        "dispatch_timeout_ms": 13000,
        "per_peer_max_items": 1
    });
    fixture.config["messaging"] = json!({
        "xmsg": xmsg_peer_config("gateway", &reg_sock, &agent_sock),
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 604800,
            "svc_queue_cap": 1000,
            "dedup_lifetime_secs": 604800,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 5000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });
    fixture.config["verifier"]["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let _serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    // While at capacity, Session must NOT poll/ack up-backpressure-2, and evt-full-1 stays intact.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(pending.lock().unwrap().len(), 1);
    assert!(acked.lock().unwrap().is_empty());

    // Free capacity by removing evt-full-1; Session then polls, accepts, and acks up-backpressure-2.
    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        connection
            .execute("DELETE FROM custody_items WHERE event_id='evt-full-1'", [])
            .unwrap();
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if acked.lock().unwrap().as_slice() == ["up-backpressure-2"] {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("queued message was not delivered and acked after capacity freed");

    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        let stored: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM custody_items WHERE upstream_id='up-backpressure-2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, 1);
    }

    reg_task.abort();
    agent_task.abort();
}

#[tokio::test]
async fn per_peer_cap_allows_same_request_id_retry_and_send_only_expiry_recovery() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
        store
            .set_outbound_policy("grant", 2, &send_policy())
            .unwrap();
    }

    let reg_sock = directory.join("register.sock");
    let agent_sock = directory.join("agent.sock");
    let reg_task = spawn_mock_register_socket(&reg_sock, "gateway");
    let agent_task = spawn_controllable_agent_socket(&agent_sock, None);

    fixture.config["request_timeout_ms"] = json!(60000);
    // Send-only peer (no `events` configured) with per_peer_max_reservations = 1.
    fixture.config["messaging"] = json!({
        "xmsg": xmsg_peer_config("gateway", &reg_sock, &agent_sock),
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 604800,
            "svc_queue_cap": 1000,
            "dedup_lifetime_secs": 604800,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 5000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576,
        "per_peer_max_reservations": 1
    });
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    // First send succeeds and fills per_peer_max_reservations = 1.
    let (status1, body1, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"first","request_id":"req-retry-1"}}}),
    )
    .await;
    assert_eq!(status1, StatusCode::OK, "{body1}");
    assert_eq!(
        body1["result"]["structuredContent"]["state"],
        json!("confirmed")
    );
    let receipt = body1["result"]["structuredContent"]["receipt"].clone();

    // Same-request_id retry at cap=1 returns the original receipt (200), NOT 503.
    let (status_retry, body_retry, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"first","request_id":"req-retry-1"}}}),
    )
    .await;
    assert_eq!(status_retry, StatusCode::OK, "{body_retry}");
    assert_eq!(
        body_retry["result"]["structuredContent"]["receipt"],
        receipt
    );

    // Different request_id at cap=1 is refused with 503.
    let (status_cap, _, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"second","request_id":"req-new-2"}}}),
    )
    .await;
    assert_eq!(status_cap, StatusCode::SERVICE_UNAVAILABLE);

    // Expire the old row so retire_outbound removes it inside submit -> new send succeeds!
    {
        let conn = rusqlite::Connection::open(&fixture.store_file).unwrap();
        conn.execute(
            "UPDATE outbound_reservations SET created_at=1, retry_until=2, recovery_until=2 WHERE request_id='req-retry-1'",
            [],
        )
        .unwrap();
    }
    let (status_after, body_after, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"after expiry","request_id":"req-new-2"}}}),
    )
    .await;
    assert_eq!(status_after, StatusCode::OK, "{body_after}");
    assert_eq!(
        body_after["result"]["structuredContent"]["state"],
        json!("confirmed")
    );

    reg_task.abort();
    agent_task.abort();
}

#[tokio::test]
async fn single_peer_global_cap_returns_200_and_allows_differing_xmsg_service() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
        store
            .set_outbound_policy("grant", 2, &send_policy())
            .unwrap();
    }

    let reg_sock = directory.join("register.sock");
    let agent_sock = directory.join("agent.sock");
    // Single-peer `xmsg.service` ("custom-xmsg-svc") differs from `verifier.service` ("gateway").
    let reg_task = spawn_mock_register_socket(&reg_sock, "custom-xmsg-svc");
    let agent_task = spawn_controllable_agent_socket(&agent_sock, None);

    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["messaging"] = json!({
        "xmsg": xmsg_peer_config("custom-xmsg-svc", &reg_sock, &agent_sock),
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 604800,
            "svc_queue_cap": 1000,
            "dedup_lifetime_secs": 604800,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 5000,
        "max_reservations": 1,
        "max_retained_bytes": 1048576
    });
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    // First send succeeds (even with xmsg.service != verifier.service).
    let (status1, body1, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"one","request_id":"req-global-1"}}}),
    )
    .await;
    assert_eq!(status1, StatusCode::OK, "{body1}");
    assert_eq!(
        body1["result"]["structuredContent"]["state"],
        json!("confirmed")
    );

    // Second send hits global max_reservations=1 -> HTTP 200 with submitted: false (matches main).
    let (status2, body2, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"two","request_id":"req-global-2"}}}),
    )
    .await;
    assert_eq!(status2, StatusCode::OK, "{body2}");
    assert_eq!(body2["error"]["code"], json!(-32004));
    assert_eq!(body2["error"]["data"]["submitted"], json!(false));

    reg_task.abort();
    agent_task.abort();
}

#[tokio::test]
async fn per_peer_concurrency_refuses_send_retry_with_request_id_hint_and_preserves_receipt() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
        store
            .set_outbound_policy("grant", 2, &send_policy())
            .unwrap();
    }

    let reg_sock = directory.join("register-conc.sock");
    let agent_sock = directory.join("agent-conc.sock");
    let reg_task = spawn_mock_register_socket(&reg_sock, "gateway");

    let send_entered = Arc::new(Notify::new());
    let send_release = Arc::new(Notify::new());
    let send_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let agent_task = {
        let send_entered = send_entered.clone();
        let send_release = send_release.clone();
        let send_count = send_count.clone();
        let listener = tokio::net::UnixListener::bind(&agent_sock).unwrap();
        std::fs::set_permissions(&agent_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let send_entered = send_entered.clone();
                let send_release = send_release.clone();
                let send_count = send_count.clone();
                connections.spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    if stream.read_line(&mut line).await.unwrap() == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(json!({}));
                    let response = if matches!(
                        req.get("action").and_then(|v| v.as_str()),
                        Some("send" | "send_service")
                    ) || req.get("to").is_some()
                    {
                        send_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        send_entered.notify_one();
                        send_release.notified().await;
                        json!({"status":"ok","message_id":"msg-conc-1","address":"receiver@bus","outcome":"delivered"})
                    } else if req.get("action").and_then(|v| v.as_str()) == Some("list") {
                        json!({
                            "status": "ok",
                            "nodes": [{"node": "bus", "status": "ok"}],
                            "recipients": [{
                                "address": "receiver@bus",
                                "node": "bus",
                                "kind": "service",
                                "harness": "svc",
                                "status": "live",
                                "label": "receiver",
                                "user": "fixture-user"
                            }],
                            "total": 1,
                            "truncated": false
                        })
                    } else {
                        json!({"status":"ok","sessions":[]})
                    };
                    stream
                        .get_mut()
                        .write_all(format!("{response}\n").as_bytes())
                        .await
                        .unwrap();
                });
            }
        })
    };

    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["messaging"] = json!({
        "xmsg": xmsg_peer_config("gateway", &reg_sock, &agent_sock),
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 604800,
            "svc_queue_cap": 1000,
            "dedup_lifetime_secs": 604800,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 5000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576,
        "per_peer_max_in_flight": 1
    });
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    let router = serving.router();
    let first_send = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "gateway.example")
        .header("content-type", "application/json")
        .header("authorization", "Bearer good-token")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"pending send","request_id":"req-conc-1"}}}).to_string(),
        ))
        .unwrap();
    let in_flight = tokio::spawn(async move { router.oneshot(first_send).await.unwrap() });
    send_entered.notified().await;

    // Retry while original send is still pending: 503 includes submitted: false AND retry: "same request_id".
    let (retry_status, retry_body, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"pending send","request_id":"req-conc-1"}}}),
    )
    .await;
    assert_eq!(retry_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(retry_body["error"]["code"], json!(-32004));
    assert_eq!(
        retry_body["error"]["data"]["reason"],
        json!("peer_concurrency_limit")
    );
    assert_eq!(retry_body["error"]["data"]["submitted"], json!(false));
    assert_eq!(
        retry_body["error"]["data"]["retry"],
        json!("same request_id")
    );

    // Release original send -> succeeds and stores receipt.
    send_release.notify_one();
    let first_resp = in_flight.await.unwrap();
    assert_eq!(first_resp.status(), StatusCode::OK);
    let first_body: Value =
        serde_json::from_slice(&to_bytes(first_resp.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(
        first_body["result"]["structuredContent"]["state"],
        json!("confirmed")
    );
    let receipt = first_body["result"]["structuredContent"]["receipt"].clone();

    // Later retry with same request_id returns the original receipt with only 1 upstream submission.
    let (replay_status, replay_body, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"receiver@bus","text":"pending send","request_id":"req-conc-1"}}}),
    )
    .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(
        replay_body["result"]["structuredContent"]["receipt"],
        receipt
    );
    assert_eq!(send_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    reg_task.abort();
    agent_task.abort();
}
