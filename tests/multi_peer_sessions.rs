#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::Engine;
use fixture::{request, Fixture};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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

fn spawn_mock_agent_socket(
    socket: &Path,
    recorded_ops: Arc<Mutex<Vec<String>>>,
) -> tokio::task::JoinHandle<()> {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let recorded_ops = recorded_ops.clone();
            connections.spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap() == 0 {
                    return;
                }
                recorded_ops.lock().unwrap().push(line.trim().to_owned());
                let response = json!({
                    "status": "ok",
                    "sessions": []
                });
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
        "operation_timeout_ms": 1000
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

#[tokio::test]
async fn single_peer_deployment_works_unchanged() {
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
    let ops = Arc::new(Mutex::new(Vec::new()));
    let agent_task = spawn_mock_agent_socket(&agent_sock, ops.clone());

    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["events"] =
        json!({"grant_id": "grant", "key_file": key_file, "dispatch_timeout_ms": 13000});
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
        "submission_timeout_ms": 1000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });
    fixture.config["verifier"]["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    fixture
        .tokens
        .lock()
        .unwrap()
        .get_mut("good-token")
        .unwrap()["scope"] = json!("identity:read events:subscribe");
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    let (status, body, _) = request(&serving, "good-token", Fixture::call()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["structuredContent"]["service"], "gateway");
    assert!(body["result"]["structuredContent"]
        .get("messaging_status")
        .is_some());
    assert!(body["result"]["structuredContent"]
        .get("events_status")
        .is_some());

    let (status, _, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":3,"method":"events/list","params":{}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ops.lock().unwrap().len(), 1);

    reg_task.abort();
    agent_task.abort();
}

#[tokio::test]
async fn multi_peer_sessions_bind_by_verified_identity_and_isolate_reads_and_effects() {
    let mut fixture = Fixture::new();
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
    let reg_a_task = spawn_mock_register_socket(&reg_a, "gateway");
    let reg_b_task = spawn_mock_register_socket(&reg_b, "peer-b");
    let ops_a = Arc::new(Mutex::new(Vec::new()));
    let ops_b = Arc::new(Mutex::new(Vec::new()));
    let agent_a_task = spawn_mock_agent_socket(&agent_a, ops_a.clone());
    let agent_b_task = spawn_mock_agent_socket(&agent_b, ops_b.clone());

    let mut profile_a = fixture.config["verifier"].clone();
    profile_a["opaque_default"] = json!(true);
    profile_a["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    let mut profile_b = fixture.config["verifier"].clone();
    profile_b["service"] = json!(second_binding.service);
    profile_b["issuer"] = json!(second_binding.issuer);
    profile_b["subject"] = json!(second_binding.subject);
    profile_b["hosted_client"] = json!(second_binding.hosted_client);
    profile_b["required_scopes"] = json!(["identity:read"]);

    fixture.config.as_object_mut().unwrap().remove("verifier");
    fixture.config["verifier_profiles"] = json!([profile_a, profile_b]);
    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["events"] =
        json!({"grant_id": "grant", "key_file": key_file, "dispatch_timeout_ms": 13000});
    fixture.config["messaging"] = json!({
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
        "submission_timeout_ms": 1000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });

    let token_b = {
        let mut tokens = fixture.tokens.lock().unwrap();
        tokens.get_mut("good-token").unwrap()["scope"] = json!("identity:read events:subscribe");
        let mut claims = tokens["good-token"].clone();
        claims["iss"] = json!(second_binding.issuer);
        claims["sub"] = json!(second_binding.subject);
        claims["client_id"] = json!(second_binding.hosted_client);
        claims["scope"] = json!("identity:read");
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

    // Seed one custody item in peer-b's mailbox; gateway must never see it.
    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        connection
            .execute(
                "INSERT INTO custody_items(
                    bus, upstream_id, event_id, grant_id, grant_revision,
                    mailbox, owner, origin, text, envelope, in_reply_to,
                    fingerprint, received_at, expires_at, held
                ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, ?10, ?11, ?12, 1)",
                rusqlite::params![
                    "bus",
                    "up-b-1",
                    "evt-peer-b-1",
                    "grant-b",
                    2_i64,
                    "peer-b@bus",
                    "peer-b-owner",
                    "sender@bus",
                    "secret for peer-b",
                    "fp-b-1",
                    now,
                    now + 3600
                ],
            )
            .unwrap();
    }

    // Peer A's inbox and read cannot see peer-b's custody item.
    let (status, inbox_a, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inbox_a["result"]["structuredContent"]["items"], json!([]));

    let (status, read_a, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"xmsg_read_message","arguments":{"message_id":"evt-peer-b-1"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!read_a.to_string().contains("secret for peer-b"));
    assert_eq!(
        read_a["result"]["structuredContent"]["state"],
        json!("not_found")
    );

    // Peer B's xmsg_list hits peer-b's agent_socket, never gateway's.
    let (status, _, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ops_a.lock().unwrap().len(), 0);
    assert_eq!(ops_b.lock().unwrap().len(), 1);

    // Peer A's xmsg_list hits gateway's agent_socket, never peer-b's.
    let (status, _, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ops_a.lock().unwrap().len(), 1);
    assert_eq!(ops_b.lock().unwrap().len(), 1);

    reg_a_task.abort();
    reg_b_task.abort();
    agent_a_task.abort();
    agent_b_task.abort();
}

#[tokio::test]
async fn unmapped_principal_is_refused_before_any_read_or_effect() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    let mut unmapped_binding = fixture.binding.clone();
    unmapped_binding.service = "unmapped-peer".into();
    unmapped_binding.issuer = "https://unmapped-issuer.example/".into();
    unmapped_binding.subject = "unmapped-owner".into();
    unmapped_binding.hosted_client = "unmapped-client".into();
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
        store.enroll("unmapped-grant", &unmapped_binding).unwrap();
        store.set_enabled("unmapped-grant", 1, true).unwrap();
    }

    let reg_sock = directory.join("register.sock");
    let agent_sock = directory.join("agent.sock");
    let reg_task = spawn_mock_register_socket(&reg_sock, "gateway");
    let ops = Arc::new(Mutex::new(Vec::new()));
    let agent_task = spawn_mock_agent_socket(&agent_sock, ops.clone());

    let mut profile_a = fixture.config["verifier"].clone();
    profile_a["opaque_default"] = json!(true);
    profile_a["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    let mut profile_unmapped = fixture.config["verifier"].clone();
    profile_unmapped["service"] = json!(unmapped_binding.service);
    profile_unmapped["issuer"] = json!(unmapped_binding.issuer);
    profile_unmapped["subject"] = json!(unmapped_binding.subject);
    profile_unmapped["hosted_client"] = json!(unmapped_binding.hosted_client);
    profile_unmapped["required_scopes"] = json!(["identity:read", "events:subscribe"]);

    fixture.config.as_object_mut().unwrap().remove("verifier");
    fixture.config["verifier_profiles"] = json!([profile_a, profile_unmapped]);
    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["events"] = json!({
        "grant_id": "unmapped-grant",
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
    fixture.config["messaging"] = json!({
        "peers": [xmsg_peer_config("gateway", &reg_sock, &agent_sock)],
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 604800,
            "svc_queue_cap": 1000,
            "dedup_lifetime_secs": 604800,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 1000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });

    let unmapped_token = {
        let mut tokens = fixture.tokens.lock().unwrap();
        let mut claims = tokens["good-token"].clone();
        claims["iss"] = json!(unmapped_binding.issuer);
        claims["sub"] = json!(unmapped_binding.subject);
        claims["client_id"] = json!(unmapped_binding.hosted_client);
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

    for call in [
        Fixture::call(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xmsg_read_message","arguments":{"message_id":"evt-1"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xmsg_read_attachment","arguments":{"message_id":"evt-1","index":0}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"xmsg_ack","arguments":{"message_id":"evt-1"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"xmsg_message_status","arguments":{"request_id":"req-1"}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"xmsg_send","arguments":{"to":"peer@bus","text":"hi","request_id":"req-2"}}}),
        json!({"jsonrpc":"2.0","id":9,"method":"events/list","params":{}}),
        json!({"jsonrpc":"2.0","id":10,"method":"events/subscribe","params":{"callback_url":"https://cb.example/hook","events":["message.received"]}}),
        json!({"jsonrpc":"2.0","id":11,"method":"events/unsubscribe","params":{"subscription_id":"sub-1"}}),
    ] {
        let (status, _, _) = request(&serving, &unmapped_token, call.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "expected 403 for {call}");
    }
    assert_eq!(ops.lock().unwrap().len(), 0);

    reg_task.abort();
    agent_task.abort();
}
