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

fn spawn_mock_register_socket_with_deliveries(
    socket: &Path,
    service: &str,
    deliveries: Arc<Mutex<Vec<serde_json::Value>>>,
    acked: Arc<Mutex<Vec<String>>>,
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
                    let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                    if req.get("action").and_then(|v| v.as_str()) == Some("ack")
                        || req.get("ack").is_some()
                    {
                        if let Some(id) = req
                            .get("messageId")
                            .or_else(|| req.get("message_id"))
                            .and_then(|v| v.as_str())
                        {
                            acked.lock().unwrap().push(id.to_owned());
                        }
                        stream
                            .get_mut()
                            .write_all(b"{\"status\":\"ok\"}\n")
                            .await
                            .unwrap();
                        continue;
                    }
                    let next = {
                        let mut queue = deliveries.lock().unwrap();
                        if queue.is_empty() {
                            None
                        } else {
                            Some(queue.remove(0))
                        }
                    };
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
                if stream.read_line(&mut line).await.unwrap() == 0 {
                    return;
                }
                stream
                    .get_mut()
                    .write_all(b"{\"status\":\"ok\",\"sessions\":[]}\n")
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
async fn multi_peer_events_and_custody_intake_are_per_grant() {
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
    let deliveries_a = Arc::new(Mutex::new(Vec::new()));
    let deliveries_b = Arc::new(Mutex::new(Vec::new()));
    let acked_a = Arc::new(Mutex::new(Vec::new()));
    let acked_b = Arc::new(Mutex::new(Vec::new()));
    let reg_a_task = spawn_mock_register_socket_with_deliveries(
        &reg_a,
        "gateway",
        deliveries_a.clone(),
        acked_a.clone(),
    );
    let reg_b_task = spawn_mock_register_socket_with_deliveries(
        &reg_b,
        "peer-b",
        deliveries_b.clone(),
        acked_b.clone(),
    );
    let agent_a_task = spawn_mock_agent_socket(&agent_a);
    let agent_b_task = spawn_mock_agent_socket(&agent_b);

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
    fixture.config["events"] = json!({
        "grants": ["grant", "grant-b"],
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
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

    // Both peers expose Events capability and per-peer events_status.
    for (token, svc) in [("good-token", "gateway"), (token_b.as_str(), "peer-b")] {
        let (status, init, _) = request(
            &serving,
            token,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(init["result"]["capabilities"].get("events").is_some());

        let (status, ident, _) = request(&serving, token, Fixture::call()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ident["result"]["structuredContent"]["service"], svc);
        assert!(ident["result"]["structuredContent"]
            .get("events_status")
            .is_some());

        let (status, _, _) = request(
            &serving,
            token,
            json!({"jsonrpc":"2.0","id":2,"method":"events/list","params":{}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Seed one custody item for peer-b under grant-b and one for gateway under grant.
    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        for (evt, mailbox, owner, gid, text, fp) in [
            (
                "evt-a-1",
                "gateway@bus",
                "owner",
                "grant",
                "hello gateway",
                "fp-a",
            ),
            (
                "evt-b-1",
                "peer-b@bus",
                "peer-b-owner",
                "grant-b",
                "hello peer-b",
                "fp-b",
            ),
        ] {
            connection
                .execute(
                    "INSERT INTO custody_items(
                        bus, upstream_id, event_id, grant_id, grant_revision,
                        mailbox, owner, origin, text, envelope, in_reply_to,
                        fingerprint, received_at, expires_at, held
                    ) VALUES(?1, ?2, ?3, ?4, 3, ?5, ?6, '\"sender@bus\"', ?7, NULL, NULL, ?8, ?9, ?10, 1)",
                    rusqlite::params![
                        "bus",
                        format!("up-{evt}"),
                        evt,
                        gid,
                        mailbox,
                        owner,
                        text,
                        fp,
                        now,
                        now + 3600
                    ],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO event_authorizations(event_id, acceptance_class, dispatch_revision) VALUES(?1, 'current', 3)",
                    [evt],
                )
                .unwrap();
            connection
                .execute("INSERT INTO event_occurrences(event_id) VALUES(?1)", [evt])
                .unwrap();
            connection
                .execute(
                    "INSERT INTO custody_outbox(event_id, state, attempts, next_attempt) VALUES(?1, 'pending', 0, 0)",
                    [evt],
                )
                .unwrap();
        }
    }

    // Each peer sees only its own custody item and can ack only its own event.
    let (status, inbox_b, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items_b = inbox_b["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap_or_else(|| panic!("unexpected inbox_b: {inbox_b}"));
    assert_eq!(items_b.len(), 1);
    assert_eq!(items_b[0]["message_id"], "up-evt-b-1");

    // Cross-peer ack is refused / not accepted (gateway cannot ack peer-b's event).
    let (status, ack_cross, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xmsg_ack","arguments":{"message_id":"up-evt-b-1"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(
        ack_cross["result"]["structuredContent"]["state"],
        json!("observed")
    );

    // Peer B acks its own event.
    let (status, ack_b, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"xmsg_ack","arguments":{"message_id":"up-evt-b-1"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        ack_b["result"]["structuredContent"]["state"],
        json!("observed")
    );

    reg_a_task.abort();
    reg_b_task.abort();
    agent_a_task.abort();
    agent_b_task.abort();
}

#[tokio::test]
async fn kill_switch_fence_stops_new_work_and_releases_no_buffered_rows() {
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
    let deliveries_a = Arc::new(Mutex::new(Vec::new()));
    let deliveries_b = Arc::new(Mutex::new(Vec::new()));
    let acked_a = Arc::new(Mutex::new(Vec::new()));
    let acked_b = Arc::new(Mutex::new(Vec::new()));
    let reg_a_task = spawn_mock_register_socket_with_deliveries(
        &reg_a,
        "gateway",
        deliveries_a.clone(),
        acked_a.clone(),
    );
    let reg_b_task = spawn_mock_register_socket_with_deliveries(
        &reg_b,
        "peer-b",
        deliveries_b.clone(),
        acked_b.clone(),
    );
    let agent_a_task = spawn_mock_agent_socket(&agent_a);
    let agent_b_task = spawn_mock_agent_socket(&agent_b);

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
    fixture.config["events"] = json!({
        "grants": ["grant", "grant-b"],
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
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

    // Seed buffered outbox row and active subscription for gateway (`grant`), plus a durable receipt in outbound_reservations.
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
                ) VALUES('bus', 'up-a-buf', 'evt-a-buf', 'grant', 3, 'gateway@bus', 'owner', 'sender@bus', 'buffered text', NULL, NULL, 'fp-buf', ?1, ?2, 1)",
                rusqlite::params![now, now + 3600],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO custody_outbox(event_id, state, attempts, next_attempt) VALUES('evt-a-buf', 'pending', 0, 0)",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO event_occurrences(event_id) VALUES('evt-a-buf')",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO event_authorizations(event_id, acceptance_class, dispatch_revision) VALUES('evt-a-buf', 'current', 3)",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO event_subscriptions(
                    id, owner_key, service, issuer, resource, subject, hosted_client,
                    bus, mailbox, grant_id, grant_revision, generation, expires, url,
                    secret, old_secret, bearer, rotation_until, callback_cursor, status
                ) VALUES(
                    'sub-a', 'owner-a', 'gateway', ?1, ?2, 'owner', 'hosted-client',
                    'bus', 'gateway@bus', 'grant', 3, 1, ?3, 'https://cb.example/a',
                    X'00', NULL, X'00', 0, 'cursor-a', 'active'
                )",
                rusqlite::params![fixture.binding.issuer, fixture.binding.resource, now + 3600],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO outbound_reservations(
                    owner, operation, request_id, payload_hash, sender,
                    grant_id, grant_revision, idempotency_key, target, correlation,
                    framed_text, created_at, retry_until, state, receipt,
                    submission_revision, revision_changed
                ) VALUES(
                    'owner', 'send', 'req-a-1', 'digest-a', 'gateway@bus',
                    'grant', 3, 'idem-a-1', 'receiver@bus', NULL,
                    'hi', ?1, ?2, 'confirmed', 'rcpt-a-1',
                    3, 0
                )",
                rusqlite::params![now, now + 3600],
            )
            .unwrap();
    }

    // Kill-switch: disable gateway's grant.
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        store.set_enabled("grant", 3, false).unwrap();
    }

    // 1. New work for gateway is refused immediately.
    for call in [
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"xmsg_ack","arguments":{"message_id":"evt-a-buf"}}}),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"xmsg_message_status","arguments":{"request_id":"req-a-1"}}}),
        json!({"jsonrpc":"2.0","id":13,"method":"events/list","params":{}}),
    ] {
        let (status, _, _) = request(&serving, "good-token", call.clone()).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "expected 403 after disable for {call}"
        );
    }

    // 2. Buffered custody_outbox row for disabled grant is NOT released by the live event worker.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        let state: String = connection
            .query_row(
                "SELECT state FROM custody_outbox WHERE event_id='evt-a-buf'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            state, "held",
            "buffered row must stay held and not be released or reattributed"
        );
    }

    // 3. Peer B continues unaffected and cannot reconcile/reattribute gateway's durable receipt.
    let (status, inbox_b, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inbox_b["result"]["structuredContent"]["items"], json!([]));

    let (status, status_b, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"xmsg_message_status","arguments":{"request_id":"req-a-1"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        status_b["result"]["structuredContent"]["state"],
        json!("not_found")
    );
    assert!(!status_b.to_string().contains("rcpt-a-1"));

    reg_a_task.abort();
    reg_b_task.abort();
    agent_a_task.abort();
    agent_b_task.abort();
}

#[tokio::test]
async fn two_peers_on_as_store_with_cutover_restart_and_rollback_to_one() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    fixture::private_file(&key_file, &[11; 32]);
    let key = xmsg_mcp_gateway::event_store::EventKey::load(&key_file).unwrap();

    let mut second_binding = fixture.binding.clone();
    second_binding.service = "peer-b".into();
    second_binding.subject = "user-b".into();
    second_binding.hosted_client = "client-b".into();

    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        store.migrate_profiles().unwrap();
        store.migrate_custody().unwrap();
        store.migrate_outbound().unwrap();
        store.migrate_events(&key).unwrap();
        store.migrate_retirement().unwrap();
        store.migrate_outbound_owner().unwrap();
        store.migrate_authorization_server().unwrap();
        store.enroll("grant-b", &second_binding).unwrap();
        store.set_enabled("grant-b", 1, true).unwrap();
    }

    let reg_a = directory.join("register-a.sock");
    let agent_a = directory.join("agent-a.sock");
    let reg_b = directory.join("register-b.sock");
    let agent_b = directory.join("agent-b.sock");
    let deliveries_a = Arc::new(Mutex::new(vec![json!({
        "action": "deliver",
        "messageId": "up-a-1",
        "fromName": "sender",
        "text": "hello peer a",
        "envelope": "env",
        "origin": {"id": null, "service": "sender", "node": "bus"},
        "inReplyTo": null
    })]));
    let acked_a = Arc::new(Mutex::new(Vec::new()));
    let deliveries_b = Arc::new(Mutex::new(vec![json!({
        "action": "deliver",
        "messageId": "up-b-1",
        "fromName": "sender",
        "text": "hello peer b",
        "envelope": "env",
        "origin": {"id": null, "service": "sender", "node": "bus"},
        "inReplyTo": null
    })]));
    let acked_b = Arc::new(Mutex::new(Vec::new()));

    let reg_a_task = spawn_mock_register_socket_with_deliveries(
        &reg_a,
        "gateway",
        deliveries_a.clone(),
        acked_a.clone(),
    );
    let reg_b_task = spawn_mock_register_socket_with_deliveries(
        &reg_b,
        "peer-b",
        deliveries_b.clone(),
        acked_b.clone(),
    );
    let agent_a_task = spawn_mock_agent_socket(&agent_a);
    let agent_b_task = spawn_mock_agent_socket(&agent_b);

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
    fixture.config["verifier_profiles"] = json!([profile_a.clone(), profile_b]);
    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["events"] = json!({
        "grants": ["grant", "grant-b"],
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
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
        claims["scope"] = json!("identity:read events:subscribe");
        let token = format!(
            "e30.{}.signature",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        tokens.insert(token.clone(), claims);
        token
    };
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    // 1. Both peers on AS-migrated store without cutover: each receives its first message and stays available.
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if acked_a.lock().unwrap().as_slice() == ["up-a-1"]
                && acked_b.lock().unwrap().as_slice() == ["up-b-1"]
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("both peers must receive and ack their first message");

    let (status_a, inbox_a, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status_a, StatusCode::OK);
    assert_eq!(
        inbox_a["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let (status_b, inbox_b, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status_b, StatusCode::OK);
    assert_eq!(
        inbox_b["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(serving);

    // 2. Record a cutover marker for gateway (`grant -> grant-a2`) and restart with BOTH peers.
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        store.set_enabled("grant", 2, false).unwrap();
        store.enroll("grant-a2", &fixture.binding).unwrap();
        store.set_enabled("grant-a2", 1, true).unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&fixture.store_file).unwrap();
        conn.execute(
            "INSERT INTO events_cutover(from_grant, to_grant, at, operator, reason, abandoned)
             VALUES('grant', 'grant-a2', 1000, 'op', 'rotate', 0)",
            [],
        )
        .unwrap();
    }
    fixture.config["events"]["grants"] = json!(["grant-a2", "grant-b"]);
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let serving_cutover = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let (status_b2, inbox_b2, _) = request(
        &serving_cutover,
        &token_b,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status_b2, StatusCode::OK);
    assert_eq!(
        inbox_b2["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    drop(serving_cutover);

    // 3. Roll back to ONE peer (`grant-a2` only) by disabling `grant-b` while keeping its profile and `messaging.peers` entry:
    //    startup succeeds, peer-a identity & inbox work, peer-b gets 403, and peer-b's rows stay ignored and unattributed.
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        store.set_enabled("grant-b", 2, false).unwrap();
    }
    fixture.config["events"] = json!({
        "grant_id": "grant-a2",
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let serving_one = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let (status_id_a, _, _) = request(&serving_one, "good-token", Fixture::call()).await;
    assert_eq!(status_id_a, StatusCode::OK);
    let (status_one, inbox_one, _) = request(
        &serving_one,
        "good-token",
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status_one, StatusCode::OK);
    assert!(!inbox_one.to_string().contains("up-b-1"));

    let (status_id_b, _, _) = request(&serving_one, &token_b, Fixture::call()).await;
    assert_eq!(status_id_b, StatusCode::FORBIDDEN);
    let (status_inbox_b, _, _) = request(
        &serving_one,
        &token_b,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"xmsg_inbox","arguments":{}}}),
    )
    .await;
    assert_eq!(status_inbox_b, StatusCode::FORBIDDEN);

    reg_a_task.abort();
    reg_b_task.abort();
    agent_a_task.abort();
    agent_b_task.abort();
}
