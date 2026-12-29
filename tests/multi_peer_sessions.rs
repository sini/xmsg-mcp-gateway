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
use serde_json::{json, Value};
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
                    "nodes": [{"node": "bus", "status": "ok"}],
                    "recipients": [{"address": "receiver@bus", "node": "bus", "kind": "service", "harness": "svc", "status": "live", "user": "fixture"}],
                    "total": 1,
                    "truncated": false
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
async fn two_remote_profiles_with_unmatched_service_and_single_xmsg_are_refused_at_startup() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    let second_binding = xmsg_mcp_gateway::grants::Binding {
        service: "peer-unmatched".into(),
        issuer: "https://issuer.example/peer-unmatched".into(),
        resource: fixture.binding.resource.clone(),
        subject: "subject-unmatched".into(),
        hosted_client: "client-unmatched".into(),
    };
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
        store.enroll("grant-unmatched", &second_binding).unwrap();
        store.set_enabled("grant-unmatched", 1, true).unwrap();
        store
            .set_outbound_policy("grant", 2, &send_policy())
            .unwrap();
        store
            .set_outbound_policy("grant-unmatched", 2, &send_policy())
            .unwrap();
    }

    let reg_a = directory.join("reg-a.sock");
    let reg_b = directory.join("reg-b.sock");
    let agent_a = directory.join("agent-a.sock");
    let agent_b = directory.join("agent-b.sock");
    let reg_a_task = spawn_mock_register_socket(&reg_a, "gateway");
    let reg_b_task = spawn_mock_register_socket(&reg_b, "peer-unmatched");
    let agent_a_task = spawn_mock_agent_socket(&agent_a, Arc::new(Mutex::new(Vec::new())));
    let agent_b_task = spawn_mock_agent_socket(&agent_b, Arc::new(Mutex::new(Vec::new())));

    let mut profile_a = fixture.config["verifier"].clone();
    profile_a["opaque_default"] = json!(true);
    profile_a["required_scopes"] = json!(["identity:read"]);
    let mut profile_b = fixture.config["verifier"].clone();
    profile_b["service"] = json!(second_binding.service);
    profile_b["issuer"] = json!(second_binding.issuer);
    profile_b["subject"] = json!(second_binding.subject);
    profile_b["hosted_client"] = json!(second_binding.hosted_client);
    profile_b["required_scopes"] = json!(["identity:read"]);

    fixture.config.as_object_mut().unwrap().remove("verifier");
    fixture.config["verifier_profiles"] = json!([profile_a, profile_b]);
    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["messaging"] = json!({
        "xmsg": xmsg_peer_config("gateway", &reg_a, &agent_a),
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
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    assert!(
        Serving::from_owner_file(&fixture.config_file)
            .await
            .is_err(),
        "two remote profiles with one unmatched service and single messaging.xmsg must be refused"
    );

    // Adding the matching peer session allows startup and routes each caller to its own session.
    fixture.config["messaging"]["peers"] =
        json!([xmsg_peer_config("peer-unmatched", &reg_b, &agent_b)]);
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let token_b = {
        let mut tokens = fixture.tokens.lock().unwrap();
        tokens.get_mut("good-token").unwrap()["scope"] = json!("identity:read");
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
    let (status_a, body_a, _) = request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}),
    )
    .await;
    assert_eq!(status_a, StatusCode::OK);
    assert_eq!(body_a["result"]["isError"], false, "{body_a}");

    let (status_b, body_b, _) = request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}),
    )
    .await;
    assert_eq!(status_b, StatusCode::OK);
    assert_eq!(body_b["result"]["isError"], false, "{body_b}");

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
        "grant_id": "grant",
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

    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    assert!(
        Serving::from_owner_file(&fixture.config_file)
            .await
            .is_err(),
        "unmapped remote profile with messaging.peers must be refused at startup"
    );

    reg_task.abort();
    agent_task.abort();
}

#[derive(Clone, Default)]
struct OutcomeCapture(Arc<Mutex<Vec<std::collections::BTreeMap<String, String>>>>);

impl tracing::Subscriber for OutcomeCapture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Fields(std::collections::BTreeMap<String, String>);
        impl tracing::field::Visit for Fields {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.insert(field.name().into(), value.into());
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.insert(field.name().into(), format!("{value:?}"));
            }
        }
        let mut fields = Fields(Default::default());
        fields
            .0
            .insert("__target".into(), event.metadata().target().to_owned());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
}

async fn captured_peer_request(
    serving: &Serving,
    token: &str,
    body: Value,
) -> (
    StatusCode,
    Value,
    Vec<std::collections::BTreeMap<String, String>>,
) {
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;
    use tracing::instrument::WithSubscriber;

    let capture = OutcomeCapture::default();
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "gateway.example")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = serving
        .router()
        .oneshot(req)
        .with_subscriber(capture.clone())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 100_000).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let events = capture.0.lock().unwrap().clone();
    (status, value, events)
}

#[tokio::test]
async fn multi_peer_read_and_list_outcomes_name_authenticated_service_without_secrets() {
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
    profile_b["required_scopes"] = json!(["identity:read", "events:subscribe"]);

    fixture.config.as_object_mut().unwrap().remove("verifier");
    fixture.config["verifier_profiles"] = json!([profile_a, profile_b]);
    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["events"] =
        json!({"grants": ["grant", "grant-b"], "key_file": key_file, "dispatch_timeout_ms": 13000});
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

    // Seed custody items with planted secrets in message text, subject, and URL.
    {
        let connection = rusqlite::Connection::open(&fixture.store_file).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        for (up_id, evt_id, gid, mailbox, owner, text, subject, url, fp) in [
            (
                "up-a-secret-id",
                "evt-a-secret-id",
                "grant",
                "gateway@bus",
                "owner",
                "CANARY_TEXT_SECRET_A",
                "CANARY_SUBJECT_SECRET_A",
                "https://secret.example/CANARY_URL_SECRET_A",
                "fp-a-1",
            ),
            (
                "up-b-secret-id",
                "evt-b-secret-id",
                "grant-b",
                "peer-b@bus",
                "peer-b-owner",
                "CANARY_TEXT_SECRET_B",
                "CANARY_SUBJECT_SECRET_B",
                "https://secret.example/CANARY_URL_SECRET_B",
                "fp-b-1",
            ),
        ] {
            let envelope = json!({ "subject": subject, "url": url }).to_string();
            connection
                .execute(
                    "INSERT INTO custody_items(
                        bus, upstream_id, event_id, grant_id, grant_revision,
                        mailbox, owner, origin, text, envelope, in_reply_to,
                        fingerprint, received_at, expires_at, held
                    ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11, ?12, ?13, 1)",
                    rusqlite::params![
                        "bus",
                        up_id,
                        evt_id,
                        gid,
                        3_i64,
                        mailbox,
                        owner,
                        "\"sender@bus\"",
                        text,
                        envelope,
                        fp,
                        now,
                        now + 3600
                    ],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO event_authorizations(event_id, acceptance_class, dispatch_revision) VALUES(?1, 'current', 3)",
                    [evt_id],
                )
                .unwrap();
        }
    }

    let assert_peer_outcome = |events: &[std::collections::BTreeMap<String, String>],
                               expected_service: &str,
                               other_service: &str,
                               expected_op: &str| {
        let stripped: Vec<_> = events
            .iter()
            .map(|e| {
                e.iter()
                    .filter(|(k, _)| k.as_str() != "__target")
                    .collect::<std::collections::BTreeMap<_, _>>()
            })
            .collect();
        let log_text = format!("{stripped:?}");
        for forbidden in [
            "CANARY_TEXT_SECRET_A",
            "CANARY_SUBJECT_SECRET_A",
            "CANARY_URL_SECRET_A",
            "CANARY_TEXT_SECRET_B",
            "CANARY_SUBJECT_SECRET_B",
            "CANARY_URL_SECRET_B",
            "https://secret.example",
            "up-a-secret-id",
            "evt-a-secret-id",
            "up-b-secret-id",
            "evt-b-secret-id",
            "good-token",
            &token_b,
            "not_found",
            "\"found\"",
            other_service,
        ] {
            assert!(
                !log_text.contains(forbidden),
                "log leaked forbidden data `{forbidden}`: {log_text}"
            );
        }
        let outcomes: Vec<_> = events
            .iter()
            .filter(|e| {
                e.get("__target").map(String::as_str) == Some("gateway_dispatch")
                    && e.contains_key("class")
            })
            .collect();
        assert_eq!(
            outcomes.len(),
            1,
            "expected exactly one gateway_dispatch outcome: {log_text}"
        );
        assert_eq!(
            outcomes[0].get("service").map(String::as_str),
            Some(expected_service)
        );
        assert_eq!(
            outcomes[0].get("operation").map(String::as_str),
            Some(expected_op)
        );
        assert_eq!(
            outcomes[0].get("class").map(String::as_str),
            Some("success")
        );
        assert_eq!(outcomes[0].get("kind").map(String::as_str), Some("ok"));
    };

    // 1. xmsg_list as gateway
    let (status, list_a, events) = captured_peer_request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"xmsg_list","arguments":{"node":"https://secret.example/CANARY_URL_SECRET_A"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_a["result"]["isError"], false, "{list_a}");
    assert_peer_outcome(&events, "gateway", "peer-b", "xmsg_list");

    // 2. xmsg_list as peer-b
    let (status, list_b, events) = captured_peer_request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"xmsg_list","arguments":{}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_b["result"]["isError"], false, "{list_b}");
    assert_peer_outcome(&events, "peer-b", "gateway", "xmsg_list");

    // 3. xmsg_read_message as gateway (found)
    let (status, read_a, events) = captured_peer_request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"xmsg_read_message","arguments":{"message_id":"up-a-secret-id"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        read_a["result"]["structuredContent"]["state"],
        json!("found")
    );
    assert_peer_outcome(&events, "gateway", "peer-b", "xmsg_read_message");

    // 4. xmsg_read_message as gateway (not found - attempts to read peer-b's message)
    let (status, read_a_miss, events) = captured_peer_request(
        &serving,
        "good-token",
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xmsg_read_message","arguments":{"message_id":"up-b-secret-id"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        read_a_miss["result"]["structuredContent"]["state"],
        json!("not_found")
    );
    assert_peer_outcome(&events, "gateway", "peer-b", "xmsg_read_message");

    // 5. xmsg_read_message as peer-b (found)
    let (status, read_b, events) = captured_peer_request(
        &serving,
        &token_b,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"xmsg_read_message","arguments":{"message_id":"up-b-secret-id"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        read_b["result"]["structuredContent"]["state"],
        json!("found")
    );
    assert_peer_outcome(&events, "peer-b", "gateway", "xmsg_read_message");

    reg_a_task.abort();
    reg_b_task.abort();
    agent_a_task.abort();
    agent_b_task.abort();
}

#[tokio::test]
async fn single_remote_profile_with_unmatched_messaging_peers_is_refused_at_startup() {
    let mut fixture = Fixture::new();
    let directory = fixture.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = directory.join("events-key");
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        migrate_all(&mut store, &key_file);
    }

    let reg_sock = directory.join("reg-other.sock");
    let agent_sock = directory.join("agent-other.sock");
    let reg_task = spawn_mock_register_socket(&reg_sock, "other-peer");
    let agent_task = spawn_mock_agent_socket(&agent_sock, Arc::new(Mutex::new(Vec::new())));

    let mut profile = fixture.config["verifier"].clone();
    profile["opaque_default"] = json!(true);
    profile["required_scopes"] = json!(["identity:read"]);

    fixture.config.as_object_mut().unwrap().remove("verifier");
    fixture.config["verifier_profiles"] = json!([profile]);
    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["messaging"] = json!({
        "peers": [xmsg_peer_config("other-peer", &reg_sock, &agent_sock)],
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
    std::fs::write(&fixture.config_file, fixture.config.to_string()).unwrap();

    assert!(
        Serving::from_owner_file(&fixture.config_file)
            .await
            .is_err(),
        "single remote profile with unmatched messaging.peers must be refused at startup"
    );

    reg_task.abort();
    agent_task.abort();
}
