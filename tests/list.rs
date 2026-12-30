#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod fixture;
#[path = "common/outbound_observer.rs"]
mod observer;
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use xmsg::client::ListResult;
use xmsg_mcp_gateway::{
    grants::Store,
    outbound::{self, ListArguments, Permission, Policy},
    serving::Serving,
};

struct ListBus {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    list_calls: Arc<AtomicUsize>,
    list_delay: Arc<Mutex<std::time::Duration>>,
    list_frames: Arc<Mutex<Vec<Value>>>,
    list_response: Arc<Mutex<Value>>,
    sent_frames: Arc<Mutex<Vec<Value>>>,
    refuse_strict: Arc<AtomicBool>,
    reply_frames: Arc<Mutex<Vec<Value>>>,
    list_gate: Arc<Mutex<Option<Arc<ListGate>>>>,
}

#[derive(Default)]
struct ListGate {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl Drop for ListBus {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn setup_list_bus(policy: Policy) -> (fixture::Fixture, ListBus) {
    setup_list_bus_with_paging(policy, false).await
}

async fn setup_list_bus_with_paging(policy: Policy, page: bool) -> (fixture::Fixture, ListBus) {
    let mut fixture = fixture::Fixture::new();
    let directory = fixture.keys._directory.path();
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut store = Store::open(&fixture.store_file).unwrap();
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store.migrate_retirement().unwrap();
    store.migrate_outbound_owner().unwrap();
    store.set_outbound_policy("grant", 2, &policy).unwrap();

    let register = directory.join("register.sock");
    let agent = directory.join("agent.sock");
    let service_listener = UnixListener::bind(&register).unwrap();
    let agent_listener = UnixListener::bind(&agent).unwrap();
    for socket in [&register, &agent] {
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let service_task = tokio::spawn(async move {
        let mut children = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = service_listener.accept().await.unwrap();
            children.spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                stream
                    .get_mut()
                    .write_all(
                        format!(
                            "{}\n",
                            json!({
                                "status": "ok",
                                "address": "gateway@bus",
                                "node": "bus",
                                "reply_ttl_secs": 604800,
                                "idempotency_ttl_secs": 604800,
                                "svc_queue_cap": 1000,
                                "max_body_bytes": 65536
                            })
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                loop {
                    line.clear();
                    if stream.read_line(&mut line).await.unwrap() == 0 {
                        break;
                    }
                    let frame: Value = serde_json::from_str(&line).unwrap();
                    let response = match frame["action"].as_str().unwrap() {
                        "poll" => json!({"action": "timeout"}),
                        "ack" => json!({"status": "ok"}),
                        other => panic!("unexpected service action {other}"),
                    };
                    stream
                        .get_mut()
                        .write_all(format!("{response}\n").as_bytes())
                        .await
                        .unwrap();
                }
            });
        }
    });

    let list_calls = Arc::new(AtomicUsize::new(0));
    let list_calls_counter = list_calls.clone();
    let list_frames = Arc::new(Mutex::new(Vec::new()));
    let list_frame_sink = list_frames.clone();
    let list_response = Arc::new(Mutex::new(json!({
        "status": "ok",
        "nodes": [
            {"node": "node", "status": "ok"},
            {"node": "peer.node", "status": "ok"},
            {"node": "down.node", "status": "unreachable: connection refused"}
        ],
        "recipients": [
            {
                "address": "alpha@node",
                "node": "node",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "alice",
                "label": "internal-label"
            },
            {
                "address": "beta@peer.node",
                "node": "peer.node",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "bob"
            },
            {
                "address": "unpermitted@node",
                "node": "node",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "mallory"
            },
            {
                "address": "session@node",
                "node": "node",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "alice"
            }
        ],
        "total": 4,
        "truncated": false
    })));
    let response_source = list_response.clone();
    let list_delay = Arc::new(Mutex::new(std::time::Duration::ZERO));
    let delay_source = list_delay.clone();
    let sent_frames = Arc::new(Mutex::new(Vec::new()));
    let sent_sink = sent_frames.clone();
    let refuse_strict = Arc::new(AtomicBool::new(false));
    let strict_refusal = refuse_strict.clone();
    let reply_frames = Arc::new(Mutex::new(Vec::new()));
    let reply_sink = reply_frames.clone();
    let list_gate: Arc<Mutex<Option<Arc<ListGate>>>> = Arc::new(Mutex::new(None));
    let gate_source = list_gate.clone();

    let agent_task = tokio::spawn(async move {
        loop {
            let (stream, _) = agent_listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let frame: Value = serde_json::from_str(&line).unwrap();
            let response = match frame["action"].as_str().unwrap() {
                "list" => {
                    list_calls_counter.fetch_add(1, Ordering::SeqCst);
                    let gate = gate_source.lock().unwrap().take();
                    if let Some(gate) = gate {
                        gate.entered.notify_one();
                        gate.release.notified().await;
                    }
                    let delay = *delay_source.lock().unwrap();
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let mut response = response_source.lock().unwrap().clone();
                    if page {
                        let rows = response["recipients"].as_array_mut().unwrap();
                        rows.retain(|row| {
                            frame["kind"]
                                .as_str()
                                .is_none_or(|kind| row["kind"] == kind)
                                && frame["tag"].as_str().is_none_or(|tag| {
                                    row["tags"]
                                        .as_array()
                                        .unwrap()
                                        .iter()
                                        .any(|item| item == tag)
                                })
                        });
                        rows.sort_by_key(|row| std::cmp::Reverse(row["registered_at"].as_i64()));
                        let total = rows.len();
                        let limit = frame["limit"].as_u64().unwrap_or(50) as usize;
                        rows.truncate(limit);
                        response["total"] = json!(total);
                        response["truncated"] = json!(total > limit);
                    }
                    list_frame_sink.lock().unwrap().push(frame);
                    response
                }
                "send" | "send_service" => {
                    let mut guard = sent_sink.lock().unwrap();
                    let idx = guard.len() + 1;
                    let address = frame["to"].clone();
                    let refused =
                        frame["action"] == "send_service" && strict_refusal.load(Ordering::SeqCst);
                    guard.push(frame);
                    if refused {
                        json!({"status": "error", "error": "not_found"})
                    } else {
                        json!({
                            "status": "ok",
                            "message_id": format!("01ARZ3NDEKTSV4RRFFQ69G5S{idx:02}"),
                            "address": address,
                            "outcome": "delivered"
                        })
                    }
                }
                "reply" => {
                    let mut guard = reply_sink.lock().unwrap();
                    let idx = guard.len() + 1;
                    let message_id = frame["message_id"].clone();
                    let text = frame["text"].clone();
                    guard.push(frame);
                    json!({
                        "status": "ok",
                        "reply": {
                            "seq": idx as i64,
                            "messageId": message_id,
                            "createdAt": 1000 + idx as i64,
                            "replierSessionId": "gateway",
                            "text": text,
                            "pushOutcome": "delivered",
                            "pushedMessageId": format!("01ARZ3NDEKTSV4RRFFQ69G5R{idx:02}")
                        }
                    })
                }
                other => panic!("unexpected agent action {other}"),
            };
            stream
                .get_mut()
                .write_all(format!("{response}\n").as_bytes())
                .await
                .unwrap();
        }
    });

    fixture.config["request_timeout_ms"] = json!(60000);
    fixture.config["messaging"] = json!({
        "xmsg": {
            "service": "gateway",
            "expected_node": "bus",
            "daemon_uid": std::fs::metadata(directory).unwrap().uid(),
            "register_socket": register,
            "agent_socket": agent,
            "operation_timeout_ms": fixture::HAPPY_DISPATCH_TIMEOUT_MS
        },
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 604800,
            "svc_queue_cap": 1000,
            "dedup_lifetime_secs": 604800,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": fixture::HAPPY_DISPATCH_TIMEOUT_MS,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });
    fixture::private_file(
        &fixture.config_file,
        &serde_json::to_vec(&fixture.config).unwrap(),
    );
    (
        fixture,
        ListBus {
            tasks: vec![service_task, agent_task],
            list_calls,
            list_delay,
            list_frames,
            list_response,
            sent_frames,
            refuse_strict,
            reply_frames,
            list_gate,
        },
    )
}

fn rpc(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": "list-rpc", "method": method, "params": params})
}

#[tokio::test]
async fn send_verifies_provider_once_at_public_entry() {
    let (fixture, bus) = setup_list_bus(Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    })
    .await;
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let (status, value, _) = fixture::request(&serving, "good-token", rpc("tools/call",
        json!({"name":"xmsg_send","arguments":{"request_id":"one-provider-check","to":"alpha@node","text":"hello"}}))).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert_eq!(
        value["result"]["structuredContent"]["state"], "confirmed",
        "{value}"
    );
    assert_eq!(bus.sent_frames.lock().unwrap().len(), 1);
    assert_eq!(
        fixture.requests.load(Ordering::SeqCst),
        1,
        "send must verify provider exactly once at public entry"
    );
}

#[tokio::test]
async fn confirmed_send_replay_rechecks_grant_after_public_entry() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    use tracing::instrument::WithSubscriber;
    let (fixture, bus) = setup_list_bus(Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    })
    .await;
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let call = rpc(
        "tools/call",
        json!({"name":"xmsg_send","arguments":{
        "request_id":"confirmed-replay-authority","to":"alpha@node","text":"hello"}}),
    );
    let (status, value, _) = fixture::request(&serving, "good-token", call.clone()).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert_eq!(
        value["result"]["structuredContent"]["state"], "confirmed",
        "{value}"
    );
    assert_eq!(bus.sent_frames.lock().unwrap().len(), 1);
    let file = fixture.store_file.clone();
    let reached = Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    let barrier = observer::AtEvent::new("gateway_dispatch", move || {
        // Failure outcomes share this target; invalidate only at initial dispatch.
        if count
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        rusqlite::Connection::open(&file)
            .unwrap()
            .execute(
                "UPDATE grants SET enabled=0, revision=revision+1 WHERE id='grant'",
                [],
            )
            .unwrap();
    });
    let input = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "gateway.example")
        .header("content-type", "application/json")
        .header("authorization", "Bearer good-token")
        .body(Body::from(call.to_string()))
        .unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        serving.router().oneshot(input).with_subscriber(barrier),
    )
    .await
    .expect("confirmed replay did not settle")
    .unwrap();
    assert_eq!(
        reached.load(Ordering::SeqCst),
        1,
        "post-entry invalidation barrier was not reached"
    );
    assert_eq!(
        response.status(),
        axum::http::StatusCode::FORBIDDEN,
        "cached receipt bypassed grant invalidation after public entry"
    );
    assert_eq!(
        bus.sent_frames.lock().unwrap().len(),
        1,
        "confirmed replay resubmitted"
    );
}

async fn refused_between_entry_and_send(expire: bool) {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let (fixture, bus) = setup_list_bus(Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    })
    .await;
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let expires = now() + 2;
    if expire {
        fixture
            .tokens
            .lock()
            .unwrap()
            .get_mut("good-token")
            .unwrap()["exp"] = json!(expires);
    }
    let gate = Arc::new(ListGate::default());
    *bus.list_gate.lock().unwrap() = Some(gate.clone());
    let pending = tokio::spawn(async move {
        fixture::request(&serving, "good-token", rpc("tools/call",
            json!({"name":"xmsg_send","arguments":{"request_id":"pre-effect-refusal","to":"alpha@node","text":"must not submit"}}))).await
    });
    tokio::time::timeout(Duration::from_secs(3), gate.entered.notified())
        .await
        .expect("send did not reach discovery after public authentication");
    assert!(
        fixture.requests.load(Ordering::SeqCst) >= 1,
        "barrier preceded public authentication"
    );
    assert!(bus.sent_frames.lock().unwrap().is_empty());
    if expire {
        assert!(
            now() < expires,
            "entry verification consumed the token lifetime"
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while now() < expires {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("wall clock did not reach the captured token expiry");
    } else {
        // Raw fixture invalidation bypasses the owner lease already held by dispatch.
        let sql = rusqlite::Connection::open(&fixture.store_file).unwrap();
        assert_eq!(
            sql.execute(
                "UPDATE grants SET enabled=0, revision=revision+1 WHERE id='grant'",
                []
            )
            .unwrap(),
            1
        );
    }
    gate.release.notify_one();
    let (status, value, _) = tokio::time::timeout(Duration::from_secs(3), pending)
        .await
        .expect("send did not settle after discovery was released")
        .unwrap();
    assert_eq!(
        status,
        if expire {
            axum::http::StatusCode::UNAUTHORIZED
        } else {
            axum::http::StatusCode::FORBIDDEN
        },
        "stale authority reached the effect: {value}"
    );
    assert!(
        bus.sent_frames.lock().unwrap().is_empty(),
        "stale authority submitted a send"
    );
}

#[tokio::test]
async fn revoked_grant_between_entry_and_effect_prevents_send() {
    refused_between_entry_and_send(false).await;
}

#[tokio::test]
async fn expired_token_at_effect_prevents_send() {
    refused_between_entry_and_send(true).await;
}

#[tokio::test]
async fn xmsg_list_returns_only_permitted_send_targets_with_live_status_and_never_unpermitted() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into(), "beta@peer.node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus(policy).await;
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    let (status, tools_value, _) =
        fixture::request(&serving, "good-token", rpc("tools/list", json!({}))).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let tools = tools_value["result"]["tools"].as_array().unwrap();
    let list_tool = tools
        .iter()
        .find(|tool| tool["name"] == "xmsg_list")
        .expect("xmsg_list tool must be advertised when send scope is held");
    assert_eq!(list_tool["inputSchema"]["additionalProperties"], false);
    assert_eq!(
        list_tool["inputSchema"]["properties"]["within"],
        json!({"type": "integer", "minimum": 1, "maximum": 604800})
    );

    *bus.list_delay.lock().unwrap() = std::time::Duration::from_millis(1500);
    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    *bus.list_delay.lock().unwrap() = std::time::Duration::ZERO;
    assert!(
        value.get("error").is_none(),
        "delayed read-only list lookup failed: {value}"
    );
    assert_eq!(bus.list_calls.load(Ordering::SeqCst), 1);
    let structured = &value["result"]["structuredContent"];
    assert_eq!(
        structured,
        &json!({
            "nodes": [
                {"node": "node", "status": "ok"},
                {"node": "peer.node", "status": "ok"}
            ],
            "recipients": [
                {
                    "address": "alpha@node",
                    "harness": "svc",
                    "kind": "service",
                    "label": "internal-label",
                    "node": "node",
                    "status": "live",
                    "user": "alice"
                },
                {
                    "address": "beta@peer.node",
                    "harness": "svc",
                    "kind": "service",
                    "node": "peer.node",
                    "status": "live",
                    "user": "bob"
                }
            ],
            "total": 2,
            "truncated": false
        })
    );

    *bus.list_response.lock().unwrap() = json!({
        "status": "ok",
        "nodes": [
            {"node": "node", "status": "ok"},
            {"node": "peer.node", "status": "unreachable: peer offline"}
        ],
        "recipients": [
            {
                "address": "alpha@node",
                "node": "node",
                "kind": "service",
                "harness": "svc",
                "status": "inactive",
                "last_seen": 120,
                "user": "alice"
            },
            {
                "address": "beta@peer.node",
                "node": "peer.node",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "bob"
            },
            {
                "address": "unpermitted@node",
                "node": "node",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "mallory"
            }
        ],
        "total": 3,
        "truncated": false
    });

    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert_eq!(
        value["result"]["structuredContent"],
        json!({
            "nodes": [
                {"node": "node", "status": "ok"},
                {"node": "peer.node", "status": "unreachable: peer offline"}
            ],
            "recipients": [],
            "total": 0,
            "truncated": false
        })
    );

    *bus.list_response.lock().unwrap() = json!({"status": "error", "code": "internal_error"});
    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert_eq!(value["id"], "list-rpc");
    assert_eq!(value["error"]["code"], -32004);
    assert_eq!(value["error"]["message"], "Tool temporarily unavailable");
    assert!(
        value["error"].get("data").is_none(),
        "read-only xmsg_list unavailable error must not claim a submission status: {value}"
    );
}

#[tokio::test]
async fn xmsg_list_empty_policy_returns_empty_without_node_metadata() {
    let listed: ListResult = serde_json::from_value(json!({
        "nodes": [{"node": "node", "status": "ok"}],
        "recipients": [{
            "address": "alpha@node",
            "node": "node",
            "kind": "service",
            "harness": "svc",
            "status": "live",
            "user": "alice",
            "label": "secret"
        }],
        "total": 1,
        "truncated": false
    }))
    .unwrap();
    let filtered =
        outbound::filter_recipients(&Policy::default(), &ListArguments::default(), listed).unwrap();
    let serialized = serde_json::to_value(&filtered).unwrap();
    assert_eq!(
        serialized,
        json!({"recipients": [], "nodes": [], "total": 0, "truncated": false})
    );

    let empty_targets_policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::new(),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus(empty_targets_policy).await;
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    let (_, tools_value, _) =
        fixture::request(&serving, "good-token", rpc("tools/list", json!({}))).await;
    let tool_names: Vec<&str> = tools_value["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert!(tool_names.contains(&"xmsg_list"));
    assert!(!tool_names.contains(&"xmsg_send"));

    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert_eq!(bus.list_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        value["result"]["structuredContent"],
        json!({"recipients": [], "nodes": [], "total": 0, "truncated": false})
    );
}

#[tokio::test]
async fn xmsg_list_is_not_advertised_or_callable_without_send_scope() {
    let unpermitted_scope_policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into()]),
            required_scope: "unconfigured:write".into(),
        }),
        reply: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into()]),
            required_scope: "identity:read".into(),
        }),
    };
    let (fixture, bus) = setup_list_bus(unpermitted_scope_policy).await;
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    let (status, tools_value, _) =
        fixture::request(&serving, "good-token", rpc("tools/list", json!({}))).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let tool_names: Vec<&str> = tools_value["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert!(
        !tool_names.contains(&"xmsg_list"),
        "xmsg_list must not be advertised without send scope: {tool_names:?}"
    );
    assert!(tool_names.contains(&"xmsg_reply"));

    let (status, _, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(bus.list_calls.load(Ordering::SeqCst), 0);

    let mut store = Store::open(&fixture.store_file).unwrap();
    store
        .set_outbound_policy(
            "grant",
            3,
            &Policy {
                send: None,
                reply: Some(Permission {
                    targets: BTreeSet::from(["alpha@node".into()]),
                    required_scope: "identity:read".into(),
                }),
            },
        )
        .unwrap();
    let (status, tools_value, _) =
        fixture::request(&serving, "good-token", rpc("tools/list", json!({}))).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(!tools_value["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["name"] == "xmsg_list"));
    let (status, _, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(bus.list_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn xmsg_list_filters_only_narrow_and_never_widen_policy_targets() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into(), "beta@peer.node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus(policy).await;
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "tools/call",
            json!({"name": "xmsg_list", "arguments": {"node": "peer.node"}}),
        ),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert_eq!(
        bus.list_frames.lock().unwrap().last().unwrap()["node"],
        "peer.node"
    );
    assert_eq!(
        value["result"]["structuredContent"],
        json!({
            "nodes": [
                {"node": "node", "status": "ok"},
                {"node": "peer.node", "status": "ok"}
            ],
            "recipients": [
                {
                    "address": "beta@peer.node",
                    "harness": "svc",
                    "kind": "service",
                    "node": "peer.node",
                    "status": "live",
                    "user": "bob"
                }
            ],
            "total": 1,
            "truncated": false
        })
    );

    for empty_filter in [
        json!({"node": "other.node"}),
        json!({"kind": "instance"}),
        json!({"kind": "subagent"}),
        json!({"status": "inactive"}),
        json!({"status": "inactive", "within": 86400}),
    ] {
        let (status, value, _) = fixture::request(
            &serving,
            "good-token",
            rpc(
                "tools/call",
                json!({"name": "xmsg_list", "arguments": empty_filter}),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{value}");
        assert_eq!(
            value["result"]["structuredContent"]["recipients"],
            json!([]),
            "filter {empty_filter} must only narrow and never widen"
        );
    }

    for matching_filter in [json!({"kind": "service"}), json!({"status": "live"})] {
        let (status, value, _) = fixture::request(
            &serving,
            "good-token",
            rpc(
                "tools/call",
                json!({"name": "xmsg_list", "arguments": matching_filter}),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK, "{value}");
        assert_eq!(
            value["result"]["structuredContent"]["recipients"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    for invalid_arguments in [
        json!({"name": "alpha"}),
        json!({"node": "bad node"}),
        json!({"kind": "unknown"}),
        json!({"status": "unknown"}),
        json!({"within": 0}),
        json!({"within": 604801, "status": "inactive"}),
        json!({"within": 86400, "status": "live"}),
    ] {
        let (status, value, _) = fixture::request(
            &serving,
            "good-token",
            rpc(
                "tools/call",
                json!({"name": "xmsg_list", "arguments": invalid_arguments}),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            value["error"]["code"], -32602,
            "invalid arguments {invalid_arguments} should be rejected with -32602: {value}"
        );
    }
}

#[test]
fn set_outbound_policy_accepts_empty_send_targets_and_refuses_empty_reply_targets() {
    let fixture = fixture::Fixture::new();
    let directory = fixture.keys._directory.path();
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut store = Store::open(&fixture.store_file).unwrap();
    store.migrate_custody().unwrap();
    store.migrate_outbound().unwrap();
    store.migrate_retirement().unwrap();
    store.migrate_outbound_owner().unwrap();

    let empty_send_file = directory.join("empty-send-policy.json");
    fixture::private_file(
        &empty_send_file,
        &serde_json::to_vec(&json!({
            "send": {"targets": [], "required_scope": "identity:read"},
            "reply": null
        }))
        .unwrap(),
    );
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmsg-mcp-gateway"))
        .arg("--state")
        .arg(&fixture.store_file)
        .args(["set-outbound-policy", "grant", "2"])
        .arg(&empty_send_file)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "set-outbound-policy CLI rejected empty send targets: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "outbound policy changed at revision 3"
    );

    let empty_reply_file = directory.join("empty-reply-policy.json");
    fixture::private_file(
        &empty_reply_file,
        &serde_json::to_vec(&json!({
            "send": null,
            "reply": {"targets": [], "required_scope": "identity:read"}
        }))
        .unwrap(),
    );
    let refused = std::process::Command::new(env!("CARGO_BIN_EXE_xmsg-mcp-gateway"))
        .arg("--state")
        .arg(&fixture.store_file)
        .args(["set-outbound-policy", "grant", "3"])
        .arg(&empty_reply_file)
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "set-outbound-policy CLI accepted empty reply targets"
    );
    assert!(matches!(
        store.set_outbound_policy(
            "grant",
            3,
            &Policy {
                send: None,
                reply: Some(Permission {
                    targets: BTreeSet::new(),
                    required_scope: "identity:read".into(),
                }),
            },
        ),
        Err(outbound::Error::Configuration)
    ));
}

#[tokio::test]
async fn xmsg_list_with_node_scoped_wildcard_returns_node_sessions_subagents_and_services_only() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["*@node".into(), "beta@peer.node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: Some(Permission {
            targets: BTreeSet::from(["*@node".into()]),
            required_scope: "identity:read".into(),
        }),
    };
    let (fixture, bus) = setup_list_bus(policy).await;
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        for invalid in [
            "foo*@node",
            "*foo@node",
            "*@*",
            "svc@*",
            "*@node*",
            "@node",
            "svc@",
        ] {
            assert!(
                matches!(
                    store.set_outbound_policy(
                        "grant",
                        3,
                        &Policy {
                            send: Some(Permission {
                                targets: BTreeSet::from([invalid.into()]),
                                required_scope: "identity:read".into(),
                            }),
                            reply: None,
                        },
                    ),
                    Err(outbound::Error::Configuration)
                ),
                "invalid target pattern {invalid} was accepted"
            );
        }
    }
    *bus.list_response.lock().unwrap() = json!({
        "status": "ok",
        "nodes": [
            {"node": "node", "status": "ok"},
            {"node": "peer.node", "status": "ok"},
            {"node": "other.node", "status": "ok"},
            {"node": "down.node", "status": "unreachable: connection refused"}
        ],
        "recipients": [
            {
                "address": "alpha@node",
                "node": "node",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "alice"
            },
            {
                "address": "session@node",
                "node": "node",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "alice",
                "label": "work"
            },
            {
                "address": "session/sub-a@node",
                "node": "node",
                "kind": "subagent",
                "harness": "claude",
                "status": "live",
                "user": "alice",
                "label": "researcher"
            },
            {
                "address": "inactive-session@node",
                "node": "node",
                "kind": "instance",
                "harness": "claude",
                "status": "inactive",
                "user": "alice"
            },
            {
                "address": "beta@peer.node",
                "node": "peer.node",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "bob"
            },
            {
                "address": "peer-session@peer.node",
                "node": "peer.node",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "bob"
            },
            {
                "address": "other-session@other.node",
                "node": "other.node",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "carol"
            },
            {
                "address": "down-session@down.node",
                "node": "down.node",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "dave"
            }
        ],
        "total": 7,
        "truncated": false
    });
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert_eq!(
        value["result"]["structuredContent"],
        json!({
            "nodes": [
                {"node": "node", "status": "ok"},
                {"node": "peer.node", "status": "ok"}
            ],
            "recipients": [
                {
                    "address": "alpha@node",
                    "harness": "svc",
                    "kind": "service",
                    "node": "node",
                    "status": "live",
                    "user": "alice"
                },
                {
                    "address": "beta@peer.node",
                    "harness": "svc",
                    "kind": "service",
                    "node": "peer.node",
                    "status": "live",
                    "user": "bob"
                },
                {
                    "address": "session/sub-a@node",
                    "harness": "claude",
                    "kind": "subagent",
                    "label": "researcher",
                    "node": "node",
                    "status": "live",
                    "user": "alice"
                },
                {
                    "address": "session@node",
                    "harness": "claude",
                    "kind": "instance",
                    "label": "work",
                    "node": "node",
                    "status": "live",
                    "user": "alice"
                }
            ],
            "total": 4,
            "truncated": false
        })
    );

    let (status, instances_only, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "tools/call",
            json!({"name": "xmsg_list", "arguments": {"kind": "instance"}}),
        ),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{instances_only}");
    assert_eq!(
        instances_only["result"]["structuredContent"],
        json!({
            "nodes": [
                {"node": "node", "status": "ok"},
                {"node": "peer.node", "status": "ok"}
            ],
            "recipients": [
                {
                    "address": "session@node",
                    "harness": "claude",
                    "kind": "instance",
                    "label": "work",
                    "node": "node",
                    "status": "live",
                    "user": "alice"
                }
            ],
            "total": 1,
            "truncated": false
        })
    );
}

type RpcResponse = (axum::http::StatusCode, Value, fixture::Probe);
const FIRST_CALL_ATTEMPTS: usize = 3;
const FIRST_CALL_WALL_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

async fn confirmed_first_call(serving: &Serving, request: Value) -> RpcResponse {
    let started = std::time::Instant::now();
    let mut response = tokio::time::timeout(
        FIRST_CALL_WALL_BUDGET,
        fixture::request(serving, "good-token", request.clone()),
    )
    .await
    .expect("first-call confirmation wall budget exhausted");
    for attempt in 0..FIRST_CALL_ATTEMPTS {
        assert!(
            started.elapsed() < FIRST_CALL_WALL_BUDGET,
            "first-call confirmation wall budget exhausted"
        );
        let (status, value, _) = &response;
        assert_eq!(
            *status,
            axum::http::StatusCode::OK,
            "first-call transport refusal: {value}"
        );
        assert_eq!(value["id"], request["id"], "first-call response id changed");
        assert!(
            value.get("error").is_none(),
            "first-call RPC failure: {value}"
        );
        let result = &value["result"]["structuredContent"];
        if result["state"] == "confirmed" {
            return response;
        }
        assert!(
            matches!(result["state"].as_str(), Some("pending" | "unknown")),
            "first-call unexpected state: {value}"
        );
        assert!(
            attempt + 1 < FIRST_CALL_ATTEMPTS,
            "first-call confirmation attempts exhausted: {value}"
        );
        let remaining = FIRST_CALL_WALL_BUDGET
            .checked_sub(started.elapsed())
            .expect("first-call confirmation wall budget exhausted");
        response = tokio::time::timeout(
            remaining,
            fixture::request(serving, "good-token", request.clone()),
        )
        .await
        .expect("first-call confirmation wall budget exhausted");
    }
    unreachable!("fixed attempt loop returns or fails")
}

#[tokio::test]
async fn node_scoped_targets_send_to_sessions_and_subagents_and_enforce_reply_origin_policy() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["*@sini.bitstream".into(), "genie@sini.other".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: Some(Permission {
            targets: BTreeSet::from(["genie@sini.bitstream".into()]),
            required_scope: "identity:read".into(),
        }),
    };
    let (fixture, bus) = setup_list_bus(policy).await;
    *bus.list_response.lock().unwrap() = json!({
        "status": "ok",
        "nodes": [
            {"node": "sini.bitstream", "status": "ok"},
            {"node": "sini.other", "status": "ok"},
            {"node": "sini.unpermitted", "status": "ok"}
        ],
        "recipients": [
            {
                "address": "genie@sini.bitstream",
                "node": "sini.bitstream",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "sini"
            },
            {
                "address": "sess-1@sini.bitstream",
                "node": "sini.bitstream",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "sini",
                "label": "work"
            },
            {
                "address": "sess-1/sub-a@sini.bitstream",
                "node": "sini.bitstream",
                "kind": "subagent",
                "harness": "claude",
                "status": "live",
                "user": "sini",
                "label": "researcher"
            },
            {
                "address": "sess-2@sini.bitstream",
                "node": "sini.bitstream",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "sini",
                "label": "dup-label"
            },
            {
                "address": "sess-3@sini.bitstream",
                "node": "sini.bitstream",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "sini",
                "label": "dup-label"
            },
            {
                "address": "sess-inactive@sini.bitstream",
                "node": "sini.bitstream",
                "kind": "instance",
                "harness": "claude",
                "status": "inactive",
                "user": "sini",
                "label": "stale-work"
            },
            {
                "address": "genie@sini.other",
                "node": "sini.other",
                "kind": "service",
                "harness": "svc",
                "status": "live",
                "user": "sini"
            },
            {
                "address": "sess-1@sini.other",
                "node": "sini.other",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "sini",
                "label": "work"
            },
            {
                "address": "sess-1@sini.unpermitted",
                "node": "sini.unpermitted",
                "kind": "instance",
                "harness": "claude",
                "status": "live",
                "user": "sini",
                "label": "work"
            }
        ],
        "total": 6,
        "truncated": false
    });

    {
        let sql = rusqlite::Connection::open(&fixture.store_file).unwrap();
        let owner = fixture.binding.subject.as_str();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        for (upstream_id, origin_json) in [
            (
                "01ARZ3NDEKTSV4RRFFQ69G5M01",
                json!({"id": "sess-1", "service": null, "node": "sini.bitstream"}).to_string(),
            ),
            (
                "01ARZ3NDEKTSV4RRFFQ69G5M02",
                json!({"id": "sess-1/sub-a", "service": null, "node": "sini.bitstream"})
                    .to_string(),
            ),
            (
                "01ARZ3NDEKTSV4RRFFQ69G5M03",
                json!({"id": "sess-1", "service": null, "node": "sini.unpermitted"}).to_string(),
            ),
            (
                "01ARZ3NDEKTSV4RRFFQ69G5M04",
                json!({"id": null, "service": "genie", "node": "sini.bitstream"}).to_string(),
            ),
        ] {
            for revision in [3i64, 4i64] {
                let id_for_rev = if revision == 3 {
                    upstream_id.to_string()
                } else {
                    format!("{upstream_id}-r4")
                };
                sql.execute(
                    "INSERT INTO custody_items (bus,upstream_id,event_id,grant_id,grant_revision,mailbox,owner,origin,text,envelope,in_reply_to,fingerprint,received_at,expires_at,held) VALUES ('bus',?1,?2,'grant',?3,'gateway@bus',?4,?5,'inbound text','{}',NULL,?6,?7,?8,1)",
                    rusqlite::params![
                        id_for_rev,
                        format!("ev-{id_for_rev}"),
                        revision,
                        owner,
                        origin_json,
                        format!("fp-{id_for_rev}"),
                        now,
                        now + 86400
                    ],
                )
                .unwrap();
            }
        }
    }

    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    // Oracle (1) + point (b): send to live session (by ID and by unique label) and to live subagent
    // (`<parent-id>/<child>@<node>` and `<parent-label>/<child>@<node>`) on admitted `*@sini.bitstream`,
    // plus exact service `genie@sini.other` (Oracle 5).
    for (req_id, to, body) in [
        (
            "send-session-id",
            "sess-1@sini.bitstream",
            "hello session id",
        ),
        (
            "send-session-label",
            "work@sini.bitstream",
            "hello session label",
        ),
        (
            "send-subagent-id",
            "sess-1/sub-a@sini.bitstream",
            "hello subagent id",
        ),
        (
            "send-subagent-label",
            "work/sub-a@sini.bitstream",
            "hello subagent via parent label",
        ),
        (
            "send-exact-service",
            "genie@sini.other",
            "hello exact service",
        ),
    ] {
        let before = bus.sent_frames.lock().unwrap().len();
        let (_, sent, _) = confirmed_first_call(
            &serving,
            rpc(
                "tools/call",
                json!({
                    "name": "xmsg_send",
                    "arguments": {"request_id": req_id, "to": to, "text": body}
                }),
            ),
        )
        .await;
        assert_eq!(sent["result"]["structuredContent"]["state"], "confirmed");
        let frames = bus.sent_frames.lock().unwrap();
        assert_eq!(frames.len(), before + 1);
        assert_eq!(frames.last().unwrap()["to"], to);
        assert_eq!(
            frames.last().unwrap()["action"],
            if req_id == "send-exact-service" {
                "send_service"
            } else {
                "send"
            },
        );
        assert!(frames.last().unwrap()["text"]
            .as_str()
            .unwrap()
            .ends_with(body));
    }

    // A successful preflight can race service removal. The strict refusal must not trigger
    // an ordinary send, even while the fixture still advertises the service.
    bus.refuse_strict.store(true, Ordering::SeqCst);
    let before = bus.sent_frames.lock().unwrap().len();
    let (_, result, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name":"xmsg_send","arguments":{
            "request_id":"strict-exact-unavailable", "to":"genie@sini.other", "text":"must not fall back"
        }})),
    ).await;
    assert_eq!(
        result["result"]["structuredContent"]["state"], "refused",
        "{result}"
    );
    assert_eq!(
        result["result"]["structuredContent"]["reason"], "target_unavailable",
        "{result}"
    );
    {
        let frames = bus.sent_frames.lock().unwrap();
        assert_eq!(frames.len(), before + 1);
        assert_eq!(frames[before]["action"], "send_service");
    }
    bus.refuse_strict.store(false, Ordering::SeqCst);

    // Ambiguous label on admitted node (`dup-label@sini.bitstream`), inactive recipient on
    // admitted node (`sess-inactive@sini.bitstream`), and Oracle (2): same session on
    // non-admitted node (`sess-1@sini.unpermitted`) or on node with only exact service policy
    // (`sess-1@sini.other`) are refused with no bus send.
    let sent_before_refusals = bus.sent_frames.lock().unwrap().len();
    for (req_id, refused_to) in [
        ("send-ambiguous-label", "dup-label@sini.bitstream"),
        ("send-inactive-session", "sess-inactive@sini.bitstream"),
        ("send-inactive-label", "stale-work@sini.bitstream"),
        ("send-unpermitted-node", "sess-1@sini.unpermitted"),
        ("send-unpermitted-label", "work@sini.unpermitted"),
        ("send-unpermitted-subagent", "sess-1/sub-a@sini.unpermitted"),
        ("send-session-on-service-only-node", "sess-1@sini.other"),
    ] {
        let (status, value, _) = fixture::request(
            &serving,
            "good-token",
            rpc(
                "tools/call",
                json!({
                    "name": "xmsg_send",
                    "arguments": {"request_id": req_id, "to": refused_to, "text": "must refuse"}
                }),
            ),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::FORBIDDEN,
            "target {refused_to} was not refused: {value}"
        );
    }
    assert_eq!(
        bus.sent_frames.lock().unwrap().len(),
        sent_before_refusals,
        "refused sends must not publish to agent.sock"
    );

    // Oracle (3) ruling cell: with `reply.targets = ["genie@sini.bitstream"]` only (revision 2),
    // a reply to a session origin or subagent origin on `sini.bitstream` is refused, whereas a
    // reply to the exact service `genie@sini.bitstream` is admitted.
    for (req_id, msg_id) in [
        (
            "reply-session-under-service-policy",
            "01ARZ3NDEKTSV4RRFFQ69G5M01",
        ),
        (
            "reply-subagent-under-service-policy",
            "01ARZ3NDEKTSV4RRFFQ69G5M02",
        ),
    ] {
        let (status, value, _) = fixture::request(
            &serving,
            "good-token",
            rpc(
                "tools/call",
                json!({
                    "name": "xmsg_reply",
                    "arguments": {"request_id": req_id, "message_id": msg_id, "text": "must refuse"}
                }),
            ),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::FORBIDDEN,
            "exact service reply policy admitted session origin {msg_id}: {value}"
        );
    }
    assert_eq!(bus.reply_frames.lock().unwrap().len(), 0);

    let (_, exact_reply, _) = confirmed_first_call(
        &serving,
        rpc(
            "tools/call",
            json!({
                "name": "xmsg_reply",
                "arguments": {
                    "request_id": "reply-exact-service",
                    "message_id": "01ARZ3NDEKTSV4RRFFQ69G5M04",
                    "text": "allowed service reply"
                }
            }),
        ),
    )
    .await;
    assert_eq!(
        exact_reply["result"]["structuredContent"]["state"],
        "confirmed"
    );
    assert_eq!(bus.reply_frames.lock().unwrap().len(), 1);

    // Switch reply policy to `["*@sini.bitstream"]` (revision 4): replies to session and subagent
    // origins on `sini.bitstream` succeed, while a reply to a session origin on `sini.unpermitted`
    // is refused.
    {
        let mut store = Store::open(&fixture.store_file).unwrap();
        store
            .set_outbound_policy(
                "grant",
                3,
                &Policy {
                    send: Some(Permission {
                        targets: BTreeSet::from([
                            "*@sini.bitstream".into(),
                            "genie@sini.other".into(),
                        ]),
                        required_scope: "identity:read".into(),
                    }),
                    reply: Some(Permission {
                        targets: BTreeSet::from(["*@sini.bitstream".into()]),
                        required_scope: "identity:read".into(),
                    }),
                },
            )
            .unwrap();
    }

    for (req_id, msg_id) in [
        ("reply-session-admitted", "01ARZ3NDEKTSV4RRFFQ69G5M01-r4"),
        ("reply-subagent-admitted", "01ARZ3NDEKTSV4RRFFQ69G5M02-r4"),
    ] {
        let before = bus.reply_frames.lock().unwrap().len();
        let (_, replied, _) = confirmed_first_call(
            &serving,
            rpc(
                "tools/call",
                json!({
                    "name": "xmsg_reply",
                    "arguments": {"request_id": req_id, "message_id": msg_id, "text": "hello back"}
                }),
            ),
        )
        .await;
        assert_eq!(replied["result"]["structuredContent"]["state"], "confirmed");
        let frames = bus.reply_frames.lock().unwrap();
        assert_eq!(frames.len(), before + 1);
        assert_eq!(frames.last().unwrap()["message_id"], msg_id);
    }

    let replies_before_refusal = bus.reply_frames.lock().unwrap().len();
    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "tools/call",
            json!({
                "name": "xmsg_reply",
                "arguments": {
                    "request_id": "reply-session-unpermitted",
                    "message_id": "01ARZ3NDEKTSV4RRFFQ69G5M03-r4",
                    "text": "must refuse"
                }
            }),
        ),
    )
    .await;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "session reply on unpermitted node was not refused: {value}"
    );
    assert_eq!(
        bus.reply_frames.lock().unwrap().len(),
        replies_before_refusal
    );
}

#[tokio::test]
async fn events_reply_survives_policy_revision_but_keeps_current_authority_and_targets() {
    use xmsg_mcp_gateway::event_store::EventKey;
    let allowed = Policy {
        send: None,
        reply: Some(Permission {
            targets: BTreeSet::from(["source@node".into()]),
            required_scope: "identity:read".into(),
        }),
    };
    let (fixture, bus) = setup_list_bus(allowed.clone()).await;
    *bus.list_response.lock().unwrap() = json!({"status":"ok","nodes":[{"node":"node","status":"ok"}],"recipients":[{"address":"source@node","node":"node","kind":"service","harness":"svc","status":"live","user":"fixture"}],"total":1,"truncated":false});
    let key_file = fixture.keys._directory.path().join("events-reply-key");
    fixture::private_file(&key_file, &[42; 32]);
    let mut store = Store::open(&fixture.store_file).unwrap();
    store
        .migrate_events(&EventKey::load(&key_file).unwrap())
        .unwrap();
    let sql = rusqlite::Connection::open(&fixture.store_file).unwrap();
    let messages = [
        "01ARZ3NDEKTSV4RRFFQ69G5M01",
        "01ARZ3NDEKTSV4RRFFQ69G5M02",
        "01ARZ3NDEKTSV4RRFFQ69G5M03",
        "01ARZ3NDEKTSV4RRFFQ69G5M04",
    ];
    for (index, id) in messages.iter().enumerate() {
        let owner = if index == 2 {
            "foreign-owner"
        } else {
            fixture.binding.subject.as_str()
        };
        sql.execute("INSERT INTO custody_items(bus,upstream_id,event_id,grant_id,grant_revision,mailbox,owner,origin,text,envelope,fingerprint,received_at,expires_at,held) VALUES ('bus',?1,?1,'grant',3,'gateway@bus',?2,?3,'accepted text','{}',?1,?4,9999999999,1)",rusqlite::params![id,owner,json!({"service":"source","id":null,"node":"node"}).to_string(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64]).unwrap();
        sql.execute("INSERT INTO event_authorizations(event_id,acceptance_class,acceptance_enabled,acceptance_ever_enabled,dispatch_revision) VALUES (?1,?2,?3,?3,?4)",rusqlite::params![id,if index==1 {"unknown"}else{"current"},if index==1 {None}else{Some(true)},if index==1 {None}else{Some(3i64)}]).unwrap();
    }
    let mut widened = allowed.clone();
    widened
        .reply
        .as_mut()
        .unwrap()
        .targets
        .insert("other@node".into());
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let (_, page, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "tools/call",
            json!({"name":"xmsg_inbox","arguments":{"limit":1}}),
        ),
    )
    .await;
    let cursor = page["result"]["structuredContent"]["next"]
        .as_str()
        .unwrap()
        .to_owned();
    store.set_outbound_policy("grant", 3, &widened).unwrap();
    let (_, stale, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "tools/call",
            json!({"name":"xmsg_inbox","arguments":{"limit":1,"after":cursor}}),
        ),
    )
    .await;
    assert_eq!(
        stale["error"]["code"], -32602,
        "policy revision did not require cursor restart"
    );
    let (_, read, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "tools/call",
            json!({"name":"xmsg_read_message","arguments":{"message_id":messages[0]}}),
        ),
    )
    .await;
    assert_eq!(
        read["result"]["structuredContent"]["text"], "accepted text",
        "policy edit orphaned owned recovery content"
    );
    let request = |request_id: &str, message_id: &str| {
        rpc(
            "tools/call",
            json!({"name":"xmsg_reply","arguments":{"request_id":request_id,"message_id":message_id,"text":"reply"}}),
        )
    };
    let original = request("reply-after-policy", messages[0]);
    let (_, value, _) = confirmed_first_call(&serving, original.clone()).await;
    assert_eq!(
        value["result"]["structuredContent"]["state"], "confirmed",
        "authorized reply was orphaned by a policy-only revision"
    );
    assert_eq!(bus.reply_frames.lock().unwrap().len(), 1);
    let narrowed = Policy {
        send: None,
        reply: Some(Permission {
            targets: BTreeSet::from(["other@node".into()]),
            required_scope: "identity:read".into(),
        }),
    };
    store.set_outbound_policy("grant", 4, &narrowed).unwrap();
    for input in [original.clone(), request("narrowed-new-id", messages[0])] {
        let (status, value, _) = fixture::request(&serving, "good-token", input).await;
        assert_eq!(
            status,
            axum::http::StatusCode::FORBIDDEN,
            "current narrowed reply policy bypassed: {value}"
        );
    }
    assert_eq!(
        bus.reply_frames.lock().unwrap().len(),
        1,
        "same-ID replay bypassed current reply targets"
    );
    store.set_outbound_policy("grant", 5, &allowed).unwrap();
    store.set_enabled("grant", 6, false).unwrap();
    let (status, _, _) =
        fixture::request(&serving, "good-token", request("disabled", messages[0])).await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
    store.set_enabled("grant", 7, true).unwrap();
    let (status, _, _) = fixture::request(
        &serving,
        "good-token",
        request("reenabled-fenced", messages[0]),
    )
    .await;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "reenable revived fenced custody"
    );
    for (request_id, message_id) in [
        ("held-never-authorized", messages[1]),
        ("wrong-subject", messages[2]),
    ] {
        let (status, value, _) =
            fixture::request(&serving, "good-token", request(request_id, message_id)).await;
        assert_eq!(
            status,
            axum::http::StatusCode::FORBIDDEN,
            "held or foreign custody admitted: {value}"
        );
    }
    store.set_enabled("grant", 8, false).unwrap();
    store.enroll("new-grant", &fixture.binding).unwrap();
    store.set_outbound_policy("new-grant", 1, &allowed).unwrap();
    store.set_enabled("new-grant", 2, true).unwrap();
    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        request("different-grant", messages[0]),
    )
    .await;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "new grant claimed another grant's custody: {value}"
    );
    assert_eq!(bus.reply_frames.lock().unwrap().len(), 1);
    assert_eq!(
        sql.query_row(
            "SELECT dispatch_revision FROM event_authorizations WHERE event_id=?1",
            [messages[0]],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        6,
        "policy carry-forward failed or enablement promoted fenced authority"
    );
}

#[tokio::test]
async fn xmsg_list_exposes_permitted_session_metadata_and_filters_nodes_to_policy() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["*@node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus(policy).await;
    *bus.list_response.lock().unwrap() = json!({
        "status": "ok",
        "nodes": [
            {"node": "node", "status": "ok"},
            {"node": "unpermitted.node", "status": "ok"}
        ],
        "recipients": [
            {
                "address": "genie-uuid@node",
                "node": "node",
                "kind": "instance",
                "harness": "claude",
                "label": "genie-support",
                "status": "live",
                "user": "sini",
                "registered_at": 1795000123
            },
            {
                "address": "secret-uuid@unpermitted.node",
                "node": "unpermitted.node",
                "kind": "instance",
                "harness": "agy",
                "label": "outside-policy-label",
                "status": "live",
                "user": "mallory",
                "registered_at": 1795000456
            }
        ],
        "total": 2,
        "truncated": false
    });
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    let structured = &value["result"]["structuredContent"];
    assert_eq!(
        structured,
        &json!({
            "nodes": [
                {"node": "node", "status": "ok"}
            ],
            "recipients": [
                {
                    "address": "genie-uuid@node",
                    "kind": "instance",
                    "harness": "claude",
                    "label": "genie-support",
                    "status": "live",
                    "node": "node",
                    "user": "sini",
                    "registered_at": 1795000123
                }
            ],
            "total": 1,
            "truncated": false
        })
    );
}

#[tokio::test]
async fn xmsg_list_scopes_tagged_sessions_and_coverage_to_connector_grants() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from([
                "*@node".into(),
                "*@peer.node".into(),
                "alpha@legacy.node".into(),
            ]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus(policy).await;
    let recipient = |address: &str, node: &str, kind: &str, tags: &[&str]| {
        let harness = if kind == "service" { "svc" } else { "codex" };
        json!({"address": address, "node": node, "kind": kind, "status": "live",
               "user": "alice", "harness": harness, "tags": tags})
    };
    *bus.list_response.lock().unwrap() = json!({
        "status": "ok",
        "nodes": [
            {"node": "node", "status": "ok"},
            {"node": "peer.node", "status": "unreachable"},
            {"node": "legacy.node", "status": "ok"},
            {"node": "hidden.node", "status": "ok"}
        ],
        "recipients": [
            recipient("root@node", "node", "instance",
                &["INVALID", "review", "one", "two", "three", "four", "five", "six", "seven", "nine"]),
            recipient("other@node", "node", "instance", &["review-extra"]),
            recipient("service@node", "node", "service", &["review"]),
            recipient("root@legacy.node", "legacy.node", "instance", &["review", "other-secret"]),
            recipient("secret@hidden.node", "hidden.node", "instance", &["review", "secret-tag"])
        ],
        "coverage": {
            "complete": false,
            "unanswered": ["peer.node", "hidden.node"],
            "tag_incapable": ["legacy.node", "hidden.node"]
        },
        "total": 5,
        "truncated": false
    });
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let call = |arguments: Value| {
        fixture::request(
            &serving,
            "good-token",
            rpc(
                "tools/call",
                json!({"name": "xmsg_list", "arguments": arguments}),
            ),
        )
    };
    let (status, value, _) = call(json!({})).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    let listed = &value["result"]["structuredContent"];
    let tags = json!(["review", "one", "two", "three", "four", "five", "six", "seven"]);
    assert_eq!(listed["total"], 3, "{listed}");
    assert_eq!(listed["recipients"][1]["tags"], tags, "{listed}");
    assert_eq!(listed["recipients"][2]["address"], "service@node");
    assert!(listed["recipients"][2].get("tags").is_none());
    assert!(listed.get("coverage").is_none());

    let (status, value, _) = call(json!({"tag": "review"})).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    {
        let frames = bus.list_frames.lock().unwrap();
        assert_eq!(frames.len(), 3);
        assert!(
            frames[1]["tag"].is_null(),
            "the page must be tag-independent"
        );
        assert_eq!(frames[2]["kind"], "service");
        assert_eq!(frames[2]["tag"], "coverage");
        assert_eq!(frames[2]["limit"], 1);
    }
    let listed = &value["result"]["structuredContent"];
    assert_eq!(listed["total"], 1, "{listed}");
    assert_eq!(listed["recipients"][0]["address"], "root@node");
    assert_eq!(listed["recipients"][0]["tags"], tags);
    assert_eq!(
        listed["coverage"],
        json!({
            "complete": false, "unanswered": ["peer.node"], "tag_incapable": ["legacy.node"]
        })
    );
    assert!(!listed.to_string().contains("hidden.node"));
    assert!(!listed.to_string().contains("secret-tag"));

    let (_, value, _) = call(json!({"tag": "review", "node": "node"})).await;
    assert_eq!(
        value["result"]["structuredContent"]["coverage"],
        json!({
            "complete": true, "unanswered": [], "tag_incapable": []
        })
    );

    let calls = bus.list_calls.load(Ordering::SeqCst);
    for arguments in [
        json!({"tag": "INVALID"}),
        json!({"tag": "review", "status": "inactive"}),
    ] {
        let (_, value, _) = call(arguments).await;
        assert_eq!(value["error"]["code"], -32602, "{value}");
    }
    let (_, value, _) = call(json!({"tag": "review", "node": "hidden.node"})).await;
    assert_eq!(
        value["result"]["structuredContent"],
        json!({
            "recipients": [], "nodes": [], "total": 0, "truncated": false
        })
    );
    assert_eq!(bus.list_calls.load(Ordering::SeqCst), calls);
}

#[tokio::test]
async fn xmsg_list_surfaces_truncated_daemon_cap_and_filters_unpermitted() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus(policy).await;

    let mut recipients = vec![json!({
        "address": "alpha@node",
        "node": "node",
        "kind": "service",
        "harness": "svc",
        "status": "live",
        "user": "alice"
    })];
    for index in 0..49 {
        recipients.push(json!({
            "address": format!("unpermitted-{index}@node"),
            "node": "node",
            "kind": "service",
            "harness": "svc",
            "status": "live",
            "user": "mallory"
        }));
    }
    *bus.list_response.lock().unwrap() = json!({
        "status": "ok",
        "nodes": [{"node": "node", "status": "ok"}],
        "recipients": recipients,
        "total": 55,
        "truncated": true
    });

    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    let structured = &value["result"]["structuredContent"];
    assert_eq!(
        structured["total"], 1,
        "total must count permitted recipients in this page, never daemon unpermitted count: {structured}"
    );
    assert_eq!(
        structured["truncated"], true,
        "missing daemon truncated flag: {structured}"
    );
    assert!(
        !structured.to_string().contains("55"),
        "response must not disclose daemon unpermitted count 55: {structured}"
    );
    let listed = structured["recipients"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "unpermitted recipients leaked: {listed:?}");
    assert_eq!(listed[0]["address"], "alpha@node");

    // Even when policy filtering leaves 0 recipients, truncated=true surfaces and total=0 (never 55).
    let mut only_unpermitted = Vec::new();
    for index in 0..50 {
        only_unpermitted.push(json!({
            "address": format!("unpermitted-{index}@node"),
            "node": "node",
            "kind": "service",
            "harness": "svc",
            "status": "live",
            "user": "mallory"
        }));
    }
    *bus.list_response.lock().unwrap() = json!({
        "status": "ok",
        "nodes": [{"node": "node", "status": "ok"}],
        "recipients": only_unpermitted,
        "total": 55,
        "truncated": true
    });
    let (status, empty_but_truncated, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{empty_but_truncated}");
    let structured = &empty_but_truncated["result"]["structuredContent"];
    assert_eq!(structured["recipients"], json!([]));
    assert_eq!(structured["total"], 0);
    assert_eq!(structured["truncated"], true);
}

#[tokio::test]
async fn new_sdk_rejects_old_daemon_list_json_with_typed_protocol_error() {
    let old_shape = json!({
        "nodes": [{"node": "node", "status": "ok"}],
        "recipients": []
    });
    let err = serde_json::from_value::<ListResult>(old_shape).unwrap_err();
    assert!(
        err.to_string().contains("missing field `total`"),
        "expected typed missing-field error: {err}"
    );

    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus(policy).await;
    *bus.list_response.lock().unwrap() = json!({
        "status": "ok",
        "nodes": [{"node": "node", "status": "ok"}],
        "recipients": []
    });
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let (status, value, _) = fixture::request(
        &serving,
        "good-token",
        rpc("tools/call", json!({"name": "xmsg_list", "arguments": {}})),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{value}");
    assert_eq!(
        value["error"]["code"], -32004,
        "old-shape daemon response must fail as unavailable, never silently empty: {value}"
    );
}

#[tokio::test]
async fn xmsg_list_node_outside_policy_skips_daemon_and_unknown_policy_node_returns_empty() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["alpha@node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus(policy).await;
    // Simulate a daemon that returns `not_found` for any node outside its view.
    *bus.list_response.lock().unwrap() = json!({
        "status": "error",
        "error": "not_found"
    });
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();

    // Oracle 1: `node` outside send policy returns empty success without calling the daemon.
    let (status, outside_value, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "tools/call",
            json!({"name": "xmsg_list", "arguments": {"node": "sini.patch"}}),
        ),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{outside_value}");
    assert_eq!(
        bus.list_calls.load(Ordering::SeqCst),
        0,
        "daemon must not be called for node outside send policy"
    );
    assert_eq!(
        outside_value["result"]["structuredContent"],
        json!({"recipients": [], "nodes": [], "total": 0, "truncated": false}),
        "node outside send policy must return empty success: {outside_value}"
    );

    // Oracle 2: a policy-named `node` that the daemon does not know (`not_found`) returns empty, not -32004.
    let (status, unknown_policy_value, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "tools/call",
            json!({"name": "xmsg_list", "arguments": {"node": "node"}}),
        ),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{unknown_policy_value}");
    assert_eq!(
        bus.list_calls.load(Ordering::SeqCst),
        1,
        "policy-named node should query daemon once"
    );
    assert_eq!(
        unknown_policy_value["result"]["structuredContent"],
        json!({"recipients": [], "nodes": [], "total": 0, "truncated": false}),
        "policy-named node unknown to daemon must return empty, not -32004: {unknown_policy_value}"
    );
}

#[tokio::test]
async fn context_tags_follow_authorized_list_and_owner_mask() {
    for (mask, expected) in [
        (
            None,
            Some(
                json!({"repo":"github.com/example/widget","branch":"feature/parser","task":"issue-418","updated_at":7,"generation":3,"stale":false}),
            ),
        ),
        (
            Some(json!(["branch", "task"])),
            Some(
                json!({"repo":"github.com/example/widget","updated_at":7,"generation":3,"stale":false}),
            ),
        ),
        (Some(json!(["repo", "branch", "task"])), None),
        (Some(json!(["*"])), None),
    ] {
        let (mut fixture, bus) = setup_list_bus(Policy {
            send: Some(Permission {
                targets: BTreeSet::from(["*@node".into()]),
                required_scope: "identity:read".into(),
            }),
            reply: None,
        })
        .await;
        if let Some(mask) = mask {
            fixture.config["messaging"]["context_mask"] = mask;
            fixture::private_file(
                &fixture.config_file,
                &serde_json::to_vec(&fixture.config).unwrap(),
            );
        }
        let context = json!({"repo":"github.com/example/widget","branch":"feature/parser","task":"issue-418","updated_at":7,"generation":3,"stale":false});
        {
            let mut response = bus.list_response.lock().unwrap();
            response["recipients"][2]["kind"] = json!("instance");
            response["recipients"][2]["node"] = json!("peer.node");
            response["recipients"][2]["address"] = json!("unpermitted@peer.node");
            response["recipients"][2]["context"] = context.clone();
            response["recipients"][3]["context"] = context;
        }
        let serving = Serving::from_owner_file(&fixture.config_file)
            .await
            .unwrap();
        let (status, value, _) = fixture::request(
            &serving,
            "good-token",
            rpc(
                "tools/call",
                json!({"name":"xmsg_list","arguments":{"kind":"instance"}}),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let listed = value["result"]["structuredContent"]["recipients"]
            .as_array()
            .unwrap();
        assert_eq!(listed.len(), 1, "{value}");
        assert_eq!(listed[0]["address"], "session@node");
        assert_eq!(listed[0].get("context"), expected.as_ref(), "{value}");
        let text_result: Value =
            serde_json::from_str(value["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text_result, value["result"]["structuredContent"]);
    }
}

#[tokio::test]
async fn context_mask_rejects_unknown_fields_at_startup() {
    let (mut fixture, _bus) = setup_list_bus(Policy::default()).await;
    fixture.config["messaging"]["context_mask"] = json!(["cwd"]);
    fixture::private_file(
        &fixture.config_file,
        &serde_json::to_vec(&fixture.config).unwrap(),
    );
    assert!(Serving::from_owner_file(&fixture.config_file)
        .await
        .is_err());
}

#[tokio::test]
async fn unauthorized_tag_membership_does_not_change_list_page() {
    let policy = Policy {
        send: Some(Permission {
            targets: BTreeSet::from(["*@node".into(), "allowed-service@same.node".into()]),
            required_scope: "identity:read".into(),
        }),
        reply: None,
    };
    let (fixture, bus) = setup_list_bus_with_paging(policy, true).await;
    let serving = Serving::from_owner_file(&fixture.config_file)
        .await
        .unwrap();
    let allowed = json!({
        "address": "allowed-root@node", "node": "node", "kind": "instance", "status": "live",
        "user": "alice", "registered_at": 1, "tags": ["review"]
    });
    let mut results = Vec::new();
    for hidden_match in [false, true] {
        let mut rows = vec![allowed.clone()];
        for index in 0..49 {
            rows.push(json!({
                "address": format!("hidden-{index}@same.node"), "node": "same.node",
                "kind": "instance", "status": "live", "user": "alice", "registered_at": 2 + index,
                "tags": if hidden_match { ["review"] } else { ["other"] }
            }));
        }
        rows.push(json!({
            "address": "old@same.node", "node": "same.node", "kind": "instance", "status": "live",
            "user": "alice", "registered_at": 0,
            "tags": if hidden_match { ["review"] } else { ["other"] }
        }));
        *bus.list_response.lock().unwrap() = json!({
            "status": "ok",
            "nodes": [{"node": "node", "status": "ok"}, {"node": "same.node", "status": "ok"}],
            "recipients": rows,
            "coverage": {"complete": true, "unanswered": [], "tag_incapable": []},
            "total": 51,
            "truncated": true
        });
        let (_, value, _) = fixture::request(
            &serving,
            "good-token",
            rpc(
                "tools/call",
                json!({"name": "xmsg_list", "arguments": {"tag": "review"}}),
            ),
        )
        .await;
        assert!(value["result"]["structuredContent"].is_object(), "{value}");
        results.push(value["result"]["structuredContent"].clone());
    }
    assert_eq!(results[0]["total"], 1, "active allowed result control");
    assert_eq!(results[0]["truncated"], true, "daemon page cap control");
    assert_eq!(
        results[0], results[1],
        "only unauthorized tag membership changed"
    );
}
