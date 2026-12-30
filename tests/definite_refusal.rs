#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;

use axum::http::StatusCode;
use serde_json::{json, Value};
use std::collections::{BTreeSet, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use xmsg_mcp_gateway::{
    event_store::EventKey,
    grants::Store,
    outbound::{Permission, Policy},
    serving::Serving,
};

fn rpc(name: &str, args: Value) -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})
}

async fn ready_request(serving: &Serving, token: &str, request: Value) -> (StatusCode, Value) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let (status, value, _) = fixture::request(serving, token, request.clone()).await;
        if status == StatusCode::OK && value["error"]["code"] == -32004 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for tool readiness: {value}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
            continue;
        }
        return (status, value);
    }
}

#[derive(Clone)]
enum MockSendBehavior {
    Error { code: &'static str },
    DelayThenError { delay: Duration, code: &'static str },
    DropConnection,
}

struct MockBus {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    send_calls: Arc<AtomicUsize>,
    behaviors: Arc<Mutex<VecDeque<MockSendBehavior>>>,
}

impl Drop for MockBus {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn setup_mock_bus(
    submission_timeout_ms: u64,
) -> (fixture::Fixture, MockBus, std::path::PathBuf) {
    let mut setup = fixture::Fixture::new();
    let dir = setup.keys._directory.path().to_path_buf();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = dir.join("events.key");
    fixture::private_file(&key_file, &[9u8; 32]);

    {
        let mut store = Store::open(&setup.store_file).unwrap();
        store.migrate_profiles().unwrap();
        store.migrate_custody().unwrap();
        store.migrate_outbound().unwrap();
        store
            .migrate_events(&EventKey::load(&key_file).unwrap())
            .unwrap();
        store.migrate_retirement().unwrap();
        store.migrate_outbound_owner().unwrap();
        store.migrate_authorization_server().unwrap();
        store.migrate_peer_identity().unwrap();
        store.migrate_attachments().unwrap();
        let policy = Policy {
            send: Some(Permission {
                targets: BTreeSet::from(["*@third.fixture".into()]),
                required_scope: "identity:read".into(),
            }),
            reply: None,
        };
        store.set_outbound_policy("grant", 2, &policy).unwrap();
    }

    let reg_sock = dir.join("register.sock");
    let agent_sock = dir.join("agent.sock");
    let reg_listener = UnixListener::bind(&reg_sock).unwrap();
    let agent_listener = UnixListener::bind(&agent_sock).unwrap();
    std::fs::set_permissions(&reg_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&agent_sock, std::fs::Permissions::from_mode(0o600)).unwrap();

    let send_calls = Arc::new(AtomicUsize::new(0));
    let behaviors = Arc::new(Mutex::new(VecDeque::<MockSendBehavior>::new()));

    let reg_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = reg_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let resp = json!({
                        "status": "ok",
                        "address": "gateway@leaf.fixture",
                        "node": "leaf.fixture",
                        "reply_ttl_secs": 604800,
                        "idempotency_ttl_secs": 86400,
                        "svc_queue_cap": 100,
                        "max_body_bytes": 65536,
                        "capabilities": ["strict_service_send", "strict_attachments"]
                    })
                    .to_string()
                        + "\n";
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let frame: Value = serde_json::from_str(&line).unwrap();
                        let reply = match frame["action"].as_str().unwrap_or("") {
                            "poll" => json!({"action": "timeout"}),
                            "ack" => json!({"status": "ok"}),
                            _ => json!({"status": "ok"}),
                        };
                        let out = reply.to_string() + "\n";
                        if reader.get_mut().write_all(out.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = reader.get_mut().flush().await;
                    }
                }
            });
        }
    });

    let calls_ref = send_calls.clone();
    let behaviors_ref = behaviors.clone();
    let agent_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = agent_listener.accept().await else {
                break;
            };
            let calls_ref = calls_ref.clone();
            let behaviors_ref = behaviors_ref.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap();
                    let action = req["action"].as_str().unwrap_or("");
                    let resp = match action {
                        "list" => json!({
                            "status": "ok",
                            "nodes": [{"node": "third.fixture", "status": "no_route"}],
                            "recipients": [],
                            "total": 0,
                            "truncated": false
                        }),
                        "send" => {
                            calls_ref.fetch_add(1, Ordering::SeqCst);
                            let behavior = behaviors_ref
                                .lock()
                                .unwrap()
                                .pop_front()
                                .unwrap_or(MockSendBehavior::Error { code: "not_found" });
                            match behavior {
                                MockSendBehavior::Error { code } => json!({
                                    "status": "error",
                                    "error": code,
                                    "detail": format!("mock {code}")
                                }),
                                MockSendBehavior::DelayThenError { delay, code } => {
                                    tokio::time::sleep(delay).await;
                                    json!({
                                        "status": "error",
                                        "error": code,
                                        "detail": format!("delayed {code}")
                                    })
                                }
                                MockSendBehavior::DropConnection => {
                                    break;
                                }
                            }
                        }
                        _ => json!({"status": "ok"}),
                    };
                    let out = resp.to_string() + "\n";
                    if reader.get_mut().write_all(out.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    setup.tokens.lock().unwrap().get_mut("good-token").unwrap()["scope"] =
        json!("identity:read events:subscribe");
    setup.config["verifier"]["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    setup.config["request_timeout_ms"] = json!(60000);
    setup.config["events"] = json!({
        "grants": ["grant"],
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
    setup.config["messaging"] = json!({
        "xmsg": {
            "service": "gateway",
            "expected_node": "leaf.fixture",
            "daemon_uid": unsafe { libc::getuid() },
            "register_socket": reg_sock,
            "agent_socket": agent_sock,
            "operation_timeout_ms": 15000
        },
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 86400,
            "svc_queue_cap": 100,
            "dedup_lifetime_secs": 86400,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": submission_timeout_ms,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });
    std::fs::write(&setup.config_file, setup.config.to_string()).unwrap();

    let bus = MockBus {
        tasks: vec![reg_task, agent_task],
        send_calls,
        behaviors,
    };
    (setup, bus, dir)
}

#[tokio::test]
async fn first_submission_definite_refusal_repeats_without_resending_and_survives_restart() {
    let (setup, bus, _dir) = setup_mock_bus(5000).await;
    {
        let mut q = bus.behaviors.lock().unwrap();
        q.push_back(MockSendBehavior::Error { code: "not_found" });
        q.push_back(MockSendBehavior::Error {
            code: "payload_too_large",
        });
    }

    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let req_nf = rpc(
        "xmsg_send",
        json!({
            "to": "aaaa1111-1111-4111-8111-111111111111@third.fixture",
            "text": "hello",
            "request_id": "req-def-nf"
        }),
    );
    let (st1, v1) = ready_request(&serving, "good-token", req_nf.clone()).await;
    assert_eq!(st1, StatusCode::OK, "{v1}");
    assert_eq!(v1["result"]["structuredContent"]["state"], "refused");
    assert_eq!(
        v1["result"]["structuredContent"]["reason"],
        "target_unavailable"
    );
    assert_eq!(
        v1["result"]["structuredContent"]["reconciliation_required"],
        false
    );
    let detail = v1["result"]["structuredContent"]["detail"]
        .as_str()
        .unwrap();
    assert!(detail.contains("nothing was sent") && detail.contains("new request_id"));
    assert_eq!(bus.send_calls.load(Ordering::SeqCst), 1);

    // Repeat with same request_id returns stored refusal and sends nothing.
    let (st2, v2, _) = fixture::request(&serving, "good-token", req_nf.clone()).await;
    assert_eq!(st2, StatusCode::OK, "{v2}");
    assert_eq!(
        v2["result"]["structuredContent"],
        v1["result"]["structuredContent"]
    );
    assert_eq!(bus.send_calls.load(Ordering::SeqCst), 1);

    // Status matches without reconciliation_required.
    let (st_s, vs, _) = fixture::request(
        &serving,
        "good-token",
        rpc("xmsg_message_status", json!({"request_id": "req-def-nf"})),
    )
    .await;
    assert_eq!(st_s, StatusCode::OK, "{vs}");
    assert_eq!(
        vs["result"]["structuredContent"]["results"][0]["state"],
        "refused"
    );
    assert_eq!(
        vs["result"]["structuredContent"]["results"][0]["reason"],
        "target_unavailable"
    );
    assert!(
        vs["result"]["structuredContent"]["results"][0]
            .get("reconciliation_required")
            .is_none(),
        "{vs}"
    );

    // payload_too_large can follow a 202 acceptance if the response body drops, so it stays unknown.
    let (st_p, vp, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": "aaaa1111-1111-4111-8111-111111111111@third.fixture",
                "text": "big",
                "request_id": "req-def-ptl"
            }),
        ),
    )
    .await;
    assert_eq!(st_p, StatusCode::OK, "{vp}");
    assert_eq!(vp["result"]["structuredContent"]["state"], "unknown");
    assert_eq!(bus.send_calls.load(Ordering::SeqCst), 2);

    // Gateway restart preserves refused state and does not resubmit.
    drop(serving);
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (st3, v3) = ready_request(&serving, "good-token", req_nf).await;
    assert_eq!(st3, StatusCode::OK, "{v3}");
    assert_eq!(v3["result"]["structuredContent"]["state"], "refused");
    assert_eq!(
        v3["result"]["structuredContent"]["reason"],
        "target_unavailable"
    );
    assert_eq!(bus.send_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn refusal_after_ambiguous_first_attempt_stays_unknown() {
    let (setup, bus, _dir) = setup_mock_bus(5000).await;
    {
        let mut q = bus.behaviors.lock().unwrap();
        // First attempt drops connection (Io/Protocol -> unknown).
        q.push_back(MockSendBehavior::DropConnection);
        // Second attempt with same request_id gets a definite refusal (`not_found`),
        // but must stay `unknown` because the first attempt may have been accepted.
        q.push_back(MockSendBehavior::Error { code: "not_found" });
    }

    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let req = rpc(
        "xmsg_send",
        json!({
            "to": "aaaa1111-1111-4111-8111-111111111111@third.fixture",
            "text": "ambiguous-first",
            "request_id": "req-ambig-1"
        }),
    );
    let (st1, v1) = ready_request(&serving, "good-token", req.clone()).await;
    assert_eq!(st1, StatusCode::OK, "{v1}");
    assert_eq!(v1["result"]["structuredContent"]["state"], "unknown");

    let (st2, v2, _) = fixture::request(&serving, "good-token", req).await;
    assert_eq!(st2, StatusCode::OK, "{v2}");
    assert_eq!(
        v2["result"]["structuredContent"]["state"], "unknown",
        "refusal after ambiguous first attempt must stay unknown: {v2}"
    );
}

#[tokio::test]
async fn timeout_and_bad_request_stay_unknown() {
    let (setup, bus, _dir) = setup_mock_bus(150).await;
    {
        let mut q = bus.behaviors.lock().unwrap();
        q.push_back(MockSendBehavior::DelayThenError {
            delay: Duration::from_millis(400),
            code: "not_found",
        });
        q.push_back(MockSendBehavior::Error {
            code: "bad_request",
        });
    }

    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (st1, v1) = ready_request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": "aaaa1111-1111-4111-8111-111111111111@third.fixture",
                "text": "slow",
                "request_id": "req-timeout-1"
            }),
        ),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "{v1}");
    assert_eq!(
        v1["result"]["structuredContent"]["state"], "unknown",
        "timeout must stay unknown: {v1}"
    );

    let (st2, v2, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": "aaaa1111-1111-4111-8111-111111111111@third.fixture",
                "text": "bad",
                "request_id": "req-badreq-1"
            }),
        ),
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "{v2}");
    assert_eq!(
        v2["result"]["structuredContent"]["state"], "unknown",
        "bad_request must stay unknown: {v2}"
    );
}

#[tokio::test]
async fn old_database_rows_keep_their_meaning_after_opening() {
    let (setup, _bus, _dir) = setup_mock_bus(5000).await;
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (st_seed, _) = ready_request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": "aaaa1111-1111-4111-8111-111111111111@third.fixture",
                "text": "seed",
                "request_id": "req-seed"
            }),
        ),
    )
    .await;
    assert_eq!(st_seed, StatusCode::OK);
    drop(serving);

    {
        let conn = rusqlite::Connection::open(&setup.store_file).unwrap();
        let owner: String = conn
            .query_row(
                "SELECT owner FROM outbound_reservations WHERE request_id='req-seed'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let send_receipt = json!({
            "operation": "Send",
            "receipt": {
                "message_id": "01OLD000000000000000000001",
                "address": "aaaa1111-1111-4111-8111-111111111111@third.fixture",
                "outcome": "delivered"
            }
        })
        .to_string();
        for (req_id, state, receipt) in [
            ("req-old-pending", "pending", None),
            ("req-old-unknown", "unknown", None),
            (
                "req-old-confirmed",
                "confirmed",
                Some(send_receipt.as_str()),
            ),
        ] {
            conn.execute(
                "INSERT INTO outbound_request_fences(owner,request_id) VALUES(?1,?2)",
                rusqlite::params![owner, req_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO outbound_reservations(owner,operation,request_id,payload_hash,sender,grant_id,grant_revision,idempotency_key,target,correlation,framed_text,created_at,retry_until,state,receipt,recovery_until) VALUES(?1,'send',?2,'hash','gateway@leaf.fixture','grant',2,?2,'aaaa1111-1111-4111-8111-111111111111@third.fixture',NULL,'text',?3,?4,?5,?6,?4)",
                rusqlite::params![owner, req_id, now, now + 86400, state, receipt],
            )
            .unwrap();
        }
    }

    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    for (req_id, expected_state) in [
        ("req-old-pending", "pending"),
        ("req-old-unknown", "unknown"),
        ("req-old-confirmed", "confirmed"),
    ] {
        let (st, val, _) = fixture::request(
            &serving,
            "good-token",
            rpc("xmsg_message_status", json!({"request_id": req_id})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{val}");
        assert_eq!(
            val["result"]["structuredContent"]["results"][0]["state"], expected_state,
            "old row {req_id} changed meaning: {val}"
        );
    }
}

fn send_req(id: &str, to: &str) -> Value {
    rpc(
        "xmsg_send",
        json!({"to": to, "text": "hello", "request_id": id}),
    )
}

const TARGET_THIRD: &str = "aaaa1111-1111-4111-8111-111111111111@third.fixture";

#[tokio::test]
async fn crash_between_submission_and_commit_stays_unknown() {
    let (setup, bus, _d) = setup_mock_bus(5000).await;
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (_, v) = ready_request(&serving, "good-token", send_req("crash", TARGET_THIRD)).await;
    assert_eq!(v["result"]["structuredContent"]["state"], "refused", "{v}");
    drop(serving);

    // Simulate crash after submission before outcome commit: pending row with no receipt/refusal.
    let c = rusqlite::Connection::open(&setup.store_file).unwrap();
    assert_eq!(
        c.execute(
            "UPDATE outbound_reservations SET state='pending',receipt=NULL,refusal_reason=NULL,retry_until=created_at+86400,submission_revision=NULL WHERE request_id='crash'",
            [],
        )
        .unwrap(),
        1
    );
    drop(c);

    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (_, v) = ready_request(&serving, "good-token", send_req("crash", TARGET_THIRD)).await;
    assert_eq!(v["result"]["structuredContent"]["state"], "unknown", "{v}");
    assert_eq!(bus.send_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn concurrent_same_id_submits_once() {
    let (setup, bus, _d) = setup_mock_bus(5000).await;
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    ready_request(&serving, "good-token", send_req("warm", TARGET_THIRD)).await;
    bus.behaviors
        .lock()
        .unwrap()
        .push_back(MockSendBehavior::DelayThenError {
            delay: Duration::from_millis(500),
            code: "not_found",
        });
    let (a, b) = tokio::join!(
        fixture::request(&serving, "good-token", send_req("conc", TARGET_THIRD)),
        fixture::request(&serving, "good-token", send_req("conc", TARGET_THIRD))
    );
    assert_eq!(a.0, StatusCode::OK, "{}", a.1);
    assert_eq!(b.0, StatusCode::OK, "{}", b.1);
    let (_, c, _) = fixture::request(&serving, "good-token", send_req("conc", TARGET_THIRD)).await;
    assert_eq!(c["result"]["structuredContent"]["state"], "refused", "{c}");
    assert_eq!(bus.send_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn every_code_through_the_tool() {
    let (setup, bus, _d) = setup_mock_bus(5000).await;
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    ready_request(&serving, "good-token", send_req("warm", TARGET_THIRD)).await;
    for (code, want) in [
        ("not_found", "refused"),
        ("no_listener", "refused"),
        ("not_live", "refused"),
        ("live_elsewhere", "refused"),
        ("ambiguous", "refused"),
        ("gone", "unknown"),
        ("denied", "unknown"),
        ("payload_too_large", "unknown"),
        ("bad_request", "unknown"),
        ("peer_unreachable", "unknown"),
        ("rate_limited", "unknown"),
        ("conflict", "unknown"),
        ("Not_Found", "unknown"),
        ("error", "unknown"),
        ("brand_new", "unknown"),
    ] {
        bus.behaviors
            .lock()
            .unwrap()
            .push_back(MockSendBehavior::Error { code });
        let (_, v, _) = fixture::request(
            &serving,
            "good-token",
            send_req(&format!("c-{code}"), TARGET_THIRD),
        )
        .await;
        assert_eq!(
            v["result"]["structuredContent"]["state"], want,
            "{code} {v}"
        );
        if want == "refused" {
            assert_eq!(
                v["result"]["structuredContent"]["reason"],
                "target_unavailable"
            );
            assert!(
                !v.to_string()
                    .replace(&format!("c-{code}"), "")
                    .contains(code),
                "wire code leaked: {v}"
            );
        }
    }
}

#[tokio::test]
async fn refused_row_closes_retry_window_and_stays_refused_until_retirement() {
    let (setup, bus, _dir) = setup_mock_bus(5000).await;
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (_, v) = ready_request(&serving, "good-token", send_req("r-win", TARGET_THIRD)).await;
    assert_eq!(v["result"]["structuredContent"]["state"], "refused", "{v}");
    assert_eq!(bus.send_calls.load(Ordering::SeqCst), 1);

    {
        let conn = rusqlite::Connection::open(&setup.store_file).unwrap();
        let (created_at, retry_until, recovery_until, refusal_reason): (
            i64,
            i64,
            Option<i64>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT created_at, retry_until, recovery_until, refusal_reason FROM outbound_reservations WHERE request_id='r-win'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            retry_until, created_at,
            "refusal must close retry_until to created_at so an older version cannot resend"
        );
        assert!(
            recovery_until.is_some_and(|r| r > created_at),
            "refused row must keep full recovery_until window: {recovery_until:?}"
        );
        assert_eq!(refusal_reason.as_deref(), Some("target_unavailable"));
    }

    // Even after retry_until is strictly in the past, new version keeps answering `refused`
    // and retention/retirement does not expire it before `recovery_until`.
    {
        let conn = rusqlite::Connection::open(&setup.store_file).unwrap();
        conn.execute(
            "UPDATE outbound_reservations SET created_at = created_at - 10, retry_until = retry_until - 10 WHERE request_id='r-win'",
            [],
        )
        .unwrap();
    }

    let (_, repeat_v, _) =
        fixture::request(&serving, "good-token", send_req("r-win", TARGET_THIRD)).await;
    assert_eq!(
        repeat_v["result"]["structuredContent"]["state"], "refused",
        "{repeat_v}"
    );
    assert_eq!(bus.send_calls.load(Ordering::SeqCst), 1);

    let (_, st_v, _) = fixture::request(
        &serving,
        "good-token",
        rpc("xmsg_message_status", json!({"request_id": "r-win"})),
    )
    .await;
    assert_eq!(
        st_v["result"]["structuredContent"]["results"][0]["state"], "refused",
        "{st_v}"
    );
    assert!(
        st_v["result"]["structuredContent"]["results"][0]
            .get("reconciliation_required")
            .is_none(),
        "{st_v}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn database_without_refusal_column_opened_twice_migrates_and_preserves_old_rows() {
    let (setup, bus, _dir) = setup_mock_bus(5000).await;
    {
        let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
        ready_request(&serving, "good-token", send_req("req-seed", TARGET_THIRD)).await;
    }
    bus.send_calls.store(0, Ordering::SeqCst);
    {
        let conn = rusqlite::Connection::open(&setup.store_file).unwrap();
        let (owner, payload_hash, grant_revision): (String, String, i64) = conn
            .query_row(
                "SELECT owner, payload_hash, grant_revision FROM outbound_reservations WHERE request_id='req-seed'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        conn.execute(
            "DELETE FROM outbound_reservations WHERE request_id='req-seed'",
            [],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM outbound_request_fences WHERE request_id='req-seed'",
            [],
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        conn.execute(
            "INSERT INTO outbound_request_fences(owner,request_id) VALUES(?1,'old-unknown')",
            rusqlite::params![owner],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO outbound_reservations(owner,operation,request_id,payload_hash,sender,grant_id,grant_revision,idempotency_key,target,correlation,framed_text,created_at,retry_until,state,receipt,recovery_until) VALUES(?1,'send','old-unknown',?2,'gateway@leaf.fixture','grant',?3,'old-unknown',?4,NULL,'text',?5,?6,'unknown',NULL,?6)",
            rusqlite::params![owner, payload_hash, grant_revision, TARGET_THIRD, now, now + 86400],
        )
        .unwrap();
        conn.execute_batch("ALTER TABLE outbound_reservations DROP COLUMN refusal_reason;")
            .unwrap();
    }

    let has_col = || {
        rusqlite::Connection::open(&setup.store_file)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('outbound_reservations') WHERE name='refusal_reason'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(has_col(), 0);

    let s1 = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let s2 = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (_, st_before) = ready_request(
        &s1,
        "good-token",
        rpc("xmsg_message_status", json!({"request_id": "old-unknown"})),
    )
    .await;
    assert_eq!(
        st_before["result"]["structuredContent"]["results"][0]["state"], "unknown",
        "{st_before}"
    );
    assert_eq!(has_col(), 0);

    let (a, b) = tokio::join!(
        ready_request(&s1, "good-token", send_req("m1", TARGET_THIRD)),
        ready_request(&s2, "good-token", send_req("m2", TARGET_THIRD)),
    );
    assert!(
        matches!(
            a.1["result"]["structuredContent"]["state"].as_str(),
            Some("refused" | "pending")
        ),
        "{}",
        a.1
    );
    assert!(
        matches!(
            b.1["result"]["structuredContent"]["state"].as_str(),
            Some("refused" | "pending")
        ),
        "{}",
        b.1
    );
    // Ensure both m1 and m2 have settled to `refused` once the shared service lease is free.
    assert_eq!(
        ready_request(&s1, "good-token", send_req("m1", TARGET_THIRD))
            .await
            .1["result"]["structuredContent"]["state"],
        "refused"
    );
    assert_eq!(
        ready_request(&s2, "good-token", send_req("m2", TARGET_THIRD))
            .await
            .1["result"]["structuredContent"]["state"],
        "refused"
    );
    assert_eq!(has_col(), 1);

    for (s, id) in [(&s1, "m1"), (&s2, "m1"), (&s1, "m2"), (&s2, "m2")] {
        let before = bus.send_calls.load(Ordering::SeqCst);
        let (_, v) = ready_request(s, "good-token", send_req(id, TARGET_THIRD)).await;
        assert_eq!(v["result"]["structuredContent"]["state"], "refused", "{v}");
        assert_eq!(bus.send_calls.load(Ordering::SeqCst), before);
    }

    let (old_st, old_rep) =
        ready_request(&s2, "good-token", send_req("old-unknown", TARGET_THIRD)).await;
    assert_eq!(
        old_rep["result"]["structuredContent"]["state"], "unknown",
        "status={old_st} body={old_rep}"
    );
}
