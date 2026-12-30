#![cfg(target_os = "linux")]
//! End-to-end three-node proof: gateway + leaf -> hub -> third node using real `xmsg` daemons.
//!
//! Covers:
//! 1. Exact-address send through a real `default_route` hub to a session on a third node,
//!    with attested origin and gateway record ending as `delivered` (not `unknown`).
//! 2. Reply back into the sending service's custody and no other service's.
//! 3. Attachment round trip (or exact refusal if the forwarded route rejects attachments).
//! 4. Refused sends: label/bare service on third node, unlisted node outside grant, node the
//!    hub has no route to, and send after disabling the grant.
//! 5. Hub restart between send and delivery (delivered once) and third node down (caller not
//!    told `delivered`).
//! 6. Compatibility run with the leaf at `eac913600f32318b7f02b7b27b935dc9225c84c7` (cases 1, 2, 4).

#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;
#[allow(dead_code)]
#[path = "common/real_node.rs"]
mod real_node;

use axum::http::StatusCode;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use xmsg_mcp_gateway::{
    event_store::EventKey,
    grants::{Binding, Store},
    outbound::{Permission, Policy},
    serving::Serving,
};

const R18_REV: &str = "dac62e6682dd1b66b0f1bceffc9f05ca899bc7b8";
const EAC9136_REV: &str = "eac913600f32318b7f02b7b27b935dc9225c84c7";
const THIRD_SESSION_ID: &str = "aaaa1111-1111-4111-8111-111111111111";

fn rpc(name: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
}

fn self_proc_start() -> String {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", std::process::id())).unwrap();
    let end = stat.rfind(')').unwrap();
    stat[end + 2..]
        .split_whitespace()
        .nth(19)
        .unwrap()
        .to_owned()
}

fn write_third_session(third: &real_node::Node) -> Arc<Mutex<Vec<String>>> {
    let sock_path = third.sessions_dir().join("sess-third.sock");
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let inbox = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = inbox.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf).await;
            if !buf.is_empty() {
                sink.lock().unwrap().push(buf);
            }
        }
    });

    let pid = std::process::id();
    std::fs::write(
        third
            .sessions_dir()
            .join(format!("{pid}-{THIRD_SESSION_ID}.json")),
        json!({
            "pid": pid,
            "sessionId": THIRD_SESSION_ID,
            "name": "third-work",
            "cwd": "/workspace",
            "status": "idle",
            "kind": "interactive",
            "startedAt": 1000,
            "updatedAt": 2000,
            "procStart": self_proc_start(),
            "messagingSocketPath": sock_path.display().to_string(),
        })
        .to_string(),
    )
    .unwrap();
    inbox
}

async fn poll_session_delivery(inbox: &Arc<Mutex<Vec<String>>>, expected: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(raw) = inbox
                .lock()
                .unwrap()
                .iter()
                .find(|m| m.contains(expected))
                .cloned()
            {
                return serde_json::from_str::<Value>(raw.trim())
                    .unwrap_or_else(|_| json!({ "raw": raw }));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("third node session did not receive expected message")
}

async fn send_agent_sock(agent_sock: &Path, frame: Value) -> Value {
    let mut stream = UnixStream::connect(agent_sock).await.unwrap();
    let mut line = serde_json::to_vec(&frame).unwrap();
    line.push(b'\n');
    stream.write_all(&line).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader.read_line(&mut resp).await.unwrap();
    serde_json::from_str(resp.trim()).unwrap()
}

async fn call_confirmed(serving: &Serving, token: &str, request: Value) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (status, value, _) = fixture::request(serving, token, request.clone()).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        if value["error"]["code"] == -32004 {
            assert!(
                std::time::Instant::now() < deadline,
                "call_confirmed timed out while reconnecting: {value}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }
        assert!(value.get("error").is_none(), "{value}");
        let state = value["result"]["structuredContent"]["state"].as_str();
        if state == Some("confirmed") {
            return value;
        }
        assert!(
            matches!(state, Some("pending" | "unknown")),
            "unexpected state: {value}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "call_confirmed timed out: {value}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn poll_inbox_item(serving: &Serving, token: &str, message_id: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let (status, inbox, _) =
                fixture::request(serving, token, rpc("xmsg_inbox", json!({}))).await;
            assert_eq!(status, StatusCode::OK, "{inbox}");
            if let Some(found) = inbox["result"]["structuredContent"]["items"]
                .as_array()
                .and_then(|items| items.iter().find(|i| i["message_id"] == message_id))
                .cloned()
            {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("reply did not arrive in gateway custody")
}

#[tokio::test]
#[ignore = "requires revision-verified real daemons (r18); the CI transport job runs this"]
async fn three_node_r18_leaf_full_proof() {
    std::env::remove_var("XMSG_AGENT_SOCK");
    assert!(std::env::var_os("XMSG_AGENT_SOCK").is_none());

    let r18_bin = real_node::binary_for_env_or_pin("XMSG_THREE_NODE_R18_BIN", R18_REV);
    let authority = real_node::Authority::generate();
    let hub_prep = real_node::Prepared::create("hub", "hub", Some(&authority));
    let third_prep = real_node::Prepared::create("third", "third", Some(&authority));
    let leaf_prep = real_node::Prepared::create("gateway", "leaf", Some(&authority));

    // Match nix-config / xmsg.lib.fleet three-node topology:
    // - hub grants leaf `forward` and peers with third
    // - leaf peers ONLY with hub (`default_route = true`)
    // - third peers ONLY with hub and grants hub `relayed`
    hub_prep.peers(&[
        (
            &leaf_prep,
            json!({
                "leaf": true,
                "allow": ["list", "send", "reply", "attachments", "forward"],
                "principals": ["gateway", "alpha-peer"],
                "targets": null
            }),
        ),
        (
            &third_prep,
            json!({
                "allow": ["list", "send", "reply", "attachments"],
                "principals": null,
                "targets": null
            }),
        ),
    ]);
    leaf_prep.peer(
        &hub_prep,
        json!({
            "allow": ["list", "send", "reply", "attachments"],
            "default_route": true,
            "principals": null,
            "targets": null
        }),
    );
    third_prep.peer(
        &hub_prep,
        json!({
            "allow": ["list", "send", "reply", "attachments", "relayed"],
            "principals": null,
            "targets": null
        }),
    );

    let mut hub = hub_prep.launch(&r18_bin).await;
    let mut third = third_prep.launch(&r18_bin).await;
    let leaf = leaf_prep
        .launch_multi_service_leaf(&r18_bin, &["gateway", "alpha-peer"])
        .await;

    // Prove test daemon isolation: HOME and XDG_* sockets live under TempDirs.
    assert!(leaf.temp_path().join("run/register.sock").exists());
    assert!(leaf.temp_path().join("run/agent.sock").exists());

    let third_inbox = write_third_session(&third);
    let third_target = format!("{THIRD_SESSION_ID}@third.fixture");

    let mut setup = fixture::Fixture::new();
    let directory = setup.keys._directory.path().to_path_buf();
    let key_file = directory.join("events.key");
    fixture::private_file(&key_file, &[7u8; 32]);
    let second_binding = Binding {
        service: "alpha-peer".into(),
        issuer: "https://issuer.example/alpha-peer".into(),
        resource: setup.binding.resource.clone(),
        subject: "subject-b".into(),
        hosted_client: "client-b".into(),
    };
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
        store.enroll("grant-b", &second_binding).unwrap();
        store.set_enabled("grant-b", 1, true).unwrap();
        let policy = Policy {
            send: Some(Permission {
                targets: BTreeSet::from(["*@third.fixture".into(), "*@noroute.fixture".into()]),
                required_scope: "identity:read".into(),
            }),
            reply: Some(Permission {
                targets: BTreeSet::from(["*@third.fixture".into(), "*@noroute.fixture".into()]),
                required_scope: "identity:read".into(),
            }),
        };
        store.set_outbound_policy("grant", 2, &policy).unwrap();
        store.set_outbound_policy("grant-b", 2, &policy).unwrap();
    }

    let mut profile_a = setup.config["verifier"].clone();
    profile_a["opaque_default"] = json!(true);
    profile_a["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    let mut profile_b = setup.config["verifier"].clone();
    profile_b["service"] = json!(second_binding.service);
    profile_b["issuer"] = json!(second_binding.issuer);
    profile_b["subject"] = json!(second_binding.subject);
    profile_b["hosted_client"] = json!(second_binding.hosted_client);
    profile_b["required_scopes"] = json!(["identity:read", "events:subscribe"]);

    setup.config.as_object_mut().unwrap().remove("verifier");
    setup.config["verifier_profiles"] = json!([profile_a, profile_b]);
    setup.config["request_timeout_ms"] = json!(60000);
    setup.config["events"] = json!({
        "grants": ["grant", "grant-b"],
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
    let leaf_peer = |service: &str| {
        json!({
            "service": service,
            "expected_node": leaf.config.expected_node,
            "daemon_uid": leaf.config.daemon_uid,
            "register_socket": leaf.config.register_socket,
            "agent_socket": leaf.config.agent_socket,
            "operation_timeout_ms": 15000
        })
    };
    setup.config["messaging"] = json!({
        "peers": [leaf_peer("gateway"), leaf_peer("alpha-peer")],
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 86400,
            "svc_queue_cap": 100,
            "dedup_lifetime_secs": 86400,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 5000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });
    let token_b = {
        let mut tokens = setup.tokens.lock().unwrap();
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
    std::fs::write(&setup.config_file, setup.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();

    // 1. Exact-address send to third node: attested origin + gateway record ends as `delivered`.
    let send_1 = call_confirmed(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": third_target,
                "text": "three-node-hello-1",
                "request_id": "req-3n-1"
            }),
        ),
    )
    .await;
    assert_eq!(
        send_1["result"]["structuredContent"]["receipt"]["receipt"]["outcome"], "delivered",
        "gateway send must end as delivered, got: {send_1}"
    );
    let sent_id_1 = send_1["result"]["structuredContent"]["receipt"]["receipt"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_stat, stat_val, _) = fixture::request(
        &serving,
        "good-token",
        rpc("xmsg_message_status", json!({"request_id": "req-3n-1"})),
    )
    .await;
    assert_eq!(st_stat, StatusCode::OK);
    assert_eq!(
        stat_val["result"]["structuredContent"]["results"][0]["state"], "confirmed",
        "{stat_val}"
    );
    assert_eq!(
        stat_val["result"]["structuredContent"]["results"][0]["receipt"]["receipt"]["outcome"],
        "delivered",
        "{stat_val}"
    );

    let delivered_1 = poll_session_delivery(&third_inbox, "three-node-hello-1").await;
    let delivered_1_text = delivered_1["message"]["content"].as_str().unwrap();
    assert!(
        delivered_1_text.contains("from-name=\"gateway@leaf.fixture\"")
            && delivered_1_text.contains("ref=gateway@leaf.fixture")
            && delivered_1_text.contains("via=hub.fixture"),
        "expected attested origin gateway@leaf.fixture via hub.fixture, got: {delivered_1}"
    );

    // 2. Reply from third node lands in `gateway` custody and NOT in `alpha-peer` custody.
    let reply_resp = send_agent_sock(
        &third.config.agent_socket,
        json!({
            "action": "reply",
            "message_id": sent_id_1,
            "text": "three-node-reply-1"
        }),
    )
    .await;
    assert_eq!(reply_resp["status"], "ok", "{reply_resp}");
    let reply_id = reply_resp["reply"]["pushedMessageId"]
        .as_str()
        .or_else(|| reply_resp["message_id"].as_str())
        .unwrap_or_else(|| panic!("missing pushedMessageId in reply_resp: {reply_resp}"))
        .to_string();

    let inbox_a = poll_inbox_item(&serving, "good-token", &reply_id).await;
    assert_eq!(inbox_a["mailbox"], "gateway@leaf.fixture", "{inbox_a}");
    assert_eq!(inbox_a["origin"]["node"], "third.fixture", "{inbox_a}");
    assert_eq!(inbox_a["origin"]["id"], THIRD_SESSION_ID, "{inbox_a}");

    let (st_b_in, b_in, _) =
        fixture::request(&serving, &token_b, rpc("xmsg_inbox", json!({}))).await;
    assert_eq!(st_b_in, StatusCode::OK);
    assert!(
        !b_in["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["message_id"] == reply_id),
        "alpha-peer must not receive gateway's reply: {b_in}"
    );
    let (st_b_read, b_read, _) = fixture::request(
        &serving,
        &token_b,
        rpc("xmsg_read_message", json!({"message_id": reply_id})),
    )
    .await;
    assert_eq!(st_b_read, StatusCode::OK);
    assert_eq!(b_read["result"]["structuredContent"]["state"], "not_found");

    // 3. Attachment round trip across the forwarded route.
    let (st_att_send, att_send_val, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": third_target,
                "text": "three-node-with-att",
                "request_id": "req-3n-att",
                "attachments": [{
                    "name": "note.txt",
                    "media_type": "text/plain",
                    "text": "three-node-att-payload"
                }]
            }),
        ),
    )
    .await;
    println!("PROVE_3_ATTACHMENT_SEND: status={st_att_send} body={att_send_val}");
    assert_eq!(st_att_send, StatusCode::OK, "{att_send_val}");
    assert!(att_send_val.get("error").is_none(), "{att_send_val}");
    let confirmed_att = call_confirmed(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": third_target,
                "text": "three-node-with-att",
                "request_id": "req-3n-att",
                "attachments": [{
                    "name": "note.txt",
                    "media_type": "text/plain",
                    "text": "three-node-att-payload"
                }]
            }),
        ),
    )
    .await;
    println!("PROVE_3_ATTACHMENT_CONFIRMED: {confirmed_att}");
    assert_eq!(
        confirmed_att["result"]["structuredContent"]["receipt"]["receipt"]["outcome"],
        "delivered"
    );
    let sent_att_id = confirmed_att["result"]["structuredContent"]["receipt"]["receipt"]
        ["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Outbound attachment is proven by its receipt and metadata (only the returned one by content).
    let delivered_att = poll_session_delivery(&third_inbox, "three-node-with-att").await;
    assert!(
        delivered_att["message"]["content"]
            .as_str()
            .unwrap()
            .contains("note.txt"),
        "third session must see attachment metadata: {delivered_att}"
    );
    let attach_resp = send_agent_sock(
        &third.config.agent_socket,
        json!({
            "action": "attach",
            "name": "reply.txt",
            "media_type": "text/plain",
            "data": base64::engine::general_purpose::STANDARD.encode("three-node-reply-att-payload")
        }),
    )
    .await;
    assert_eq!(attach_resp["status"], "ok", "{attach_resp}");
    let att_ref = attach_resp["attachment"].clone();
    let att_reply_resp = send_agent_sock(
        &third.config.agent_socket,
        json!({
            "action": "reply",
            "message_id": sent_att_id,
            "text": "three-node-reply-with-att",
            "attachments": [att_ref]
        }),
    )
    .await;
    println!("PROVE_3_ATTACHMENT_REPLY: {att_reply_resp}");
    assert_eq!(att_reply_resp["status"], "ok", "{att_reply_resp}");
    let att_reply_id = att_reply_resp["reply"]["pushedMessageId"]
        .as_str()
        .unwrap()
        .to_string();
    let inbox_att = poll_inbox_item(&serving, "good-token", &att_reply_id).await;
    println!("PROVE_3_ATTACHMENT_INBOX: {inbox_att}");
    assert_eq!(inbox_att["mailbox"], "gateway@leaf.fixture");
    let (st_read_att, read_att_val, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_read_attachment",
            json!({"message_id": att_reply_id, "index": 0}),
        ),
    )
    .await;
    println!("PROVE_3_ATTACHMENT_READ: status={st_read_att} body={read_att_val}");
    assert_eq!(st_read_att, StatusCode::OK, "{read_att_val}");
    assert_eq!(
        read_att_val["result"]["structuredContent"]["state"], "found",
        "{read_att_val}"
    );
    assert_eq!(
        read_att_val["result"]["structuredContent"]["data"], "three-node-reply-att-payload",
        "{read_att_val}"
    );

    // 4. Refused cases:
    // 4a. Label or bare service on third node.
    for (req_id, bad_target) in [
        ("req-ref-label", "third-work@third.fixture"),
        ("req-ref-svc", "svc@third.fixture"),
    ] {
        let (st, body, _) = fixture::request(
            &serving,
            "good-token",
            rpc(
                "xmsg_send",
                json!({"to": bad_target, "text": "x", "request_id": req_id}),
            ),
        )
        .await;
        println!("PROVE_4_LABEL_OR_SVC ({bad_target}): status={st} body={body}");
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // 4b. Unlisted node outside grant.
    let (st_unl, body_unl, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": format!("{THIRD_SESSION_ID}@unlisted.fixture"),
                "text": "x",
                "request_id": "req-ref-unlisted"
            }),
        ),
    )
    .await;
    println!("PROVE_4_UNLISTED: status={st_unl} body={body_unl}");
    assert_eq!(st_unl, StatusCode::FORBIDDEN);

    // 4c. Node the hub has no route to (admitted in policy: `*@noroute.fixture`).
    let nr_req = rpc(
        "xmsg_send",
        json!({
            "to": format!("{THIRD_SESSION_ID}@noroute.fixture"),
            "text": "x",
            "request_id": "req-ref-noroute"
        }),
    );
    let (st_nr, body_nr, _) = fixture::request(&serving, "good-token", nr_req.clone()).await;
    println!("PROVE_4_HUB_NO_ROUTE: status={st_nr} body={body_nr}");
    assert_eq!(st_nr, StatusCode::OK, "{body_nr}");
    assert_eq!(
        body_nr["result"]["structuredContent"]["state"], "refused",
        "no-route node must be refused, got: {body_nr}"
    );
    assert_eq!(
        body_nr["result"]["structuredContent"]["reason"],
        "target_unavailable"
    );
    assert_eq!(
        body_nr["result"]["structuredContent"]["reconciliation_required"],
        false
    );
    let nr_detail = body_nr["result"]["structuredContent"]["detail"]
        .as_str()
        .unwrap();
    assert!(
        nr_detail.contains("nothing was sent") && nr_detail.contains("new request_id"),
        "expected guidance in detail, got: {nr_detail}"
    );
    let (st_nr_rep, body_nr_rep, _) = fixture::request(&serving, "good-token", nr_req).await;
    assert_eq!(st_nr_rep, StatusCode::OK);
    assert_eq!(
        body_nr_rep["result"]["structuredContent"],
        body_nr["result"]["structuredContent"]
    );
    let (st_nr_stat, nr_stat, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_message_status",
            json!({"request_id": "req-ref-noroute"}),
        ),
    )
    .await;
    assert_eq!(st_nr_stat, StatusCode::OK, "{nr_stat}");
    assert_eq!(
        nr_stat["result"]["structuredContent"]["results"][0]["state"],
        "refused"
    );
    assert_eq!(
        nr_stat["result"]["structuredContent"]["results"][0]["reason"],
        "target_unavailable"
    );
    assert!(
        nr_stat["result"]["structuredContent"]["results"][0]
            .get("reconciliation_required")
            .is_none(),
        "{nr_stat}"
    );

    // 5. Send attempted while hub is stopped (`unknown`), then hub restarted and retried (delivered once) + third node down (`unknown`).
    hub.stop();
    let restart_req = rpc(
        "xmsg_send",
        json!({
            "to": third_target,
            "text": "three-node-after-hub-restart",
            "request_id": "req-3n-hub-restart"
        }),
    );
    let (st_pre_restart, pre_restart_val, _) =
        fixture::request(&serving, "good-token", restart_req.clone()).await;
    assert_eq!(st_pre_restart, StatusCode::OK, "{pre_restart_val}");
    assert_eq!(
        pre_restart_val["result"]["structuredContent"]["state"], "unknown",
        "stopped hub must report unknown: {pre_restart_val}"
    );
    hub.restart(&r18_bin).await;
    let send_after_hub_restart = call_confirmed(&serving, "good-token", restart_req.clone()).await;
    assert_eq!(
        send_after_hub_restart["result"]["structuredContent"]["receipt"]["receipt"]["outcome"],
        "delivered"
    );
    poll_session_delivery(&third_inbox, "three-node-after-hub-restart").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let count_after_restart = third_inbox
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.contains("three-node-after-hub-restart"))
        .count();
    assert_eq!(count_after_restart, 1, "must be delivered exactly once");
    let repeated_after_confirm = call_confirmed(&serving, "good-token", restart_req).await;
    assert_eq!(
        repeated_after_confirm["result"]["structuredContent"]["receipt"]["receipt"]["outcome"],
        "delivered"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let count_after_repeat = third_inbox
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.contains("three-node-after-hub-restart"))
        .count();
    assert_eq!(
        count_after_repeat, 1,
        "repeating confirmed request_id must still deliver exactly once"
    );

    // Third node down: caller is NOT told `delivered`.
    third.stop();
    let (st_down, body_down, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": third_target,
                "text": "three-node-while-down",
                "request_id": "req-3n-third-down"
            }),
        ),
    )
    .await;
    println!("PROVE_5_THIRD_DOWN: status={st_down} body={body_down}");
    assert_eq!(st_down, StatusCode::OK, "{body_down}");
    assert_eq!(
        body_down["result"]["structuredContent"]["state"], "unknown",
        "third node down must report unknown: {body_down}"
    );

    // 4d. Disabled grant refused.
    drop(serving);
    {
        let mut store = Store::open(&setup.store_file).unwrap();
        store.set_enabled("grant", 3, false).unwrap();
    }
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (st_dis, body_dis, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({"to": third_target, "text": "x", "request_id": "req-ref-disabled"}),
        ),
    )
    .await;
    println!("PROVE_4_DISABLED_GRANT: status={st_dis} body={body_dis}");
    assert_eq!(st_dis, StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires revision-verified real daemons (r18 and eac9136); the CI transport job runs this"]
async fn three_node_eac9136_leaf_compat_proof() {
    std::env::remove_var("XMSG_AGENT_SOCK");
    assert!(std::env::var_os("XMSG_AGENT_SOCK").is_none());

    let r18_bin = real_node::binary_for_env_or_pin("XMSG_THREE_NODE_R18_BIN", R18_REV);
    let eac_bin = real_node::binary_for_env_or_pin("XMSG_THREE_NODE_EAC9136_BIN", EAC9136_REV);
    let authority = real_node::Authority::generate();
    let hub_prep = real_node::Prepared::create("hub", "hub", Some(&authority));
    let third_prep = real_node::Prepared::create("third", "third", Some(&authority));
    let leaf_prep = real_node::Prepared::create("gateway", "leaf", Some(&authority));

    hub_prep.peers(&[
        (
            &leaf_prep,
            json!({
                "leaf": true,
                "allow": ["list", "send", "reply", "attachments", "forward"],
                "principals": ["gateway"],
                "targets": null
            }),
        ),
        (
            &third_prep,
            json!({
                "allow": ["list", "send", "reply", "attachments"],
                "principals": null,
                "targets": null
            }),
        ),
    ]);
    leaf_prep.peer(
        &hub_prep,
        json!({
            "allow": ["list", "send", "reply", "attachments"],
            "default_route": true,
            "principals": null,
            "targets": null
        }),
    );
    third_prep.peer(
        &hub_prep,
        json!({
            "allow": ["list", "send", "reply", "attachments", "relayed"],
            "principals": null,
            "targets": null
        }),
    );

    let _hub = hub_prep.launch(&r18_bin).await;
    let third = third_prep.launch(&r18_bin).await;
    let leaf = leaf_prep.launch_leaf(&eac_bin).await;

    let third_inbox = write_third_session(&third);
    let third_target = format!("{THIRD_SESSION_ID}@third.fixture");

    let mut setup = fixture::Fixture::new();
    let directory = setup.keys._directory.path().to_path_buf();
    let key_file = directory.join("events.key");
    fixture::private_file(&key_file, &[7u8; 32]);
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
                targets: BTreeSet::from(["*@third.fixture".into(), "*@noroute.fixture".into()]),
                required_scope: "identity:read".into(),
            }),
            reply: Some(Permission {
                targets: BTreeSet::from(["*@third.fixture".into(), "*@noroute.fixture".into()]),
                required_scope: "identity:read".into(),
            }),
        };
        store.set_outbound_policy("grant", 2, &policy).unwrap();
    }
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
        "peers": [{
            "service": "gateway",
            "expected_node": leaf.config.expected_node,
            "daemon_uid": leaf.config.daemon_uid,
            "register_socket": leaf.config.register_socket,
            "agent_socket": leaf.config.agent_socket,
            "operation_timeout_ms": 15000
        }],
        "manifest": {
            "reply_ttl_secs": 604800,
            "idempotency_ttl_secs": 86400,
            "svc_queue_cap": 100,
            "dedup_lifetime_secs": 86400,
            "max_framed_bytes": 65536
        },
        "result_recovery_secs": 604800,
        "submission_timeout_ms": 5000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });
    std::fs::write(&setup.config_file, setup.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();

    // PROVE 1: exact-address send through eac9136 leaf -> r18 hub -> r18 third node.
    let send_1 = call_confirmed(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({
                "to": third_target,
                "text": "eac-three-node-hello-1",
                "request_id": "req-eac-1"
            }),
        ),
    )
    .await;
    assert_eq!(
        send_1["result"]["structuredContent"]["receipt"]["receipt"]["outcome"],
        "delivered"
    );
    let sent_id_1 = send_1["result"]["structuredContent"]["receipt"]["receipt"]["message_id"]
        .as_str()
        .unwrap()
        .to_string();
    let delivered_1 = poll_session_delivery(&third_inbox, "eac-three-node-hello-1").await;
    let delivered_1_text = delivered_1["message"]["content"].as_str().unwrap();
    assert!(
        delivered_1_text.contains("from-name=\"gateway@leaf.fixture\"")
            && delivered_1_text.contains("ref=gateway@leaf.fixture")
            && delivered_1_text.contains("via=hub.fixture"),
        "expected attested origin gateway@leaf.fixture via hub.fixture, got: {delivered_1}"
    );

    // PROVE 2: reply comes back into gateway custody.
    let reply_resp = send_agent_sock(
        &third.config.agent_socket,
        json!({
            "action": "reply",
            "message_id": sent_id_1,
            "text": "eac-three-node-reply-1"
        }),
    )
    .await;
    assert_eq!(reply_resp["status"], "ok", "{reply_resp}");
    let reply_id = reply_resp["reply"]["pushedMessageId"]
        .as_str()
        .or_else(|| reply_resp["message_id"].as_str())
        .unwrap_or_else(|| panic!("missing pushedMessageId in reply_resp: {reply_resp}"))
        .to_string();
    let inbox_a = poll_inbox_item(&serving, "good-token", &reply_id).await;
    assert_eq!(inbox_a["origin"]["node"], "third.fixture", "{inbox_a}");

    // PROVE 4: refused cases.
    let (st_lbl, _, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({"to": "third-work@third.fixture", "text": "x", "request_id": "req-eac-lbl"}),
        ),
    )
    .await;
    assert_eq!(st_lbl, StatusCode::FORBIDDEN);
    let (st_unl, _, _) = fixture::request(
        &serving,
        "good-token",
        rpc("xmsg_send", json!({"to": format!("{THIRD_SESSION_ID}@unlisted.fixture"), "text": "x", "request_id": "req-eac-unl"})),
    )
    .await;
    assert_eq!(st_unl, StatusCode::FORBIDDEN);
    let eac_nr_req = rpc(
        "xmsg_send",
        json!({"to": format!("{THIRD_SESSION_ID}@noroute.fixture"), "text": "x", "request_id": "req-eac-nr"}),
    );
    let (st_nr, body_nr, _) = fixture::request(&serving, "good-token", eac_nr_req.clone()).await;
    println!("PROVE_4_EAC9136_NO_ROUTE: status={st_nr} body={body_nr}");
    assert_eq!(st_nr, StatusCode::OK, "{body_nr}");
    assert_eq!(
        body_nr["result"]["structuredContent"]["state"], "refused",
        "eac9136 no-route node must be refused, got: {body_nr}"
    );
    assert_eq!(
        body_nr["result"]["structuredContent"]["reason"],
        "target_unavailable"
    );
    assert_eq!(
        body_nr["result"]["structuredContent"]["reconciliation_required"],
        false
    );
    let (st_nr_rep, body_nr_rep, _) = fixture::request(&serving, "good-token", eac_nr_req).await;
    assert_eq!(st_nr_rep, StatusCode::OK);
    assert_eq!(
        body_nr_rep["result"]["structuredContent"],
        body_nr["result"]["structuredContent"]
    );
    drop(serving);
    {
        let mut store = Store::open(&setup.store_file).unwrap();
        store.set_enabled("grant", 3, false).unwrap();
    }
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (st_dis, _, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({"to": third_target, "text": "x", "request_id": "req-eac-dis"}),
        ),
    )
    .await;
    assert_eq!(st_dis, StatusCode::FORBIDDEN);
}
