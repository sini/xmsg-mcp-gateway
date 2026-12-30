#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;
#[allow(dead_code)]
#[path = "common/real_node.rs"]
mod real_node;

use std::collections::BTreeSet;
use std::time::Duration;

use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use xmsg_mcp_gateway::{
    event_store::EventKey,
    grants::{Binding, Store},
    outbound::{Permission, Policy},
    serving::Serving,
};

fn rpc(name: &str, args: Value) -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})
}

async fn confirmed_call(serving: &Serving, token: &str, request: Value) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (status, value, _) = fixture::request(serving, token, request.clone()).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        if value["error"]["code"] == -32004 {
            assert!(
                std::time::Instant::now() < deadline,
                "confirmed_call timed out while reconnecting: {value}"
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
            "confirmed_call timed out: {value}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn poll_inbox_item(serving: &Serving, token: &str, message_id: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(10), async {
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
    .expect("inbound message did not arrive in owned custody")
}

async fn poll_hub_message(
    receiver: &mut xmsg::client::RegisteredService,
    expected_text: &str,
) -> xmsg::client::Delivery {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(delivery) = receiver.poll(1).await.unwrap() {
                if delivery.text().contains(expected_text) {
                    receiver.ack(delivery.message_id()).await.unwrap();
                    return delivery;
                }
                receiver.ack(delivery.message_id()).await.unwrap();
            }
        }
    })
    .await
    .expect("hub receiver did not receive expected message")
}

#[tokio::test]
#[ignore = "requires a revision-verified real daemon; the mandatory CI profile runs this"]
async fn multi_service_leaf_isolates_send_reply_inbox_attachments_restart_and_retirement() {
    std::env::remove_var("XMSG_AGENT_SOCK");
    assert!(std::env::var_os("XMSG_AGENT_SOCK").is_none());

    let binary = real_node::pinned_binary();
    let authority = real_node::Authority::generate();
    let hub_prep = real_node::Prepared::create("receiver", "hub", Some(&authority));
    let leaf_prep = real_node::Prepared::create("gateway", "leaf", Some(&authority));
    hub_prep.peer(
        &leaf_prep,
        json!({
            "leaf": true,
            "allow": ["list", "send", "reply", "attachments"],
            "principals": ["gateway", "peer-b"],
            "targets": null
        }),
    );
    leaf_prep.peer(
        &hub_prep,
        json!({
            "allow": ["list", "send", "reply", "attachments"],
            "principals": null,
            "targets": null
        }),
    );
    let hub = hub_prep.launch(&binary).await;
    let mut leaf = leaf_prep
        .launch_multi_service_leaf(&binary, &["gateway", "peer-b"])
        .await;

    // Verify leaf sockets exist under the temp directory (HOME and XDG_* are isolated to the TempDir).
    assert!(leaf.temp_path().join("run/register.sock").exists());
    assert!(leaf.temp_path().join("run/agent.sock").exists());

    let mut receiver = hub.config.register().await.unwrap();
    let receiver_client = receiver.agent_client();

    let mut setup = fixture::Fixture::new();
    let directory = setup.keys._directory.path().to_path_buf();
    let key_file = directory.join("events.key");
    fixture::private_file(&key_file, &[7u8; 32]);
    let second_binding = Binding {
        service: "peer-b".into(),
        issuer: "https://issuer.example/peer-b".into(),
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
                targets: BTreeSet::from(["receiver@hub.fixture".into()]),
                required_scope: "identity:read".into(),
            }),
            reply: Some(Permission {
                targets: BTreeSet::from(["receiver@hub.fixture".into()]),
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
        "peers": [leaf_peer("gateway"), leaf_peer("peer-b")],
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

    // 1. Send per service with no crossover.
    confirmed_call(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({"to":"receiver@hub.fixture","text":"from-a-1","request_id":"req-a-1"}),
        ),
    )
    .await;
    let del_a = poll_hub_message(&mut receiver, "from-a-1").await;
    assert_eq!(del_a.origin().service.as_deref(), Some("gateway"));

    confirmed_call(
        &serving,
        &token_b,
        rpc(
            "xmsg_send",
            json!({"to":"receiver@hub.fixture","text":"from-b-1","request_id":"req-b-1"}),
        ),
    )
    .await;
    let del_b = poll_hub_message(&mut receiver, "from-b-1").await;
    assert_eq!(del_b.origin().service.as_deref(), Some("peer-b"));

    // 2. Inbox, attachments, and reply per service with no crossover.
    let staged_a = receiver_client
        .attach(xmsg::client::AttachRequest {
            media_type: Some("text/plain".into()),
            name: Some("alpha.txt".into()),
            data: Some(STANDARD.encode(b"alpha-secret-payload")),
            ..Default::default()
        })
        .await
        .unwrap();
    let att_a: xmsg::client::AttachmentRef =
        serde_json::from_value(staged_a["attachment"].clone()).unwrap();
    let msg_to_a = receiver_client
        .send_with_attachments(
            "gateway@leaf.fixture",
            "inbound for gateway",
            None,
            std::slice::from_ref(&att_a),
        )
        .await
        .unwrap();

    let staged_b = receiver_client
        .attach(xmsg::client::AttachRequest {
            media_type: Some("text/plain".into()),
            name: Some("beta.txt".into()),
            data: Some(STANDARD.encode(b"beta-secret-payload")),
            ..Default::default()
        })
        .await
        .unwrap();
    let att_b: xmsg::client::AttachmentRef =
        serde_json::from_value(staged_b["attachment"].clone()).unwrap();
    let msg_to_b = receiver_client
        .send_with_attachments(
            "peer-b@leaf.fixture",
            "inbound for peer-b",
            None,
            std::slice::from_ref(&att_b),
        )
        .await
        .unwrap();

    poll_inbox_item(&serving, "good-token", &msg_to_a.message_id).await;
    poll_inbox_item(&serving, &token_b, &msg_to_b.message_id).await;

    // Cross-peer inbox must omit the other principal's messages in both directions.
    let (st_in_a, in_a, _) =
        fixture::request(&serving, "good-token", rpc("xmsg_inbox", json!({}))).await;
    assert_eq!(st_in_a, StatusCode::OK);
    assert!(
        !in_a["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["message_id"] == msg_to_b.message_id),
        "gateway inbox must not include peer-b message: {in_a}"
    );
    let (st_in_b, in_b, _) =
        fixture::request(&serving, &token_b, rpc("xmsg_inbox", json!({}))).await;
    assert_eq!(st_in_b, StatusCode::OK);
    assert!(
        !in_b["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["message_id"] == msg_to_a.message_id),
        "peer-b inbox must not include gateway message: {in_b}"
    );

    // Cross-peer read must report not_found in both directions.
    for (tok, other_id, label) in [
        ("good-token", &msg_to_b.message_id, "a-to-b"),
        (token_b.as_str(), &msg_to_a.message_id, "b-to-a"),
    ] {
        let (st_cross, cross, _) = fixture::request(
            &serving,
            tok,
            rpc("xmsg_read_message", json!({"message_id": other_id})),
        )
        .await;
        assert_eq!(st_cross, StatusCode::OK, "{label}: {cross}");
        assert_eq!(
            cross["result"]["structuredContent"]["state"], "not_found",
            "{label}: {cross}"
        );

        let (st_cross_att, cross_att, _) = fixture::request(
            &serving,
            tok,
            rpc(
                "xmsg_read_attachment",
                json!({"message_id": other_id, "index": 0}),
            ),
        )
        .await;
        assert_eq!(st_cross_att, StatusCode::OK, "{label} att: {cross_att}");
        assert_eq!(
            cross_att["result"]["structuredContent"]["state"], "not_found",
            "{label} att must not read other peer's attachment: {cross_att}"
        );

        let (st_cross_rep, cross_rep, _) = fixture::request(
            &serving,
            tok,
            rpc(
                "xmsg_reply",
                json!({"message_id": other_id, "text": "cross-reply", "request_id": format!("cross-rep-{label}")}),
            ),
        )
        .await;
        assert_eq!(
            st_cross_rep,
            StatusCode::FORBIDDEN,
            "{label} reply must be forbidden for other peer's message: {cross_rep}"
        );
    }

    let (st_att_a, read_att_a, _) = fixture::request(
        &serving,
        "good-token",
        rpc(
            "xmsg_read_attachment",
            json!({"message_id": msg_to_a.message_id, "index": 0}),
        ),
    )
    .await;
    assert_eq!(st_att_a, StatusCode::OK);
    assert_eq!(
        read_att_a["result"]["structuredContent"]["data"],
        "alpha-secret-payload"
    );

    let (st_att_b, read_att_b, _) = fixture::request(
        &serving,
        &token_b,
        rpc(
            "xmsg_read_attachment",
            json!({"message_id": msg_to_b.message_id, "index": 0}),
        ),
    )
    .await;
    assert_eq!(st_att_b, StatusCode::OK);
    assert_eq!(
        read_att_b["result"]["structuredContent"]["data"],
        "beta-secret-payload"
    );

    confirmed_call(
        &serving,
        "good-token",
        rpc(
            "xmsg_reply",
            json!({"message_id": msg_to_a.message_id, "text": "reply-a-1", "request_id": "rep-a-1"}),
        ),
    )
    .await;
    let rep_a = poll_hub_message(&mut receiver, "reply-a-1").await;
    assert_eq!(rep_a.origin().service.as_deref(), Some("gateway"));

    confirmed_call(
        &serving,
        &token_b,
        rpc(
            "xmsg_reply",
            json!({"message_id": msg_to_b.message_id, "text": "reply-b-1", "request_id": "rep-b-1"}),
        ),
    )
    .await;
    let rep_b = poll_hub_message(&mut receiver, "reply-b-1").await;
    assert_eq!(rep_b.origin().service.as_deref(), Some("peer-b"));

    // 3. Gateway restart preserves both services without crossover.
    drop(serving);
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    confirmed_call(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({"to":"receiver@hub.fixture","text":"from-a-2","request_id":"req-a-2"}),
        ),
    )
    .await;
    assert_eq!(
        poll_hub_message(&mut receiver, "from-a-2")
            .await
            .origin()
            .service
            .as_deref(),
        Some("gateway")
    );
    confirmed_call(
        &serving,
        &token_b,
        rpc(
            "xmsg_send",
            json!({"to":"receiver@hub.fixture","text":"from-b-2","request_id":"req-b-2"}),
        ),
    )
    .await;
    assert_eq!(
        poll_hub_message(&mut receiver, "from-b-2")
            .await
            .origin()
            .service
            .as_deref(),
        Some("peer-b")
    );

    // 4. Leaf restart reconnects both services and preserves attribution.
    leaf.restart_multi_service_leaf(&binary, &["gateway", "peer-b"])
        .await;
    confirmed_call(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({"to":"receiver@hub.fixture","text":"from-a-3","request_id":"req-a-3"}),
        ),
    )
    .await;
    assert_eq!(
        poll_hub_message(&mut receiver, "from-a-3")
            .await
            .origin()
            .service
            .as_deref(),
        Some("gateway")
    );
    confirmed_call(
        &serving,
        &token_b,
        rpc(
            "xmsg_send",
            json!({"to":"receiver@hub.fixture","text":"from-b-3","request_id":"req-b-3"}),
        ),
    )
    .await;
    assert_eq!(
        poll_hub_message(&mut receiver, "from-b-3")
            .await
            .origin()
            .service
            .as_deref(),
        Some("peer-b")
    );
    let after_restart_a = receiver_client
        .send("gateway@leaf.fixture", "inbound-after-restart-a", None)
        .await
        .unwrap();
    let after_restart_b = receiver_client
        .send("peer-b@leaf.fixture", "inbound-after-restart-b", None)
        .await
        .unwrap();
    poll_inbox_item(&serving, "good-token", &after_restart_a.message_id).await;
    poll_inbox_item(&serving, &token_b, &after_restart_b.message_id).await;

    // 5. Retiring peer-b while keeping its profile and messaging.peers entry leaves gateway working.
    drop(serving);
    {
        let mut store = Store::open(&setup.store_file).unwrap();
        store.set_enabled("grant-b", 3, false).unwrap();
    }
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let (st_ret_b, _, _) = fixture::request(&serving, &token_b, rpc("xmsg_inbox", json!({}))).await;
    assert_eq!(st_ret_b, StatusCode::FORBIDDEN);
    confirmed_call(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({"to":"receiver@hub.fixture","text":"from-a-4","request_id":"req-a-4"}),
        ),
    )
    .await;
    assert_eq!(
        poll_hub_message(&mut receiver, "from-a-4")
            .await
            .origin()
            .service
            .as_deref(),
        Some("gateway")
    );
}

#[tokio::test]
#[ignore = "requires a revision-verified real daemon; the mandatory CI profile runs this"]
async fn single_principal_setup_against_r17_leaf_is_unchanged() {
    std::env::remove_var("XMSG_AGENT_SOCK");
    let binary = real_node::pinned_binary();
    let authority = real_node::Authority::generate();
    let hub_prep = real_node::Prepared::create("receiver", "hub", Some(&authority));
    let leaf_prep = real_node::Prepared::create("gateway", "leaf", Some(&authority));
    hub_prep.peer(
        &leaf_prep,
        json!({
            "leaf": true,
            "allow": ["list", "send", "reply"],
            "principals": ["gateway"],
            "targets": null
        }),
    );
    leaf_prep.peer(
        &hub_prep,
        json!({
            "allow": ["list", "send", "reply"],
            "principals": null,
            "targets": null
        }),
    );
    let hub = hub_prep.launch(&binary).await;
    let leaf = leaf_prep.launch_leaf(&binary).await;
    let mut receiver = hub.config.register().await.unwrap();

    let mut setup = fixture::Fixture::new();
    let key_file = setup.keys._directory.path().join("events.key");
    fixture::private_file(&key_file, &[7u8; 32]);
    {
        let mut store = Store::open(&setup.store_file).unwrap();
        store.migrate_custody().unwrap();
        store.migrate_outbound().unwrap();
        store
            .migrate_events(&EventKey::load(&key_file).unwrap())
            .unwrap();
        store.migrate_retirement().unwrap();
        store.migrate_outbound_owner().unwrap();
        let policy = Policy {
            send: Some(Permission {
                targets: BTreeSet::from(["receiver@hub.fixture".into()]),
                required_scope: "identity:read".into(),
            }),
            reply: None,
        };
        store.set_outbound_policy("grant", 2, &policy).unwrap();
    }
    setup.config["request_timeout_ms"] = json!(60000);
    setup.config["events"] = json!({
        "grant_id": "grant",
        "key_file": key_file,
        "dispatch_timeout_ms": 13000
    });
    setup.config["messaging"] = json!({
        "xmsg": {
            "service": "gateway",
            "expected_node": leaf.config.expected_node,
            "daemon_uid": leaf.config.daemon_uid,
            "register_socket": leaf.config.register_socket,
            "agent_socket": leaf.config.agent_socket,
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
        "submission_timeout_ms": 5000,
        "max_reservations": 100,
        "max_retained_bytes": 1048576
    });
    setup.config["verifier"]["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    setup.tokens.lock().unwrap().get_mut("good-token").unwrap()["scope"] =
        json!("identity:read events:subscribe");
    std::fs::write(&setup.config_file, setup.config.to_string()).unwrap();

    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    confirmed_call(
        &serving,
        "good-token",
        rpc(
            "xmsg_send",
            json!({"to":"receiver@hub.fixture","text":"single-r17","request_id":"req-single-1"}),
        ),
    )
    .await;
    assert_eq!(
        poll_hub_message(&mut receiver, "single-r17")
            .await
            .origin()
            .service
            .as_deref(),
        Some("gateway")
    );
}

#[tokio::test]
#[ignore = "requires a revision-verified real daemon; the mandatory CI profile runs this"]
async fn two_principals_against_single_principal_leaf_refuses_second_registration_and_unbound_agent_is_refused(
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    std::env::remove_var("XMSG_AGENT_SOCK");
    let binary = real_node::pinned_binary();
    let authority = real_node::Authority::generate();
    let hub_prep = real_node::Prepared::create("receiver", "hub", Some(&authority));

    // 1. On a single-principal leaf (no second --leaf-principal admitted), registering a second
    //    principal is refused at register.sock before any send/reply/inbox can happen.
    let single_leaf_prep = real_node::Prepared::create("gateway", "leaf", Some(&authority));
    single_leaf_prep.peer(&hub_prep, json!({"principals": null, "targets": null}));
    let single_leaf = single_leaf_prep.launch_leaf(&binary).await;
    let mut second_opts = single_leaf.config.clone();
    second_opts.service = "peer-b".into();
    assert!(
        second_opts.register().await.is_err(),
        "second principal must be refused by single-principal leaf"
    );

    // 2. On a multi-service r17 leaf (leaf_bind_v1), an agent.sock connection that omits
    //    bind_service is refused before any operation.
    let multi_leaf_prep = real_node::Prepared::create("gateway", "leaf", Some(&authority));
    multi_leaf_prep.peer(&hub_prep, json!({"principals": null, "targets": null}));
    let multi_leaf = multi_leaf_prep
        .launch_multi_service_leaf(&binary, &["gateway", "peer-b"])
        .await;
    let mut stream = BufReader::new(
        UnixStream::connect(&multi_leaf.config.agent_socket)
            .await
            .unwrap(),
    );
    stream
        .get_mut()
        .write_all(b"{\"action\":\"list\"}\n")
        .await
        .unwrap();
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["status"], "error", "{resp}");
}
