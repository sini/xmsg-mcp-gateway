#![cfg(target_os = "linux")]
//! A hub that has accepted a message and loses the connection inside the response body.

#[allow(dead_code)]
#[path = "common/serving_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "common/provider.rs"]
mod provider;
#[allow(dead_code)]
#[path = "common/real_node.rs"]
mod real_node;

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Duration;
use xmsg_mcp_gateway::{
    event_store::EventKey,
    grants::Store,
    outbound::{Permission, Policy},
    serving::Serving,
};

const HUB: &str = r#"
import socket, ssl, sys, json
port, directory, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain(directory + "/node.pem", directory + "/node-key.pem")
s = socket.socket(fileno=int(sys.argv[4])) if len(sys.argv) > 4 else socket.create_server(("127.0.0.1", port))
s.listen(16)
print("up", flush=True)
while True:
    raw, _ = s.accept()
    try:
        t = c.wrap_socket(raw, server_side=True)
        data = b""
        while b"\r\n\r\n" not in data:
            d = t.recv(65536)
            if not d: break
            data += d
        head, _, body = data.partition(b"\r\n\r\n")
        line = head.split(b"\r\n")[0].decode()
        n = 0
        for h in head.split(b"\r\n")[1:]:
            if h.lower().startswith(b"content-length:"): n = int(h.split(b":")[1])
        while len(body) < n:
            d = t.recv(65536)
            if not d: break
            body += d
        if line.startswith("POST /fed/v2/messages"):
            with open(log, "a") as f: f.write("ACCEPTED " + json.loads(body)["body"].split("\n")[-1] + "\n")
            t.sendall(b"HTTP/1.1 202 Accepted\r\ncontent-type: application/json\r\ncontent-length: 200\r\n\r\n{\"session_id\":")
            raw.shutdown(socket.SHUT_RDWR)
            t.close()
        else:
            t.sendall(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"); t.close()
    except Exception as e:
        print("err", e, file=sys.stderr, flush=True)
        raw.close()
"#;

struct Kill(std::process::Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn run(env_var: &str, rev: &str) {
    std::env::remove_var("XMSG_AGENT_SOCK");
    let bin = real_node::binary_for_env_or_pin(env_var, rev);
    let authority = real_node::Authority::generate();
    let hub = real_node::Prepared::create("hub", "hub", Some(&authority));
    let leaf_prep = real_node::Prepared::create("gateway", "leaf", Some(&authority));
    leaf_prep.peer(
        &hub,
        json!({"allow":["list","send","reply","attachments"],"default_route":true,"principals":null,"targets":null}),
    );
    let hub_dir = hub.rv_dir();
    let log = hub_dir.join("accepted.log");
    let script = hub_dir.join("hub.py");
    std::fs::write(&script, HUB).unwrap();
    let port = hub.port;
    let _hub = hub.rv_release();
    let _py = Kill(
        std::process::Command::new("python3")
            .arg(&script)
            .arg(port.to_string())
            .arg(&hub_dir)
            .arg(&log)
            .spawn()
            .unwrap(),
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    let leaf = leaf_prep.launch_leaf(&bin).await;

    let mut setup = fixture::Fixture::new();
    let key_file = setup.keys._directory.path().join("events.key");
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
        store
            .set_outbound_policy(
                "grant",
                2,
                &Policy {
                    send: Some(Permission {
                        targets: BTreeSet::from(["*@third.fixture".into()]),
                        required_scope: "identity:read".into(),
                    }),
                    reply: None,
                },
            )
            .unwrap();
    }
    setup.tokens.lock().unwrap().get_mut("good-token").unwrap()["scope"] =
        json!("identity:read events:subscribe");
    setup.config["verifier"]["required_scopes"] = json!(["identity:read", "events:subscribe"]);
    setup.config["request_timeout_ms"] = json!(60000);
    setup.config["events"] =
        json!({"grants":["grant"],"key_file":key_file,"dispatch_timeout_ms":13000});
    setup.config["messaging"] = json!({
        "peers":[{"service":"gateway","expected_node":leaf.config.expected_node,"daemon_uid":leaf.config.daemon_uid,
          "register_socket":leaf.config.register_socket,"agent_socket":leaf.config.agent_socket,"operation_timeout_ms":15000}],
        "manifest":{"reply_ttl_secs":604800,"idempotency_ttl_secs":86400,"svc_queue_cap":100,"dedup_lifetime_secs":86400,"max_framed_bytes":65536},
        "result_recovery_secs":604800,"submission_timeout_ms":13000,"max_reservations":100,"max_retained_bytes":1048576
    });
    std::fs::write(&setup.config_file, setup.config.to_string()).unwrap();
    let serving = Serving::from_owner_file(&setup.config_file).await.unwrap();
    let send = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"xmsg_send","arguments":{
        "to":"aaaa1111-1111-4111-8111-111111111111@third.fixture","text":"rv114-body","request_id":"rv114"}}});
    let mut last: Value = Value::Null;
    for _ in 0..100 {
        let (_, v, _) = fixture::request(&serving, "good-token", send.clone()).await;
        last = v;
        if last["error"]["code"] != -32004 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let accepted = std::fs::read_to_string(&log).unwrap_or_default();
    println!(
        "RV114 leaf={rev} gateway={} hub_log={accepted:?}",
        last["result"]["structuredContent"]
    );
    println!(
        "RV114 leaf log tail: {}",
        leaf.diagnostics()
            .lines()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .join(" | ")
    );
    assert!(
        accepted.contains("ACCEPTED rv114-body"),
        "stand-in hub never took the message"
    );
    assert_eq!(
        last["result"]["structuredContent"]["state"], "unknown",
        "accepted message reported as refused"
    );
}

#[tokio::test]
#[ignore = "requires revision-verified real daemons (r18 and eac9136); the CI transport job runs this"]
async fn r18() {
    run(
        "XMSG_THREE_NODE_R18_BIN",
        "dac62e6682dd1b66b0f1bceffc9f05ca899bc7b8",
    )
    .await
}

#[tokio::test]
#[ignore = "requires revision-verified real daemons (r18 and eac9136); the CI transport job runs this"]
async fn eac() {
    run(
        "XMSG_THREE_NODE_EAC9136_BIN",
        "eac913600f32318b7f02b7b27b935dc9225c84c7",
    )
    .await
}
