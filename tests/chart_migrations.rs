use std::path::PathBuf;
use std::process::Command;

fn chart_migrations() -> Vec<String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("charts/xmsg-mcp-gateway/templates/_helpers.tpl");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let start = text
        .find("{{- define \"gw.migrations\" -}}")
        .expect("gw.migrations definition missing from _helpers.tpl");
    let block = &text[start..];
    let end = block
        .find("{{- range $steps }}")
        .expect("gw.migrations range loop missing");
    let steps_block = &block[..end];

    let mut out = Vec::new();
    let mut rest = steps_block;
    while let Some(q1) = rest.find('"') {
        rest = &rest[q1 + 1..];
        let Some(q2) = rest.find('"') else { break };
        let token = &rest[..q2];
        if token.starts_with("migrate-") {
            out.push(token.to_owned());
        }
        rest = &rest[q2 + 1..];
    }
    out
}

fn binary_migrations() -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("grants.db");
    let bin = env!("CARGO_BIN_EXE_xmsg-mcp-gateway");

    let init = Command::new(bin)
        .args(["--state", db.to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let pending = Command::new(bin)
        .args(["--state", db.to_str().unwrap(), "migrations-pending"])
        .output()
        .unwrap();
    assert_eq!(
        pending.status.code(),
        Some(10),
        "expected exit 10 from migrations-pending on fresh store, got {:?}",
        pending.status.code()
    );
    String::from_utf8(pending.stdout)
        .unwrap()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn chart_runs_every_binary_migration_in_order() {
    let binary = binary_migrations();
    let chart = chart_migrations();

    let missing: Vec<&str> = binary
        .iter()
        .filter(|m| !chart.contains(m))
        .map(String::as_str)
        .collect();
    assert!(
        missing.is_empty(),
        "Helm chart gw.migrations is missing binary migrations: {missing:?}\nbinary: {binary:?}\nchart: {chart:?}"
    );
    assert_eq!(
        chart, binary,
        "Helm chart gw.migrations order/set differs from binary migrations-pending"
    );
}
