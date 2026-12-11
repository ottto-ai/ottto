//! Emitted-body receipts for Desktop request-one session starts.

use super::super::*;
use crate::snapshots::{add_desktop_subagent_input, desktop_root_rows};

fn differing_paths(left: &[u8], right: &[u8]) -> Vec<String> {
    fn visit(left: Option<&Value>, right: Option<&Value>, path: &str, out: &mut Vec<String>) {
        if left == right {
            return;
        }
        match (left, right) {
            (Some(Value::Object(left)), Some(Value::Object(right))) => {
                let keys = left.keys().chain(right.keys()).collect::<BTreeSet<_>>();
                for key in keys {
                    let segment = key.replace('~', "~0").replace('/', "~1");
                    visit(
                        left.get(key),
                        right.get(key),
                        &format!("{path}/{segment}"),
                        out,
                    );
                }
            }
            (Some(Value::Array(left)), Some(Value::Array(right))) => {
                for index in 0..left.len().max(right.len()) {
                    visit(
                        left.get(index),
                        right.get(index),
                        &format!("{path}/{index}"),
                        out,
                    );
                }
            }
            _ => out.push(path.to_owned()),
        }
    }
    let left: Value = serde_json::from_slice(left).unwrap();
    let right: Value = serde_json::from_slice(right).unwrap();
    let mut paths = Vec::new();
    visit(Some(&left), Some(&right), "", &mut paths);
    paths
}

fn desktop_start_receipt(name: &str, mut rows: Vec<Value>, check: impl FnOnce(&Value)) {
    let first_at = "2026-10-27T06:59:00Z";
    rows[0]["payload"]["timestamp"] = json!(first_at);
    rows.insert(
        1,
        json!({"type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-1"}}),
    );
    rows.push(
        json!({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn-1"}}),
    );
    let opening: String = rows
        .into_iter()
        .map(|mut row| {
            row["timestamp"] = json!(first_at);
            row.to_string() + "\n"
        })
        .collect();

    let source = SnapshotSource::Codex;
    let c = corpus(name);
    let mut disk = Disk::with_route(&c, source);
    let path = c.root.join("rollout.jsonl");
    std::fs::write(&path, opening).unwrap();
    input_clock(&path);
    let scanner = E2ScanFixture::default();
    disk.begin(&scanner, source);
    let (mut index, warm, modes) = other_page(&c, &scanner, source, ScanIndex::default());
    assert_eq!(modes, (1, 0, 0));
    assert_eq!(warm.snapshots.len(), 1, "opening is emitted");
    let accepted = BTreeSet::from([warm.snapshots[0].snapshot_fingerprint.clone()]);
    index.record_accepted_snapshot_fingerprints(&accepted);
    let prior = disk.commit(&scanner.cache, source, &mut index);

    let mut thread = (28_934, 0, 50);
    append(
        &path,
        &codex_model_turn("gpt-5.6-sol", "turn-2", (300, 0, 5), &mut thread),
    );
    input_clock(&path);
    let restart = disk.owner(source);
    save_inputs(&c);
    let (_, tail, modes) = other_page(&c, &scanner, source, prior.clone());
    assert_eq!(modes, (0, 1, 0));
    let (_, full, modes) = other_page(&c, &E2ScanFixture::default(), source, prior.clone());
    assert_eq!(modes, (1, 0, 0));
    let (_, restored, modes) = other_page(&c, &restart, source, prior);
    assert_eq!(modes, (0, 1, 0));

    let raw = other_wire(source, &tail);
    let cold = other_wire(source, &full);
    let restart = other_wire(source, &restored);
    assert!(
        raw == cold && cold == restart,
        "envelope differs: Tail vs cold Full paths {:?}; restore vs cold Full paths {:?}",
        differing_paths(&raw, &cold),
        differing_paths(&restart, &cold)
    );
    let wire: Value = serde_json::from_slice(&raw).unwrap();
    let snapshots = wire["snapshots"].as_array().unwrap();
    assert_eq!(snapshots.len(), 1);
    let start = &snapshots[0]["session_start"];
    assert_eq!(start["first_request_uncached_input_tokens"], 28_934);
    check(start);
    receipt(name, &[ReceiptBody::new(raw, source, tail.snapshots)]);
}

#[test]
fn codex_desktop_root_start() {
    let name = "codex_desktop_root_start";
    if !supported(name) {
        return;
    }
    let (rows, _) = desktop_root_rows(ROOT);
    desktop_start_receipt(name, rows, |start| {
        assert_eq!(start["start_tokens_method"], "o200k_base_v1");
        assert!(start.get("start_tokens_unavailable").is_none());
        for (part, tokens) in [
            ("system", 5_410),
            ("instructions", 507),
            ("skills", 8_666),
            ("mcp_names", 933),
            ("hooks_env", 655),
            ("prompt", 828),
            ("other", 2_241),
        ] {
            assert_eq!(start[format!("start_tokens_{part}")], tokens);
        }
        assert_eq!(start["start_mcp_servers_method"], "mcp_servers_v1");
        let roster = start["start_mcp_servers"].as_array().unwrap();
        let hub = roster
            .iter()
            .find(|row| row["server"] == "mcp__hub")
            .expect("the deferred namespace is emitted");
        assert!(hub["deferred_tokens"].as_u64().is_some_and(|n| n > 0));
    });
}

#[test]
fn codex_desktop_subagent_start() {
    let name = "codex_desktop_subagent_start";
    if !supported(name) {
        return;
    }
    let (mut rows, _) = desktop_root_rows(ROOT);
    add_desktop_subagent_input(&mut rows);
    desktop_start_receipt(name, rows, |start| {
        assert_eq!(start["start_tokens_unavailable"], "input_not_supported");
        assert!(start
            .as_object()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with("start_tokens_") || key == "start_tokens_unavailable"));
        let roster = start["start_mcp_servers"].as_array().unwrap();
        assert!(roster.iter().any(|row| row["server"] == "mcp__hub"));
        assert!(roster
            .iter()
            .all(|row| row.get("deferred_tokens").is_none()));
    });
}
