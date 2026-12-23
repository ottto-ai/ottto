//! Observations for the context reader's synthetic cache fixtures: which
//! fixture lines the money resolver keeps, by response key.
use super::*;
use crate::snapshots::{claude_response_key, ClaudeResolveFailure};

type Slots = Vec<(String, Vec<usize>)>;

/// Keep fixture ordinals (including keyless occurrences) through resolution.
pub(crate) fn resolve(lines: &[Value]) -> (Slots, usize) {
    let mut acc = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    let mut ordinals = BTreeMap::<String, Vec<usize>>::new();
    for (i, line) in lines.iter().enumerate() {
        let before = acc.claude_response_record_count;
        let key = claude_response_key(line, acc.claude_response_sequence);
        apply_claude_code_line(line, &mut acc);
        if acc.claude_response_record_count > before {
            ordinals.entry(key).or_default().push(i);
        }
    }
    let book = acc.claude_responses.clone();
    let keys: Vec<_> = book.slot_keys().into_iter().map(str::to_owned).collect();
    acc.finalize_claude_responses();
    let (responses, _, selectors) = book.into_parts();
    let mut conflicts = 0;
    let mut resolved = Vec::new();
    for response in responses {
        match response.resolve_classified(&selectors) {
            Ok(r) => {
                let key = &keys[r.sequence as usize];
                resolved.push((key.to_owned(), ordinals.remove(key).unwrap()));
            }
            Err(ClaudeResolveFailure::Conflict) => conflicts += 1,
            Err(ClaudeResolveFailure::Decode) => panic!("unreadable fixture"),
        }
    }
    (resolved, conflicts)
}

pub(crate) fn change(seconds: i64) -> Value {
    let mut v = line("shared", &at(seconds), 10);
    v["message"]["diagnostics"]["cache_miss_reason"] = json!({
        "type":"tools_changed","cache_missed_input_tokens":10
    });
    v
}

pub(crate) fn birth() -> i64 {
    (t0() / 1_000_000_000) as i64
}

// Kept, removed, held after the page decision.
type Decision = (u64, u64, bool);
fn decisions(mut items: Vec<SnapshotItem>, index: &ScanIndex) -> Vec<Decision> {
    decide_page_copies(&mut items, index);
    items
        .iter()
        .map(|item| {
            let e = &fold(item).entity;
            (e.totals().1, e.removed_requests, e.held)
        })
        .collect()
}

pub(crate) fn prefix(lines: &[Value], proved: bool) -> Decision {
    let path = root_file("cache-prefix");
    let mut index = ScanIndex::default();
    if proved {
        hold_in_folder(&mut index, &path, &["shared"]);
    }
    let items = read_items(&path, Some(t0()), &index, lines);
    let result = decisions(items, &index);
    cleanup(&[&path]);
    assert_eq!(result.len(), 1);
    result[0]
}

pub(crate) fn twins(a: &[Value], b: &[Value], child: bool) -> Vec<Decision> {
    paired_items(a, b, child, t0(), 1, decisions)
}

/// First file birth in seconds for a pair eligible for same-session page proof.
pub(crate) fn copy_birth() -> i64 {
    COPY_PROOF_FROM / 1000
}

/// Use the same page decision for item parity, retaining the actual grains.
pub(crate) fn billed_items(a: &[Value], b: Option<(&[Value], bool)>) -> Vec<SnapshotItem> {
    let index = ScanIndex::default();
    if let Some((second, child)) = b {
        let first = i128::from(copy_birth()) * 1_000_000_000;
        return paired_items(a, second, child, first, 30, |mut items, index| {
            decide_page_copies(&mut items, index);
            items
        });
    }
    let path = root_file("billing");
    let mut items = read_items(&path, Some(t0()), &index, a);
    decide_page_copies(&mut items, &index);
    cleanup(&[&path]);
    items
}

fn paired_items<T>(
    a: &[Value],
    b: &[Value],
    child: bool,
    first_birth: i128,
    seconds: i128,
    decide: impl FnOnce(Vec<SnapshotItem>, &ScanIndex) -> T,
) -> T {
    let first = root_file("cache-first");
    let second = if child {
        let path = first
            .parent()
            .unwrap()
            .join(ROOT)
            .join("subagents/agent-abc.jsonl");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"fixture\n").unwrap();
        path
    } else {
        root_file("cache-twin")
    };
    let index = ScanIndex::default();
    let mut items = read_items(&first, Some(first_birth), &index, a);
    items.extend(read_items(
        &second,
        Some(first_birth + seconds * 1_000_000_000),
        &index,
        b,
    ));
    let result = decide(items, &index);
    if child {
        cleanup(&[&first]);
    } else {
        cleanup(&[&first, &second]);
    }
    result
}
