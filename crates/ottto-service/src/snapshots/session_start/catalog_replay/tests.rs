//! The catalog replay reads exactly the opening deferred names the start
//! row counts, and only from an owned, dated, closed opening.

use super::*;
use crate::codex_prelude_footprint::char_count as units;
use crate::snapshots::{
    parse_claude_code_jsonl_file_with_title_metadata_and_attribution, ClaudeTitleMetadata,
};
use serde_json::json;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const ANY_BIRTH: Range<i128> = i128::MIN..i128::MAX;

fn now_rfc3339(offset_seconds: i64) -> String {
    (OffsetDateTime::now_utc() + time::Duration::seconds(offset_seconds))
        .format(&Rfc3339)
        .unwrap()
}

/// Writes `lines` with a session id and a current timestamp on each line
/// that has none; a line with `"timestamp": null` keeps none. The last line
/// ends without a newline when `fragment` is set.
fn write(path: &Path, lines: Vec<Value>, fragment: bool) {
    let stamp = now_rfc3339(0);
    let mut body = lines
        .into_iter()
        .map(|mut line| {
            line["sessionId"] = json!("catalog-1");
            line["cwd"] = json!("/w/repo");
            line["version"] = json!("2.1.300");
            match line.get("timestamp") {
                None => line["timestamp"] = json!(stamp),
                Some(Value::Null) => {
                    line.as_object_mut().unwrap().remove("timestamp");
                }
                Some(_) => {}
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    if !fragment {
        body.push('\n');
    }
    std::fs::write(path, body).unwrap();
}

fn delta(names: &[&str]) -> Value {
    json!({"type": "attachment", "attachment": {"type": "deferred_tools_delta",
        "addedNames": names, "removedNames": ["mcp__docs__gone"]}})
}

fn shape(tools: Vec<Value>) -> Value {
    json!({"type": "api-request-shape", "shapeHash": "s1", "shape": {
        "system": [{"type": "text", "text": "You are Claude."}], "tools": tools}})
}

fn system_blob() -> Value {
    json!({"type": "api-request-blob", "hash": "system", "message": {
        "role": "system", "content": [{"type": "text", "text": "Unpartitioned system."}]}})
}

fn request() -> Value {
    json!({"type": "api-request", "shapeHash": "s1", "tail": ["system"]})
}

fn response() -> Value {
    json!({"type": "assistant", "requestId": "r1", "message": {"id": "m1", "role": "assistant",
        "model": "claude-fable-5-1", "usage": {"input_tokens": 10, "output_tokens": 2},
        "content": [{"type": "text", "text": "ok"}]}})
}

fn user() -> Value {
    json!({"type": "user", "message": {"role": "user", "content": "hello"}})
}

/// Deferred first then full (docs), full first then deferred (notes), a
/// `removedNames` entry and a late name after the first response.
fn opening_lines() -> Vec<Value> {
    vec![
        delta(&[
            "mcp__github__list_prs",
            "mcp__github__create_issue",
            "mcp__docs__fetch",
            "mcp__docs__lookup",
        ]),
        user(),
        shape(vec![
            json!({"name": "Read"}),
            json!({"name": "mcp__docs__lookup"}),
            json!({"name": "mcp__notes__read"}),
            json!({"name": "mcp__docs__fetch", "defer_loading": true}),
        ]),
        system_blob(),
        request(),
        delta(&[
            "mcp__notes__read",
            "mcp__notes__write",
            "mcp__github__list_prs",
        ]),
        response(),
        delta(&["mcp__github__late"]),
    ]
}

/// The file's birth, or `None` where the platform reports none (the test
/// then has nothing to check).
fn birth(path: &Path) -> Option<i128> {
    let birth = file_birth_nanos(&std::fs::metadata(path).unwrap());
    if birth.is_none() {
        eprintln!("no file birth on this platform; catalog replay not exercised");
    }
    birth
}

fn replay(path: &Path, window: &Range<i128>, allowed_since: i128) -> CatalogOpening {
    replay_claude_opening(path, None, window, allowed_since, &|| true)
        .unwrap()
        .0
}

fn lists(outcome: CatalogOpening) -> Vec<Result<CatalogList, CatalogSkip>> {
    match outcome {
        CatalogOpening::Lists { lists, .. } => lists,
        other => panic!("expected lists, got {other:?}"),
    }
}

fn list(server: &str, names: &[&str]) -> Result<CatalogList, CatalogSkip> {
    Ok(CatalogList {
        server_name: server.to_owned(),
        tool_names: names.iter().map(|name| (*name).to_owned()).collect(),
        deferred_chars: names.iter().map(|name| units(name)).sum(),
    })
}

/// [regress] Each list is the row's opening deferred set, in byte order,
/// and equals the cold read's start row `deferred_count`/`deferred_chars`.
#[test]
fn replay_lists_equal_the_start_rows_deferred_counts() {
    let dir = crate::test_scratch::ScratchDir::new("catalog-replay-equal");
    let path = dir.join("catalog-1.jsonl");
    write(&path, opening_lines(), false);
    if birth(&path).is_none() {
        return;
    }
    let (outcome, read) = replay_claude_opening(&path, None, &ANY_BIRTH, 0, &|| true).unwrap();
    let total = std::fs::metadata(&path).unwrap().len();
    assert!(read > 0 && read < total, "stops at the first response");
    let replayed = lists(outcome);
    assert_eq!(
        replayed,
        vec![
            list(
                "github",
                &["mcp__github__create_issue", "mcp__github__list_prs"]
            ),
            list("docs", &["mcp__docs__fetch"]),
            list("notes", &["mcp__notes__write"]),
        ]
    );

    let items = parse_claude_code_jsonl_file_with_title_metadata_and_attribution(
        &path,
        "2026-12-10T10:05:00Z",
        "file-fingerprint".to_string(),
        &ClaudeTitleMetadata::default(),
        None,
    )
    .unwrap();
    let mut start = (*items[0].session_start.clone().expect("session start")).clone();
    start.apply_mcp_upload_policy(true);
    let wire = serde_json::to_value(&start).unwrap();
    let rows = wire["start_mcp_servers"].as_array().expect("roster rows");
    for list in replayed.into_iter().map(Result::unwrap) {
        let row = rows
            .iter()
            .find(|row| row["server"] == list.server_name.as_str())
            .expect("start row");
        assert_eq!(row["deferred_count"], list.tool_names.len());
        assert_eq!(row["deferred_chars"], list.deferred_chars);
    }
}

/// [regress] Copied, undated, early, unclosed and fragment-ended openings
/// give no list.
#[test]
fn replay_refuses_unowned_undated_early_and_unclosed_openings() {
    let dir = crate::test_scratch::ScratchDir::new("catalog-replay-refuse");
    let case = |name: &str, lines: Vec<Value>, fragment: bool, allowed_since: i128| {
        let path = dir.join(format!("{name}.jsonl"));
        write(&path, lines, fragment);
        birth(&path)?;
        Some(replay(&path, &ANY_BIRTH, allowed_since))
    };
    let opening = |first: Value| {
        let mut lines = vec![first];
        lines.extend(opening_lines());
        lines
    };
    let Some(inherited) = case(
        "inherited",
        opening(
            json!({"type": "user", "forkedFrom": {"sessionId": "s0", "messageUuid": "u0"},
            "message": {"role": "user", "content": "copied"}}),
        ),
        false,
        0,
    ) else {
        return;
    };
    assert_eq!(inherited, CatalogOpening::NotOwned);
    let invalid = case(
        "invalid",
        opening(json!({"type": "user", "forkedFrom": "broken",
            "message": {"role": "user", "content": "copied"}})),
        false,
        0,
    );
    assert_eq!(invalid, Some(CatalogOpening::NotOwned));
    let copied = case(
        "copied",
        opening(json!({"type": "user", "timestamp": now_rfc3339(-3600),
            "message": {"role": "user", "content": "old"}})),
        false,
        0,
    );
    assert_eq!(copied, Some(CatalogOpening::NotOwned));
    let mut undated = opening_lines();
    undated[0]["timestamp"] = Value::Null;
    assert_eq!(
        case("undated", undated, false, 0),
        Some(CatalogOpening::Undated)
    );
    let undated_user = opening(json!({"type": "user", "timestamp": null,
        "message": {"role": "user", "content": "no time"}}));
    assert_eq!(
        case("undated-user", undated_user, false, 0),
        Some(CatalogOpening::Undated),
        "a later timestamp never stands in for an undated record"
    );
    let bookkeeping = opening(json!({"type": "custom-title", "timestamp": null,
        "customTitle": "t"}));
    assert!(matches!(
        case("bookkeeping", bookkeeping, false, 0),
        Some(CatalogOpening::Lists { .. })
    ));
    let smuggled = opening(json!({"type": "custom-title", "timestamp": null,
        "customTitle": "t", "attachment": {"type": "deferred_tools_delta",
            "addedNames": ["mcp__smuggled__x"]}}));
    assert_eq!(
        case("smuggled", smuggled, false, 0),
        Some(CatalogOpening::Undated),
        "an undated bookkeeping type that carries roster input is undated"
    );
    let mut based = opening_lines();
    based[4]["base"] = json!("earlier-request");
    assert_eq!(
        case("based", based, false, 0),
        Some(CatalogOpening::NotOwned),
        "a first request continuing an earlier one is copied history"
    );
    let path = dir.join("malformed.jsonl");
    write(&path, opening_lines(), false);
    let body = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{{not json\n{body}")).unwrap();
    assert_eq!(replay(&path, &ANY_BIRTH, 0), CatalogOpening::Malformed);
    let path = dir.join("stopped.jsonl");
    write(&path, opening_lines(), false);
    assert_eq!(
        replay_claude_opening(&path, None, &ANY_BIRTH, 0, &|| false)
            .unwrap()
            .0,
        CatalogOpening::Stopped
    );
    let later = OffsetDateTime::now_utc().unix_timestamp_nanos() + 3_600_000_000_000;
    assert_eq!(
        case("early", opening_lines(), false, later),
        Some(CatalogOpening::BeforeConsent)
    );
    let unclosed: Vec<Value> = opening_lines().into_iter().take(6).collect();
    assert_eq!(
        case("unclosed", unclosed, false, 0),
        Some(CatalogOpening::Unclosed)
    );
    let mut no_usage = opening_lines();
    no_usage[6] = json!({"type": "assistant", "requestId": "r1", "message": {"id": "m1",
        "role": "assistant", "model": "claude-fable-5-1",
        "content": [{"type": "text", "text": "error"}]}});
    no_usage.extend((0..50).map(|_| user()));
    let path = dir.join("no-usage.jsonl");
    write(&path, no_usage, false);
    let (outcome, read) = replay_claude_opening(&path, None, &ANY_BIRTH, 0, &|| true).unwrap();
    assert_eq!(outcome, CatalogOpening::Unclosed);
    assert!(
        read < std::fs::metadata(&path).unwrap().len(),
        "a response without usage ends the read"
    );
    let fragment: Vec<Value> = opening_lines().into_iter().take(7).collect();
    assert_eq!(
        case("fragment", fragment, true, 0),
        Some(CatalogOpening::Unclosed),
        "a response without its newline is never parsed"
    );
    let path = dir.join("outside.jsonl");
    write(&path, opening_lines(), false);
    let born = birth(&path).unwrap();
    assert_eq!(
        replay(&path, &(born + 1..born + 2), 0),
        CatalogOpening::OutsideWindow
    );
}

/// [regress] A saturated roster sends nothing; an unreadable label or a
/// full name over the receiver's 512 characters keeps only that row's list
/// back; a long tool segment within it is sent.
#[test]
fn replay_withholds_saturated_unnamed_and_long_rows() {
    let dir = crate::test_scratch::ScratchDir::new("catalog-replay-withhold");
    let many: Vec<String> = (0..4100).map(|i| format!("mcp__big__t{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let path = dir.join("saturated.jsonl");
    write(&path, vec![delta(&many), user(), response()], false);
    if birth(&path).is_none() {
        return;
    }
    assert_eq!(replay(&path, &ANY_BIRTH, 0), CatalogOpening::Saturated);
    let long = format!("mcp__docs__{}", "t".repeat(129));
    let huge = format!("mcp__huge__{}", "t".repeat(3000));
    let path = dir.join("rows.jsonl");
    write(
        &path,
        vec![
            delta(&[
                "mcp__a/b__x",
                long.as_str(),
                "mcp__docs__fetch",
                "mcp__ok__y",
                huge.as_str(),
            ]),
            user(),
            response(),
        ],
        false,
    );
    assert_eq!(
        lists(replay(&path, &ANY_BIRTH, 0)),
        vec![
            Err(CatalogSkip::Unnamed),
            list("docs", &["mcp__docs__fetch", long.as_str()]),
            list("ok", &["mcp__ok__y"]),
            Err(CatalogSkip::Withheld),
        ]
    );
}

/// [regress] A name the opening request also lists in full, in a shape
/// that goes unmeasured (its tail names a missing blob), keeps the start
/// row's counts but withholds that row's list; other rows still send.
#[test]
fn replay_withholds_rows_an_unmeasured_shape_overlaps() {
    let dir = crate::test_scratch::ScratchDir::new("catalog-replay-unresolved");
    let path = dir.join("unmeasured.jsonl");
    write(
        &path,
        vec![
            delta(&[
                "mcp__github__list_prs",
                "mcp__docs__lookup",
                "mcp__docs__fetch",
            ]),
            user(),
            shape(vec![
                json!({"name": "Read"}),
                json!({"name": "mcp__docs__lookup"}),
            ]),
            json!({"type": "api-request", "shapeHash": "s1", "tail": ["missing"]}),
            response(),
        ],
        false,
    );
    if birth(&path).is_none() {
        return;
    }
    assert_eq!(
        lists(replay(&path, &ANY_BIRTH, 0)),
        vec![
            list("github", &["mcp__github__list_prs"]),
            Err(CatalogSkip::Unresolved),
        ]
    );
}

/// [regress] An unmeasured shape whose staging left names out (the roster's
/// name cap) cannot prove any row's deferred names: every row is withheld,
/// including a deferred name the shape listed in full past the cap.
#[test]
fn replay_withholds_every_row_when_an_unmeasured_shape_was_cut() {
    let dir = crate::test_scratch::ScratchDir::new("catalog-replay-cut-shape");
    let path = dir.join("cut.jsonl");
    let mut tools: Vec<Value> = (0..4100)
        .map(|i| json!({"name": format!("mcp__big__t{i}")}))
        .collect();
    tools.push(json!({"name": "mcp__docs__fetch"}));
    write(
        &path,
        vec![
            delta(&["mcp__github__list_prs", "mcp__docs__fetch"]),
            user(),
            shape(tools),
            json!({"type": "api-request", "shapeHash": "s1", "tail": ["missing"]}),
            response(),
        ],
        false,
    );
    if birth(&path).is_none() {
        return;
    }
    assert_eq!(
        lists(replay(&path, &ANY_BIRTH, 0)),
        vec![Err(CatalogSkip::Unresolved), Err(CatalogSkip::Unresolved)]
    );
}

/// The opened object must be the regular file listed: a symlink in its
/// place is not followed, another object at the path is not read.
#[cfg(unix)]
#[test]
fn replay_reads_only_the_listed_regular_file() {
    let dir = crate::test_scratch::ScratchDir::new("catalog-replay-object");
    let path = dir.join("listed.jsonl");
    write(&path, opening_lines(), false);
    if birth(&path).is_none() {
        return;
    }
    let link = dir.join("link.jsonl");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(replay_claude_opening(&link, None, &ANY_BIRTH, 0, &|| true).is_err());
    let other = Some([u64::MAX, u64::MAX]);
    assert_eq!(
        replay_claude_opening(&path, other, &ANY_BIRTH, 0, &|| true)
            .unwrap()
            .0,
        CatalogOpening::OutsideWindow
    );
}
