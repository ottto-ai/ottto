//! Session facts on real committed Tail state: a restart restores
//! them from the database with no transcript byte, a changed fact rewrites
//! only its slot and purges the old value, and a long first prompt goes
//! through the store's fragments and loads back whole.
use super::super::claude::tests::lines;
use super::super::claude::Claude;
use super::super::seam::tests::{route, Route};
use super::tests::{cold_accumulator, committed, counted, loaded, read};
use super::*;
use crate::snapshots::state_v2::{Change, Collection};
use crate::transcript_acquisition::ReadMode;

/// The committed head of `key` as a read's base.
fn base(route: &Route, key: &str) -> TailBase {
    let head = route.head(key).unwrap();
    let mut base = TailBase::new(&head.body);
    state_v2::load_tail(&route.index, key, &head, |collection, page, bytes| {
        base.observe::<Claude>(collection, page, &bytes).unwrap();
        Ok(())
    })
    .unwrap();
    base
}

/// The facts a load restored.
fn facts(taken: &Retained<CachedJsonlReduction>) -> [Option<String>; 4] {
    let (acc, _, _) = taken.state.finish_view();
    [
        acc.title.clone(),
        acc.first_prompt_material.clone(),
        acc.first_prompt_title.clone(),
        acc.workspace_path
            .as_ref()
            .map(|path| path.display().to_string()),
    ]
}

/// [money] A restart restores the session facts from the database, never
/// from the file: the stored value comes back where the file holds another,
/// an unchanged file's facts equal its cold Full's, and the quiet read is
/// Unchanged with 0 transcript bytes.
#[test]
fn a_restart_restores_session_facts_from_the_database() {
    let mut route = route();
    let (path, key) = committed(&mut route, "a.jsonl", 3);
    let (Load::Reused(taken, Some(_)), records) = loaded(&route, &path, &key) else {
        panic!("the committed head is reused");
    };
    assert_eq!(counted(&records), ("hit".into(), vec![]));
    let cold = cold_accumulator(&route, &path);
    assert_eq!(
        facts(&taken),
        [
            cold.title.clone(),
            cold.first_prompt_material.clone(),
            cold.first_prompt_title.clone(),
            cold.workspace_path
                .as_ref()
                .map(|path| path.display().to_string()),
        ]
    );
    let [title, prompt, _, workspace] = facts(&taken);
    assert!(title.is_some() && prompt.is_some() && workspace.is_some());
    let (parser, mode, _) = read(&route, &path, Some(taken));
    assert!(matches!(mode, ReadMode::Unchanged));
    assert_eq!(parser.reader.consumed_bytes(), 0);

    let (tail, native) = route.complete("b.jsonl", &lines(3), None, |acc| {
        acc.title = Some("Only in the database".into());
    });
    let key = tail.key_for_test().to_owned();
    assert!(tail.publish(&native));
    route.save(false);
    let (Load::Reused(taken, _), _) = loaded(&route, &route.dir.join("b.jsonl"), &key) else {
        panic!("the committed head is reused");
    };
    assert_eq!(facts(&taken)[0].as_deref(), Some("Only in the database"));
}

/// [behaviour] A changed title rewrites its slot alone and stages
/// `DropsPrivate`, so the old value is purged; a restage with the same
/// facts restates no fact and stays `Ordinary`. The new title then loads.
#[test]
fn a_title_change_rewrites_its_slot_and_drops_the_old_value() {
    let mut route = route();
    let (path, key) = committed(&mut route, "a.jsonl", 3);
    let (same, _) = route.complete("a.jsonl", &lines(3), Some(base(&route, &key)), |_| {});
    // Only a new mtime restates anything, and then the head alone.
    if let Some(staged) = same.staged_for_test() {
        assert_eq!(staged.change, Change::Ordinary);
        assert!(staged.pages.is_empty() && staged.obsolete.is_empty());
    }

    let (renamed, native) = route.complete("a.jsonl", &lines(3), Some(base(&route, &key)), |acc| {
        acc.title = Some("Renamed".into());
    });
    let staged = renamed.staged_for_test().unwrap();
    assert_eq!(staged.change, Change::DropsPrivate);
    assert_eq!(
        staged.pages.keys().copied().collect::<Vec<_>>(),
        [(Collection::SessionFacts, 0)]
    );
    assert!(renamed.publish(&native));
    route.save(false);
    let (Load::Reused(taken, _), _) = loaded(&route, &path, &key) else {
        panic!("the committed head is reused");
    };
    assert_eq!(facts(&taken)[0].as_deref(), Some("Renamed"));
}

/// [format] A first prompt above the store's 16 MiB row value is one fact
/// page the store splits into `tail.frag`; it loads back whole.
#[test]
fn a_long_first_prompt_goes_through_fragments() {
    const ROW: usize = 16 * 1024 * 1024;
    let mut route = route();
    let long = "p".repeat(ROW + 4096);
    let (mut tail, _native) = route.complete("a.jsonl", &lines(3), None, |acc| {
        acc.first_prompt_material = Some(long.clone());
    });
    let key = tail.key_for_test().to_owned();
    state_v2::stage_tail(&route.path, &key, tail.take_staged_for_test()).unwrap();
    route.save(false);
    let head = route.head(&key).unwrap();
    let mut fact = 0;
    state_v2::load_tail(&route.index, &key, &head, |collection, page, bytes| {
        if (collection, page) == (Collection::SessionFacts, 1) {
            fact = bytes.len();
        }
        Ok(())
    })
    .unwrap();
    assert!(fact > ROW, "the fact page is over one row value: {fact}");
    let (Load::Reused(taken, _), records) = loaded(&route, &route.dir.join("a.jsonl"), &key) else {
        panic!("the committed head is reused");
    };
    assert_eq!(counted(&records), ("hit".into(), vec![]));
    assert_eq!(facts(&taken)[1].as_deref(), Some(long.as_str()));
}

/// An unknown fact version holds an unchanged Claude file and keeps its head.
#[test]
fn an_unknown_fact_version_holds_the_file() {
    assert_unknown_fact_version_holds(|_| {});
}

/// An unknown fact version holds a rewritten Claude file before Full admission.
#[test]
fn an_unknown_fact_version_holds_a_rewritten_file() {
    assert_unknown_fact_version_holds(|path| std::fs::write(path, b"{}\n").unwrap());
}

/// An unknown fact version also holds an appended Claude file.
#[test]
fn an_unknown_fact_version_holds_an_appended_file() {
    use std::io::Write as _;
    assert_unknown_fact_version_holds(|path| {
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(b"{}\n")
            .unwrap();
    });
}

fn assert_unknown_fact_version_holds(edit: impl FnOnce(&Path)) {
    let mut route = route();
    let (mut tail, _native) = route.complete("a.jsonl", &lines(3), None, |_| {});
    let key = tail.key_for_test().to_owned();
    let mut staged = tail.take_staged_for_test();
    let title = staged
        .pages
        .get_mut(&(Collection::SessionFacts, 0))
        .expect("the title fact");
    assert_eq!(title[..2], [0, 1], "kind 0, version 1");
    title[1] = 2;
    state_v2::stage_tail(&route.path, &key, staged).unwrap();
    route.save(false);
    let head = state_v2::tail_head_bytes_for_test(&route.index, &key);
    let path = route.dir.join("a.jsonl");
    edit(&path);
    let before = counters::total("tail_held_newer_build", "fact");
    let (load, records) = loaded(&route, &path, &key);
    assert!(matches!(
        load,
        Load::Held(crate::snapshots::tail_source::load::HoldKind::NewerBuild)
    ));
    assert_eq!(counted(&records), ("held".into(), vec![]));
    assert_eq!(counters::total("tail_held_newer_build", "fact"), before + 1);
    assert_eq!(state_v2::tail_head_bytes_for_test(&route.index, &key), head);
}

/// [format] The request-1 MCP schema count rides in the opening-settings fact
/// as its v2, and request 1's image and document count then as its v3; a
/// restart restores both. Without them the fact stays v1, byte for byte, so
/// every other session's stored state is unchanged.
#[test]
fn opening_settings_v2_carries_the_mcp_schema_count() {
    let mut route = route();
    let (plain, _) = route.complete("plain.jsonl", &lines(3), None, |acc| {
        acc.session_start.opening_fact_for_test("RULES", "a.md");
    });
    let (tail, native) = route.complete("mcp.jsonl", &lines(3), None, |acc| {
        acc.session_start.opening_fact_for_test("RULES", "a.md");
        acc.session_start.set_mcp_schemas_for_test(Some(0));
    });
    let (media, media_native) = route.complete("media.jsonl", &lines(3), None, |acc| {
        acc.session_start.opening_fact_for_test("RULES", "a.md");
        acc.session_start.set_mcp_schemas_for_test(Some(0));
        acc.session_start.set_start_media_blocks_for_test(2);
    });
    let page = (Collection::SessionFacts, 3);
    let v1 = &plain.staged_for_test().unwrap().pages[&page];
    let v2 = &tail.staged_for_test().unwrap().pages[&page];
    let v3 = &media.staged_for_test().unwrap().pages[&page];
    assert_eq!(v1[..2], [3, 1], "kind 3, version 1");
    assert_eq!(v2[..2], [3, 2], "kind 3, version 2");
    assert_eq!(v3[..2], [3, 3], "kind 3, version 3");
    assert_eq!(v2[2..v1.len()], v1[2..], "v2 appends the count to v1");
    assert_eq!(v3[2..v2.len()], v2[2..], "v3 appends the media count to v2");
    let keys = [
        (tail.key_for_test().to_owned(), "mcp.jsonl", 0),
        (media.key_for_test().to_owned(), "media.jsonl", 2),
    ];
    assert!(tail.publish(&native));
    assert!(media.publish(&media_native));
    route.save(false);
    for (key, name, blocks) in keys {
        let (load, records) = loaded(&route, &route.dir.join(name), &key);
        assert_eq!(counted(&records), ("hit".into(), vec![]), "{name}");
        let Load::Reused(taken, _) = load else {
            panic!("{name}: the committed head is reused");
        };
        let (acc, _, _) = taken.state.finish_view();
        assert_eq!(acc.session_start.mcp_schemas_for_test(), Some(0), "{name}");
        assert_eq!(
            acc.session_start.start_media_blocks_for_test(),
            blocks,
            "{name}"
        );
    }
}

/// [behaviour] Opening-settings counts are checked against the head's call
/// keys in the same load. A mismatch is corrupt for that file alone: it is
/// one counted reconstruction, and a sibling on the same route still loads.
#[test]
fn an_opening_settings_count_mismatch_reconstructs_that_file_only() {
    let mut route = route();
    let (mut two, _) = route.complete("two.jsonl", &lines(3), None, |acc| {
        acc.session_start.open_call_for_test("toolu_a", &["a.md"]);
        acc.session_start.open_call_for_test("toolu_b", &["b.md"]);
    });
    let (mut one, _) = route.complete("one.jsonl", &lines(3), None, |acc| {
        acc.session_start.open_call_for_test("toolu_a", &["a.md"]);
    });
    let (two_key, one_key) = (two.key_for_test().to_owned(), one.key_for_test().to_owned());
    let two_staged = two.take_staged_for_test();
    let mut one_staged = one.take_staged_for_test();
    let page = (Collection::SessionFacts, 3);
    let two_calls = two_staged.pages[&page].clone();
    assert_ne!(one_staged.pages[&page], two_calls);
    one_staged.pages.insert(page, two_calls);
    state_v2::stage_tail(&route.path, &two_key, two_staged).unwrap();
    state_v2::stage_tail(&route.path, &one_key, one_staged).unwrap();
    route.save(false);
    let (load, records) = loaded(&route, &route.dir.join("one.jsonl"), &one_key);
    assert!(matches!(load, Load::Cold(None)));
    assert_eq!(counted(&records), ("error".into(), vec!["corrupt".into()]));
    let (load, records) = loaded(&route, &route.dir.join("two.jsonl"), &two_key);
    assert!(matches!(load, Load::Reused(..)));
    assert_eq!(counted(&records), ("hit".into(), vec![]));
}

/// [privacy] No session fact (title, first prompt material and display
/// title, workspace, opening instructions and file paths) reaches a
/// diagnostics record through a stage, save or load, while the load restores
/// each one (the positive control).
#[test]
fn session_facts_never_reach_diagnostics() {
    const CANARY: &str = "PRIVATE_SESSION_FACT_CANARY_20261103";
    let literal = |fact: &str| format!("{CANARY}-{fact}");
    let mut route = route();
    // `capture` does not nest: the stage and save, then the load's own.
    let (key, records) = crate::local_resource_diagnostics::capture(|| {
        let (tail, native) = route.complete("a.jsonl", &lines(3), None, |acc| {
            acc.title = Some(literal("TITLE"));
            acc.first_prompt_material = Some(literal("PROMPT"));
            acc.first_prompt_title = Some(literal("DISPLAY"));
            acc.workspace_path = Some(PathBuf::from(format!("/tmp/{}", literal("WORKSPACE"))));
            acc.session_start
                .opening_fact_for_test(&literal("INSTRUCTIONS"), &literal("PATH"));
        });
        let key = tail.key_for_test().to_owned();
        assert!(tail.publish(&native));
        route.save(false);
        key
    });
    let (Load::Reused(taken, _), load_records) = loaded(&route, &route.dir.join("a.jsonl"), &key)
    else {
        panic!("the committed head is reused");
    };
    let [title, prompt, display, workspace] = facts(&taken);
    assert_eq!(title, Some(literal("TITLE")));
    assert_eq!(prompt, Some(literal("PROMPT")));
    assert_eq!(display, Some(literal("DISPLAY")));
    assert!(workspace.is_some_and(|path| path.contains(&literal("WORKSPACE"))));
    let (acc, _, _) = taken.state.finish_view();
    assert_eq!(
        acc.session_start.call_files_for_test("toolu_opening"),
        Some(&[literal("PATH")][..])
    );
    let all = serde_json::to_string(&(records, &load_records.records)).unwrap();
    assert!(!all.contains(CANARY), "a session fact reached diagnostics");
}

/// [format] The roster page adds no head bytes. An earlier build that can
/// read and skip this page keeps collecting. Builds older than that hold the
/// files that carry the page through the existing future-fact route, which
/// an unknown kind exercises here.
#[test]
fn mcp_roster_uses_its_own_versioned_fact_page() {
    use crate::snapshots::tail_source::{fact_pages, read_fact_page};
    let mut acc = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    assert!(fact_pages(&acc).unwrap().iter().all(|(kind, _)| *kind != 6));
    acc.session_start.enable_mcp_roster();
    let facts = fact_pages(&acc).unwrap();
    let (kind, data) = facts.iter().find(|(kind, _)| *kind == 6).unwrap();
    assert_eq!(data[..2], [6, 1]);
    let mut restored = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    read_fact_page(*kind, data, &mut restored).unwrap();
    assert!(restored.session_start.has_mcp_roster());
    assert_eq!(fact_pages(&restored).unwrap(), facts);
    assert!(matches!(
        read_fact_page(8, data, &mut restored),
        Err(ReconstructCause::INCOMPATIBLE)
    ));
    // Exact v1/v2 fact bytes from the reader/writer on main. Changing
    // v3 admission must preserve both the legacy tag and the body.
    for (tokens, version) in [(None, 1), (Some(8), 2)] {
        let mut codex = SnapshotAccumulator::new(SnapshotSource::Codex);
        codex
            .session_start
            .push_codex_roster_row_for_test("mcp__docs", 23, tokens);
        let facts = fact_pages(&codex).unwrap();
        let (kind, data) = facts.iter().find(|(kind, _)| *kind == 6).unwrap();
        let mut legacy = b"\x06\x01\x01\x09mcp__docs\0\0\0\x18\0\0\0\0\0\0".to_vec();
        legacy[1] = version;
        if let Some(tokens) = tokens {
            legacy.push(tokens as u8 + 1);
        }
        assert_eq!(*data, legacy);
        let mut restored = SnapshotAccumulator::new(SnapshotSource::Codex);
        read_fact_page(*kind, data, &mut restored).unwrap();
        assert_eq!(
            restored.session_start.has_mcp_roster_tokens(),
            tokens.is_some()
        );
        assert_eq!(fact_pages(&restored).unwrap(), facts);
    }
}

/// [regress] An eligible pre-list prefix writes v4 until a copied
/// header makes the opening ineligible.
#[test]
fn copied_codex_opening_drops_the_pending_roster_before_the_list() {
    for originator in ["codex_exec", "Codex Desktop"] {
        for wrapped in [false, true] {
            let mut codex = SnapshotAccumulator::new(SnapshotSource::Codex);
            codex.session_start.enable_mcp_roster();
            let header = |id| {
                serde_json::json!({
                    "id": id, "model_provider": "openai", "originator": originator,
                })
            };
            let first = header("00000000-0000-4000-8000-000000000001");
            let other = header("00000000-0000-4000-8000-000000000002");
            let repeat = if wrapped {
                serde_json::json!({"session_meta": {"payload": other}})
            } else {
                serde_json::json!({"type": "session_meta", "payload": other})
            };
            for (row, expected) in [
                (
                    serde_json::json!({"type": "session_meta", "payload": first}),
                    4,
                ),
                (repeat, 1),
            ] {
                crate::snapshots::apply_codex_line(&row, &mut codex);
                let facts = crate::snapshots::tail_source::fact_pages(&codex).unwrap();
                let (_, data) = facts.iter().find(|(kind, _)| *kind == 6).unwrap();
                assert_eq!(data[..2], [6, expected], "{originator}, wrapped={wrapped}");
            }
        }
    }
}

/// `name` with 3 responses committed, plus one session-fact page at `page`,
/// as a later build stores it.
fn committed_with_fact(route: &mut Route, name: &str, page: u64, bytes: &[u8]) -> String {
    let (mut tail, _native) = route.complete(name, &lines(3), None, |_| {});
    let key = tail.key_for_test().to_owned();
    let mut staged = tail.take_staged_for_test();
    let replaced = staged
        .pages
        .insert((Collection::SessionFacts, page), bytes.to_vec());
    if replaced.is_none() {
        let facts = staged
            .collections
            .get_mut(&Collection::SessionFacts)
            .unwrap();
        facts.elements += 1;
    }
    state_v2::stage_tail(&route.path, &key, staged).unwrap();
    route.save(false);
    key
}

/// [format] An unknown fact version or kind holds the file as a newer
/// build's: roster version 6, skill version 2 and kind 9.
#[test]
fn other_unknown_facts_still_hold() {
    let mut route = route();
    for (name, page, bytes) in [
        ("v6.jsonl", 6, &[6, 6, 0, 0, 0, 0, 0][..]),
        ("skills.jsonl", 8, &[8, 2, 0][..]),
        ("kind9.jsonl", 9, &[9, 1, 0][..]),
    ] {
        let key = committed_with_fact(&mut route, name, page, bytes);
        let path = route.dir.join(name);
        let before = counters::total("tail_held_newer_build", "fact");
        let (load, records) = loaded(&route, &path, &key);
        assert!(matches!(
            load,
            Load::Held(crate::snapshots::tail_source::load::HoldKind::NewerBuild)
        ));
        assert_eq!(counted(&records), ("held".into(), vec![]));
        assert_eq!(counters::total("tail_held_newer_build", "fact"), before + 1);
    }
}

/// [format] An old Claude checkpoint can count new notices without
/// replaying history. A truncated notice extension cannot become a v1 page.
#[test]
fn claude_roster_upgrades_on_the_first_notice() {
    use crate::snapshots::tail_source::{fact_pages, read_fact_page};

    let mut state = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    read_fact_page(6, &[6, 1, 0, 0, 0, 0, 0], &mut state).unwrap();
    state.session_start.observe_claude_line(
        &serde_json::json!({
            "type":"attachment", "attachment":{"type":"deferred_tools_delta",
                "needsAuthMcpServers":["plugin:studio:draw"]}
        }),
        8,
        None,
    );
    let facts = fact_pages(&state).unwrap();
    let (_, page) = facts.iter().find(|(kind, _)| *kind == 6).unwrap();
    assert_eq!(page[..2], [6, 5]);
    let mut restored = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    assert!(matches!(
        read_fact_page(6, &page[..page.len() - 1], &mut restored),
        Err(ReconstructCause::Corrupt)
    ));
    read_fact_page(6, page, &mut restored).unwrap();
    assert_eq!(facts, fact_pages(&restored).unwrap());
    let mut start = restored
        .session_start
        .finish(true, None, "claude_wire_v1", None, None, None)
        .unwrap();
    assert!(!start.mcp_roster_changed);
    start.apply_mcp_upload_policy(true);
    let wire = serde_json::to_value(start).unwrap();
    assert_eq!(
        wire["start_mcp_servers"][0],
        serde_json::json!({
            "server":"plugin:studio:draw", "plugin":"studio", "notice_count":1
        })
    );
}

/// [format] The carry harness also compiles this test on the stable reader.
/// Transfer only the opening page between identical synthetic transcripts.
#[test]
fn opening_instructions_survive_rollback_and_return() {
    use crate::snapshots::{
        apply_upload_policy,
        session_start::CLAUDE_PARTS_METHOD,
        tail_source::{fact_pages, read_fact_page},
        SnapshotItem, SnapshotSource, SnapshotUploadPolicy,
    };
    use serde_json::json;
    let stage = std::env::var("OTTTO_OPENING_STAGE").unwrap_or_default();
    let transfer = std::env::var_os("OTTTO_OPENING_PAGE").map(PathBuf::from);
    let mut route = route();
    let mut rows = lines(3);
    let files = vec![json!({"type":"Project","path":"CLAUDE.md","content":"rules"}); 70];
    rows.insert(
        1,
        json!({"type":"attachment","attachment":{
            "type":"instructions","files":files
        }})
        .to_string(),
    );
    let name = "instructions.jsonl";
    let (tail, native) = route.complete(name, &rows, None, |acc| {
        if matches!(stage.as_str(), "old" | "return") {
            let page = std::fs::read(transfer.as_ref().unwrap()).unwrap();
            read_fact_page(3, &page, acc).unwrap();
        }
    });
    let key = tail.key_for_test().to_owned();
    let page = &tail.staged_for_test().unwrap().pages[&(Collection::SessionFacts, 3)];
    assert_eq!(page[..2], [3, 1]);
    assert!(tail.publish(&native));
    route.save(false);
    let path = route.dir.join(name);
    let (load, records) = loaded(&route, &path, &key);
    assert_eq!(counted(&records), ("hit".into(), vec![]));
    assert!(route.marker(&key).is_none());
    let Load::Reused(taken, _) = load else {
        panic!("expected an intact checkpoint")
    };
    let (acc, _, _) = taken.state.finish_view();
    if let Some(file) = transfer {
        let (_, bytes) = fact_pages(acc)
            .unwrap()
            .into_iter()
            .find(|(id, _)| *id == 3)
            .unwrap();
        if stage != "write" {
            assert_eq!(bytes, std::fs::read(&file).unwrap());
        }
        std::fs::write(file, bytes).unwrap();
    }
    let mut restored = acc.clone();
    restored.finalize_claude_responses();
    let mut start = restored
        .session_start
        .finish(true, None, CLAUDE_PARTS_METHOD, None, None, None)
        .unwrap();
    start.apply_upload_policy(true, true);
    assert!(start.opening_files.is_empty());
    assert_eq!(start.opening_file_overflow, Some(0));
    let mut item = SnapshotItem {
        session_start: Some(Box::new(start)),
        ..Default::default()
    };
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        std::slice::from_mut(&mut item),
        SnapshotUploadPolicy::default(),
    );
    let wire = json!(item.session_start);
    if stage == "old" {
        assert!(wire.get("instruction_files").is_none());
        assert!(!wire.to_string().contains("CLAUDE.md"));
        assert!(!wire.to_string().contains("\"instructions\""));
    } else {
        let expected = vec![json!({"role":"project","name":"CLAUDE.md"}); 70];
        assert_eq!(wire["instruction_files"]["entries"], json!(expected));
    }
    let (parser, mode, _) = read(&route, &path, Some(taken));
    assert!(matches!(mode, ReadMode::Unchanged));
    assert_eq!(parser.reader.consumed_bytes(), 0);
    println!("OPENING_CARRY_OK {stage}");
}
// End opening carry probe.

/// [format] The old positional header has no inheritance flag. A later
/// affirmative row cannot qualify that already latched entrypoint.
#[test]
fn inherited_entrypoint_on_an_old_tail_head_stays_unobserved() {
    use crate::durable_tail_codec::{Dec, Durable, Enc};
    use crate::snapshots::tail_source::{fact_pages, read_fact_page};
    let previous = b"\0\0\0\0\0\x01\x0eclaude-desktop\0\0\0\0";
    let mut d = Dec::new(previous);
    let mut acc = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    acc.origin = crate::snapshots::SnapshotOrigin::take(&mut d).unwrap();
    d.finish().unwrap();
    crate::snapshots::apply_claude_code_line(
        &serde_json::json!({"entrypoint":"sdk-cli","entrypointInherited":true}),
        &mut acc,
    );
    assert_eq!(acc.origin.entrypoint.as_deref(), Some("claude-desktop"));
    assert_eq!(acc.origin.entrypoint_inherited, None);
    assert!(fact_pages(&acc).unwrap().iter().all(|(kind, _)| *kind != 7));
    read_fact_page(7, &[7, 1], &mut acc).unwrap();
    assert_eq!(acc.origin.entrypoint_inherited, Some(true));
    assert_eq!(
        Enc::count_write(usize::MAX, |e| acc.origin.put(e)).unwrap(),
        previous.as_slice()
    );
    for source in [SnapshotSource::Codex, SnapshotSource::Pi] {
        let mut other = SnapshotAccumulator::new(source);
        assert!(matches!(
            read_fact_page(7, &[7, 1], &mut other),
            Err(ReconstructCause::INCOMPATIBLE)
        ));
    }
}
