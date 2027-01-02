//! Skill names on their way to the server. Synthetic inputs.
use super::*;
use serde_json::{json, Value};

/// Names as a session file can hold them. The server takes only some, and
/// refuses the whole upload of a session that sends another one.
fn odd_names() -> Vec<String> {
    let mut names: Vec<String> = [
        "stone-bridge",
        "Stone-Bridge",
        "paper-lantern",
        "craft:paper-lantern",
        "Zebra",
        "apple",
        "10",
        "9",
        "_under",
        "-dash",
        ".dot",
        "a:b:c",
        " padded ",
        "\"quoted\"",
        "it's",
        "my notes",
        "a/b",
        "a,b",
        "{a,b}",
        "tab\tname",
        "line\nname",
        "nul\0name",
        "לוח-זמן",
        "café",
        "cafe\u{301}",
        "\u{212a}elvin",
        "\u{ff21}wide",
        "emoji\u{1f642}",
        "",
        " ",
        ".",
        "0f8fad5b-d9cb-469f-a165-70867728950e",
    ]
    .map(str::to_owned)
    .into();
    names.extend([95, 96, 97, 128, 129].map(|length| "x".repeat(length)));
    names
}

/// The ways a name reaches the evidence of a session.
const WAYS: [&str; 4] = ["opened", "shown", "pending", "many"];
/// Fewer names than a session has places for named facts.
const FEW: usize = 7;

fn said(source: SnapshotSource, text: String) -> Value {
    let at = "2026-10-29T10:00:30Z";
    match source {
        SnapshotSource::ClaudeCode => {
            json!({"type":"user","isMeta":true,"sessionId":SESSION,"timestamp":at,
            "message":{"role":"user","content":[{"type":"text","text":text}]}})
        }
        SnapshotSource::Codex => json!({"timestamp":at,"type":"response_item","payload":{
            "type":"message","role":"user","content":[{"type":"input_text","text":text}]}}),
        SnapshotSource::Pi => json!({"type":"message","timestamp":at,
            "message":{"role":"user","content":[{"type":"text","text":text}]}}),
    }
}

fn started(source: SnapshotSource, name: &str) -> Vec<Value> {
    let at = "2026-10-29T10:00:30Z";
    match source {
        SnapshotSource::ClaudeCode => vec![
            json!({"type":"assistant","sessionId":SESSION,"timestamp":at,"message":{"role":"assistant",
                "content":[{"type":"tool_use","name":"Skill","id":"start","input":{"skill":name}}]}}),
            answer(source, "start", "Launching skill"),
        ],
        SnapshotSource::Codex => vec![said(
            source,
            format!("<skill>\n<name>{name}</name>\n<path>/srv/SKILL.md</path>\nGo."),
        )],
        SnapshotSource::Pi => vec![said(
            source,
            format!("<skill name=\"{name}\" location=\"/srv/SKILL.md\">\nGo."),
        )],
    }
}

fn command(source: SnapshotSource, id: &str, command: &str) -> Value {
    let at = "2026-10-29T10:00:30Z";
    match source {
        SnapshotSource::ClaudeCode => {
            json!({"type":"assistant","sessionId":SESSION,"timestamp":at,
            "message":{"role":"assistant","content":[
                {"type":"tool_use","name":"Bash","id":id,"input":{"command":command}}]}})
        }
        SnapshotSource::Codex => json!({"timestamp":at,"type":"response_item","payload":{
            "type":"function_call","name":"exec_command","call_id":id,
            "arguments":json!({"cmd":command}).to_string()}}),
        SnapshotSource::Pi => json!({"type":"message","timestamp":at,
            "message":{"role":"assistant","content":[
                {"type":"toolCall","name":"bash","id":id,"arguments":{"command":command}}]}}),
    }
}

fn answer(source: SnapshotSource, id: &str, text: &str) -> Value {
    let at = "2026-10-29T10:00:31Z";
    match source {
        SnapshotSource::ClaudeCode => json!({"type":"user","sessionId":SESSION,"timestamp":at,
            "message":{"role":"user","content":[{"type":"tool_result","tool_use_id":id,
                "content":[{"type":"text","text":text}]}]}}),
        SnapshotSource::Codex => json!({"timestamp":at,"type":"response_item","payload":{
            "type":"function_call_output","call_id":id,"output":text}}),
        SnapshotSource::Pi => json!({"type":"message","timestamp":at,
            "message":{"role":"toolResult","toolCallId":id,
                "content":[{"type":"text","text":text}]}}),
    }
}

/// A command that prints the file, quoted only where a shell needs it.
fn read(name: &str) -> String {
    let path = format!("/srv/skills/{name}/SKILL.md");
    if name.contains(|c: char| c.is_whitespace() || c == '\'') {
        format!("cat \"{path}\"")
    } else {
        format!("cat {path}")
    }
}

fn opened(source: SnapshotSource, name: &str) -> Vec<Value> {
    vec![
        command(source, "read", &read(name)),
        answer(source, "read", "Fold a square."),
    ]
}

fn lines(source: SnapshotSource, way: &str) -> Vec<Value> {
    let names = odd_names();
    let each = |make: &dyn Fn(&str) -> Vec<Value>| names.iter().flat_map(|n| make(n)).collect();
    match way {
        "opened" => each(&|name| opened(source, name)),
        "shown" => each(&|name| {
            let block = format!("---\nname: {name}\ndescription: Fold\n---\nGo.\n");
            vec![
                command(source, "read", "cat SKILL.md"),
                answer(source, "read", &block),
            ]
        }),
        "pending" => each(&|name| vec![command(source, &format!("open-{name}"), &read(name))]),
        // More names than an upload takes, of every strength, last ones first.
        _ => (0..300)
            .rev()
            .flat_map(|i| {
                let name = format!("skill-{}", i * 7 % 300);
                match i % 3 {
                    0 => started(source, &name),
                    1 => opened(source, &name),
                    _ => vec![command(source, &name, &read(&name))],
                }
            })
            .collect(),
    }
}

/// The request body of one session, as the service writes it.
fn body(source: SnapshotSource, lines: &[Value]) -> Value {
    let on = mode(true);
    let mut f = Fixture::new(source);
    f.append(lines);
    f.flip_to(on);
    f.route();
    let attribution = f.attribution_for(on);
    let walked = f.walk_as(on.policy, attribution.as_ref(), |item| {
        // Claude's usage gets its hours after this step. They come before the
        // fingerprint here, so that the receiver finds what was counted.
        if item.usage_buckets.is_empty() {
            item.usage_buckets.push(SnapshotUsageBucket {
                bucket_start: "2026-10-29T10:00:00Z".into(),
                model_usage: item.model_usage.clone(),
                first_activity_at: Some("2026-10-29T10:00:01Z".into()),
                last_activity_at: Some("2026-10-29T10:00:01Z".into()),
            });
        }
    });
    let mut request = crate::snapshots::tests::valid_v6_batch_request();
    request.source = source.api_slug().into();
    request.upload_policy = on.policy;
    request.snapshots = walked.scan.snapshots;
    assert_eq!(request.snapshots.len(), 1, "{source:?}");
    // The real one holds the scratch folder's name and time.
    request.snapshots[0].source_file_fingerprint = Some("f".repeat(64));
    serde_json::to_value(request).unwrap()
}

/// [money] One wrong name must not cost a session its usage. The server's own
/// tests validate these exact bytes with the real receiver, so this file may
/// only change together with the copy there.
#[test]
fn odd_skill_names_are_sent_as_the_receiver_takes_them() {
    use base64::Engine;
    use std::io::Write;
    let names = odd_names();
    let mut bodies = BTreeMap::new();
    for source in SOURCES {
        let mut cases: Vec<_> = WAYS.map(|way| (way.to_owned(), lines(source, way))).into();
        for (i, few) in names.chunks(FEW).enumerate() {
            let lines = few.iter().flat_map(|name| started(source, name));
            cases.push((format!("started-{i}"), lines.collect()));
        }
        for (way, lines) in cases {
            let case = format!("{}/{way}", source.api_slug());
            let body = body(source, &lines);
            let skills: Vec<&str> = body["snapshots"][0]["activity_summary"]["skills"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|name| name.as_str().unwrap())
                .collect();
            assert!(
                skills.is_sorted_by(|a, b| a < b),
                "{case}: sorted, and no name twice: {skills:?}"
            );
            assert!(skills.len() <= 256, "{case}");
            bodies.insert(case, body);
        }
    }
    let actual = json!({"names": names, "bodies": bodies});
    let fixture = include_str!("../fixtures/skill_names_emitted.json");
    if actual != serde_json::from_str::<Value>(fixture).unwrap() {
        // Made on Linux CI only. The compressed text is lossless.
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&serde_json::to_vec(&actual).unwrap())
            .unwrap();
        eprintln!(
            "SKILL_NAMES_GZIP_BASE64={}",
            base64::engine::general_purpose::STANDARD.encode(gzip.finish().unwrap())
        );
        panic!("the bodies changed; take them from the line above, here and at the server");
    }
}

/// [behaviour] The names alone send nothing: a session whose accepted body
/// differs only by them is neither read nor sent, also after a restart. When
/// another cause reads it again, its next body carries them.
#[test]
fn names_alone_neither_read_nor_send_an_unchanged_session() {
    // Reopens a store it just published; see `test_isolation`.
    if !crate::test_isolation::run_here() {
        return;
    }
    let on = mode(true);
    let skills = |body: &Value| body["activity_summary"]["skills"].clone();
    for source in SOURCES {
        let mut f = Fixture::new(source);
        f.append(&started(source, "paper-lantern"));
        f.flip_to(on);
        f.route();
        let committed = f.index.clone();
        let attribution = f.attribution_for(on);
        let sent = f.walk_as(on.policy, attribution.as_ref(), |item| {
            if let Some(summary) = &mut item.activity_summary {
                summary.skills.clear();
            }
        });
        f.send_all(&committed, &sent.scan);
        drop((committed, sent));
        let posts = f.uploader.posts.len();
        assert_eq!(posts, 1, "{source:?}");
        assert!(skills(&f.uploader.posts[0][0])
            .as_array()
            .is_none_or(Vec::is_empty));

        f.assert_quiet_also_after_a_restart(on);
        // A new listing finds the file again, now and after a restart.
        for restarted in [false, true] {
            if restarted {
                f.restart(on);
            }
            f.index.traversal = None;
            e2_pipeline_scan_fixture::retain_indexed_walk_with_pending_for_test(
                &mut f.index,
                source,
                std::slice::from_ref(&f.root),
                COLLECTED_AT,
                BACKFILL_WINDOW_DAYS,
                std::slice::from_ref(&f.path),
            );
            let listed = e2_pipeline_scan_fixture::pending_keys_for_test(&f.index);
            assert_eq!(listed, [f.key()].into(), "{source:?}");
            let walked = f.flip_walk(on.policy, attribution.as_ref());
            assert_eq!((walked.modes.0, walked.modes.1), (0, 0), "{source:?}");
            assert_eq!(walked.bytes, 0, "{source:?}");
            assert!(walked.scan.snapshots.is_empty(), "{source:?}");
        }
        assert_eq!(f.uploader.posts.len(), posts, "{source:?}");

        f.rearm_for_read();
        f.route();
        let committed = f.index.clone();
        let again = f.flip_walk(on.policy, attribution.as_ref());
        f.send_all(&committed, &again.scan);
        assert_eq!(f.uploader.posts.len(), posts + 1, "{source:?}");
        let last = f.uploader.posts.last().unwrap();
        assert_eq!(skills(&last[0]), json!(["paper-lantern"]), "{source:?}");
    }
}
