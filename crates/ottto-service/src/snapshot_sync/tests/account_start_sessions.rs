//! Which sessions a pass sends by the account's start: two ended before it
//! and one came after. Real preparation, scan, finish and POST; every input
//! is synthetic.
use super::super::*;
use ottto_protocol::{LocalAccountBinding, LocalAccountState, LocalAccountUser};

const START: &str = "2026-11-01T06:00:00Z";
const USER: &str = "synthetic-oracle-user";
const EARLIER: [(&str, &str); 2] = [
    ("a1b0c2d9-1f3a-4b6c-8d7e-9f0a1b2c3d41", "2026-10-28T07:00:00Z"),
    ("a2b0c2d9-1f3a-4b6c-8d7e-9f0a1b2c3d42", "2026-10-31T07:00:00Z"),
];
const OWN: (&str, &str) = ("a3b0c2d9-1f3a-4b6c-8d7e-9f0a1b2c3d43", "2026-11-01T07:00:00Z");

fn rows(source: SnapshotSource, id: &str, at: &str) -> Vec<Value> {
    if source == SnapshotSource::Codex {
        let usage = json!({"input_tokens":100,"cached_input_tokens":0,"cache_write_input_tokens":0,
            "output_tokens":0,"reasoning_output_tokens":0,"total_tokens":100});
        return crate::snapshots::codex_bound_fixture_rows(&[
            json!({"type":"session_meta","timestamp":at,"payload":{"id":id}}),
            json!({"type":"token_usage_record","timestamp":at,"payload":{"thread_id":id,
                "response_id":format!("response-{id}"),"usage":usage,"thread_token_usage":usage}}),
            json!({"type":"event_msg","timestamp":at,"payload":{"type":"token_count",
                "info":{"model":"gpt-5.2","last_token_usage":usage,"total_token_usage":usage}}}),
        ]);
    }
    vec![
        json!({"timestamp":at,"type":"attachment","sessionId":id,"attachment":{
            "type":"credential_org","organizationUuid":IDENTITY_PIPELINE_ORG}}),
        json!({"timestamp":at,"type":"user","sessionId":id,
            "message":{"role":"user","content":format!("prompt of {id}")}}),
        json!({"timestamp":at,"type":"assistant","sessionId":id,"requestId":format!("req-{id}"),
            "message":{"id":format!("m-{id}"),"model":"claude-haiku-4-5",
            "usage":{"input_tokens":100,"output_tokens":1}}}),
    ]
}

/// A Mac with the three sessions and its signed-in person.
fn mac(source: SnapshotSource, server: &OracleServer) -> OracleHome {
    crate::snapshots::restart_claude_reemission_stop_for_test();
    let mut home = OracleHome::new(source, server);
    home.row = "c90";
    let folder = if source == SnapshotSource::Codex {
        source.default_roots(&home.fixture.home)[0].clone()
    } else {
        std::fs::remove_file(home.transcript()).unwrap();
        home.transcript().parent().unwrap().to_path_buf()
    };
    for (id, at) in EARLIER.into_iter().chain([OWN]) {
        let path = folder.join(format!("{id}.jsonl"));
        write_rows_at(&path, &rows(source, id, at));
        let ended = crate::snapshots::rfc3339_unix_seconds(at).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(ended))
            .unwrap();
    }
    ottto_core::FileAccountStore::default()
        .save(&LocalAccountBinding {
            state: LocalAccountState::Connected,
            user: Some(LocalAccountUser {
                id: USER.into(),
                email: "synthetic@example.com".into(),
                display_name: None,
            }),
            organization: None,
            connected_at: None,
            last_refreshed_at: None,
            message: None,
            can_reconnect: None,
        })
        .unwrap();
    home
}

/// The start in the server's next settings.
fn name_start(server: &OracleServer, at: Value) {
    let mut extra = server.hint_extra.lock().unwrap();
    extra.insert("history_start_at".into(), at);
}

fn next(home: &mut OracleHome, server: &OracleServer, recording: &Recording) -> BTreeSet<String> {
    crate::snapshots::restart_claude_reemission_stop_for_test();
    home.restart();
    home.now += 3600;
    if ScanIndex::load(&home.index_path()).is_ok_and(|index| index.generation > 0) {
        home.age_listing();
    }
    let cycle = home.cycle(server, recording);
    assert!(cycle.finish.is_ok(), "{:?}", cycle.finish);
    let mut ids = BTreeSet::new();
    for batch in &cycle.batches {
        let wire: Value = serde_json::from_slice(batch).unwrap();
        for item in wire["snapshots"].as_array().unwrap() {
            ids.insert(item["source_session_id"].as_str().unwrap().to_owned());
        }
    }
    ids
}

/// Every session sent in the next passes, and what the server stores of them.
fn all_sent(
    home: &mut OracleHome,
    server: &OracleServer,
    recording: &Recording,
) -> (Vec<&'static str>, BTreeMap<String, Value>) {
    let mut sent = BTreeSet::new();
    for _ in 0..6 {
        sent.extend(next(home, server, recording));
    }
    let mut stored = server.placement.lock().unwrap().clone();
    for item in stored.values_mut() {
        // Made from the file's path, and every Mac here has a folder of its own.
        item.as_object_mut()
            .unwrap()
            .remove("source_file_fingerprint");
    }
    let known = EARLIER.into_iter().chain([OWN]).map(|(id, _)| id);
    (
        known
            .filter(|id| sent.iter().any(|sent| sent.contains(id)))
            .collect(),
        stored,
    )
}

fn connect(home: &OracleHome, policy: &str, at: Option<&str>) {
    let destination = snapshot_upload_destination_namespace(&home.device, "device-secret");
    crate::backfill::apply_claim_backfill_policy_for_destination(
        &home.support,
        Some(policy),
        at,
        USER,
        Some(&destination),
    )
    .unwrap();
}

/// One more answer in a Claude Code session, ten minutes on.
fn go_on(home: &OracleHome, id: &str) {
    let at = "2026-11-01T07:10:00Z";
    let path = home.transcript().with_file_name(format!("{id}.jsonl"));
    let mut lines = rows(SnapshotSource::ClaudeCode, id, OWN.1);
    lines.push(
        json!({"timestamp":at,"type":"assistant","sessionId":id,"requestId":format!("req-2-{id}"),
        "message":{"id":format!("m-2-{id}"),"model":"claude-haiku-4-5",
        "usage":{"input_tokens":50,"output_tokens":1}}}),
    );
    write_rows_at(&path, &lines);
    let changed = crate::snapshots::rfc3339_unix_seconds(at).unwrap();
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(changed))
        .unwrap();
}

/// A start from the settings sends the same sessions, with the same totals,
/// as one saved at the sign-in, whatever is on disk in its place.
fn a_start_from_the_settings_equals_a_saved_one(source: SnapshotSource) {
    type OnDisk = fn(&OracleHome);
    let on_disk: [OnDisk; 5] = [
        |home| connect(home, "from", Some(START)),
        |home| connect(home, "from", Some(EARLIER[0].1)),
        |home| connect(home, "full", None),
        |home| {
            let _ = std::fs::remove_file(crate::backfill::backfill_state_path(&home.support));
        },
        |home| std::fs::write(crate::backfill::backfill_state_path(&home.support), b"{").unwrap(),
    ];
    let mut expected = None;
    for (case, write) in on_disk.into_iter().enumerate() {
        let recording = Recording::start();
        let server = OracleServer::new(source, recording.handle());
        let mut home = mac(source, &server);
        write(&home);
        // The saved start alone, with a server that knows no start.
        let named = if case == 0 { Value::Null } else { json!(START) };
        name_start(&server, named);
        let result = all_sent(&mut home, &server, &recording);
        if source == SnapshotSource::ClaudeCode && case == 4 {
            // What this Mac sent before is unknown, and its index is new: the
            // sessions already here are held until they go on.
            assert!(result.0.is_empty() && result.1.is_empty());
            go_on(&home, OWN.0);
            let (sent, _) = all_sent(&mut home, &server, &recording);
            assert_eq!(sent, [OWN.0]);
        } else {
            assert_eq!(result.0, [OWN.0], "{source:?} {case}");
            assert_eq!(*expected.get_or_insert(result.clone()), result, "{case}");
        }
        // Saved: it stays when the server no longer names it.
        name_start(&server, Value::Null);
        assert!(next(&mut home, &server, &recording).is_empty(), "{case}");
        let saved = crate::backfill::load_backfill_state(&home.support);
        assert_eq!(saved.backfill_cutoff_at.as_deref(), Some(START), "{case}");
        assert_eq!(saved.backfill_cutoff_user_id.as_deref(), Some(USER));
    }
}

fn restored(case: impl FnOnce()) {
    crate::snapshots::with_claude_reemission_stop_restored_for_test(case);
}

/// The start is saved only for the connection that asked, and not while a
/// sign-in changes it: that pass fails, and the next one asks again.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn a_start_is_saved_only_for_the_connection_that_asked() {
    let recording = Recording::start();
    let server = OracleServer::new(SnapshotSource::ClaudeCode, recording.handle());
    let home = mac(SnapshotSource::ClaudeCode, &server);
    let mut other = home.device.clone();
    other.device_id = "another-connection".into();
    let start = crate::backfill::parse_rfc3339(START).unwrap();
    let save = |device| crate::backfill::save_later_start(&home.support, start, device, "namespace");
    let saved = || crate::backfill::load_backfill_state(&home.support).start(None);
    assert!(save(&other).is_err());
    let sign_in = crate::control::lock_setup_run_binding();
    assert!(save(&home.device).is_err());
    assert_eq!(saved(), None);
    drop(sign_in);
    save(&home.device).unwrap();
    assert_eq!(saved(), Some(start));
    // One that is saved already needs no sign-in to stand still.
    let _sign_in = crate::control::lock_setup_run_binding();
    save(&home.device).unwrap();
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn claude_start_from_the_settings_equals_a_saved_one() {
    restored(|| a_start_from_the_settings_equals_a_saved_one(SnapshotSource::ClaudeCode));
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn codex_start_from_the_settings_equals_a_saved_one() {
    restored(|| a_start_from_the_settings_equals_a_saved_one(SnapshotSource::Codex));
}
