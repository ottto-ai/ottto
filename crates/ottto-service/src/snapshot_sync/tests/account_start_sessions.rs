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

/// The server's next settings: a state and a time, `Null` for a field the
/// pass cannot use.
fn answer(server: &OracleServer, state: Value, at: Value) {
    let mut extra = server.hint_extra.lock().unwrap();
    extra.insert("history_start_state".into(), state);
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

/// Whether a due pass prepares anything. It never gets as far as an upload.
fn prepares(home: &mut OracleHome) -> bool {
    home.cadence.due();
    home.now += 3600;
    let collection = home.collection();
    let prepared = with_scan_clock(home.now, || {
        crate::agent_status_refresh::with_test_collection(collection, || {
            prepare_sync_source(
                &home.client,
                &home.device,
                "device-secret",
                home.source,
                "otm_test",
                &home.fixture.home,
                &home.support,
                &home.daemon,
                &mut home.transport,
                home.daemon.snapshot_scan_account_witness().unwrap(),
            )
        })
    });
    prepared.unwrap().is_some()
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
    let on_disk: [OnDisk; 4] = [
        |home| connect(home, "from", Some(START)),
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
        if case > 0 {
            answer(&server, json!("from"), json!(START));
        } else {
            answer(&server, Value::Null, Value::Null);
        }
        let result = all_sent(&mut home, &server, &recording);
        if source == SnapshotSource::ClaudeCode && case == 3 {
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
        // Saved: the later passes need no answer.
        answer(&server, Value::Null, Value::Null);
        assert!(prepares(&mut home), "{source:?} {case}");
    }
}

/// Without a usable answer a pass prepares nothing, also after a restart. The
/// next answer lets it go on.
fn a_pass_waits_for_the_answer(source: SnapshotSource) {
    for (state, at) in [
        (Value::Null, Value::Null),
        (json!("unclear"), Value::Null),
        (json!("from"), Value::Null),
    ] {
        let recording = Recording::start();
        let server = OracleServer::new(source, recording.handle());
        let mut home = mac(source, &server);
        answer(&server, state.clone(), at);
        assert!(!prepares(&mut home), "{source:?} {state}");
        home.restart();
        assert!(!prepares(&mut home), "{source:?} {state}");
        assert!(server.batches.lock().unwrap().is_empty());
        // The next cycle checks its own events only.
        drop(recording.take());
        answer(&server, json!("from"), json!(START));
        let (sent, _) = all_sent(&mut home, &server, &recording);
        assert_eq!(sent, [OWN.0], "{source:?} {state}");
    }
}

/// "No start" sends everything, the newest first as in any first import. It
/// is saved for this connection, and a later start takes its place.
fn no_start_sends_everything(source: SnapshotSource) {
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = mac(source, &server);
    answer(&server, json!("none"), Value::Null);
    let first = next(&mut home, &server, &recording);
    assert!(!first.is_empty(), "{source:?}");
    // Saved: the later passes need no answer.
    answer(&server, Value::Null, Value::Null);
    let (_, stored) = all_sent(&mut home, &server, &recording);
    let every = EARLIER.into_iter().chain([OWN]).map(|(id, _)| id);
    assert!(stored.keys().map(String::as_str).eq(every), "{source:?}");
    // A new connection asks again.
    connect(&home, "full", None);
    assert!(!prepares(&mut home), "{source:?}");
    answer(&server, json!("none"), Value::Null);
    assert!(prepares(&mut home), "{source:?}");
    answer(&server, json!("from"), json!(START));
    assert!(prepares(&mut home), "{source:?}");
    let saved = crate::backfill::load_backfill_state(&home.support);
    assert_eq!(saved.backfill_cutoff_at.as_deref(), Some(START));
    assert_eq!(saved.backfill_cutoff_user_id.as_deref(), Some(USER));
}

/// The account file names nobody and the server knows no start: the saved
/// start still holds back what came before it, and stays saved.
fn a_start_stays_while_the_person_is_unknown(source: SnapshotSource) {
    let recording = Recording::start();
    let server = OracleServer::new(source, recording.handle());
    let mut home = mac(source, &server);
    connect(&home, "from", Some(START));
    ottto_core::FileAccountStore::default().reset().unwrap();
    answer(&server, json!("none"), Value::Null);
    let (sent, _) = all_sent(&mut home, &server, &recording);
    assert_eq!(sent, [OWN.0], "{source:?}");
    let saved = crate::backfill::load_backfill_state(&home.support);
    assert_eq!(saved.backfill_cutoff_at.as_deref(), Some(START));
}

fn restored(case: impl FnOnce()) {
    crate::snapshots::with_claude_reemission_stop_restored_for_test(case);
}

/// The answer is saved only for the person and the connection that asked, and
/// not while a sign-in is changing them. A pass that could not save it waits.
/// For a person this Mac does not know it counts for that pass only.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn a_start_is_saved_only_for_the_sign_in_that_asked() {
    use crate::backfill::{PassStart, StartAnswer, StartOwner};
    let recording = Recording::start();
    let source = SnapshotSource::ClaudeCode;
    let server = OracleServer::new(source, recording.handle());
    let home = mac(source, &server);
    let mut other = home.device.clone();
    other.device_id = "another-connection".into();
    let saved_after = |user: Option<&str>, device| {
        let owner = StartOwner {
            user,
            device,
            destination_namespace: "synthetic-namespace",
        };
        let pass = PassStart::save(&home.support, &owner, Some(&StartAnswer::From(START.into())));
        let saved = crate::backfill::load_backfill_state(&home.support).backfill_cutoff_at;
        assert_eq!(pass.wait.is_none(), saved.is_some() || user.is_none());
        assert_eq!(pass.state.backfill_cutoff_at.is_some(), pass.wait.is_none());
        saved
    };
    assert_eq!(saved_after(Some("another-person"), &home.device), None);
    assert_eq!(saved_after(None, &home.device), None);
    assert_eq!(saved_after(Some(USER), &other), None);
    let sign_in = crate::control::lock_setup_run_binding();
    assert_eq!(saved_after(Some(USER), &home.device), None);
    drop(sign_in);
    // Nor does a "none" saved earlier count against a start that has to wait.
    let owner = StartOwner {
        user: Some(USER),
        device: &home.device,
        destination_namespace: "synthetic-namespace",
    };
    let told = |answer| PassStart::save(&home.support, &owner, Some(&answer)).wait;
    assert_eq!(told(StartAnswer::None), None);
    let sign_in = crate::control::lock_setup_run_binding();
    assert_eq!(told(StartAnswer::None), None);
    assert!(told(StartAnswer::From(START.into())).is_some());
    drop(sign_in);
    assert_eq!(
        saved_after(Some(USER), &home.device).as_deref(),
        Some(START)
    );
}

/// Another pass saved a start after this one read "nothing saved": this one
/// goes by the start too, whatever its own answer said.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn a_pass_goes_by_a_start_saved_meanwhile() {
    use crate::backfill::{PassStart, StartAnswer, StartOwner};
    let recording = Recording::start();
    let server = OracleServer::new(SnapshotSource::ClaudeCode, recording.handle());
    let home = mac(SnapshotSource::ClaudeCode, &server);
    let owner = StartOwner {
        user: Some(USER),
        device: &home.device,
        destination_namespace: "synthetic-namespace",
    };
    let pass = std::thread::scope(|scope| {
        let mut late = None;
        crate::backfill::update_backfill_state(&home.support, |state| {
            // It reads the file at once and then waits for this save.
            late = Some(
                scope.spawn(|| PassStart::save(&home.support, &owner, Some(&StartAnswer::None))),
            );
            std::thread::sleep(Duration::from_millis(300));
            state.backfill_cutoff_at = Some(START.into());
            state.backfill_cutoff_user_id = Some(USER.into());
        })
        .unwrap();
        late.unwrap().join().unwrap()
    });
    assert_eq!(pass.wait, None);
    assert_eq!(pass.state.backfill_cutoff_at.as_deref(), Some(START));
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

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn claude_waits_for_the_answer() {
    restored(|| a_pass_waits_for_the_answer(SnapshotSource::ClaudeCode));
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn codex_waits_for_the_answer() {
    restored(|| a_pass_waits_for_the_answer(SnapshotSource::Codex));
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn claude_without_a_start_sends_everything() {
    restored(|| no_start_sends_everything(SnapshotSource::ClaudeCode));
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn codex_without_a_start_sends_everything() {
    restored(|| no_start_sends_everything(SnapshotSource::Codex));
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn claude_keeps_a_start_while_the_person_is_unknown() {
    restored(|| a_start_stays_while_the_person_is_unknown(SnapshotSource::ClaudeCode));
}

#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn codex_keeps_a_start_while_the_person_is_unknown() {
    restored(|| a_start_stays_while_the_person_is_unknown(SnapshotSource::Codex));
}
