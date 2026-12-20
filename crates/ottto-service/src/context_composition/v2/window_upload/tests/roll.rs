//! Retries and generation transitions.
use super::*;

impl From<Hint> for FetchedHint {
    fn from(hint: Hint) -> Self {
        Self {
            roll_ok: false,
            server_time: Some(hint.at),
            settings: Some(hint),
        }
    }
}

fn fetch(changed: &str, labels: Value, flag: Value) -> FetchedHint {
    let decoded = crate::snapshot_client::decode_activity_hint(json!({
        "source":"claude_code", "server_time":"1970-01-13T00:00:00Z",
        "record_count_15m":0, "record_count_24h":0,
        "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
        "recommended_scan_after":"1970-01-13T00:05:00Z",
        "context_footprint_harvest_enabled":true,
        "session_titles_enabled":true, "workspace_labels_enabled":true,
        "context_composition_session_days_contract":"context_composition_session_days:v2",
        "session_days_roll_ok":flag, "window_counts_changed_at":changed, "window_labels_on_since":labels,
    }))
    .unwrap();
    FetchedHint::from_response(decoded, || Ok(Some("a".into()))).unwrap()
}

pub(super) fn response(changed: &str, labels: Value) -> Hint {
    fetch(changed, labels, Value::Null).settings.unwrap()
}

impl FetchedHint {
    pub(in crate::context_composition::v2) fn with_roll_ok(mut self, roll: bool) -> Self {
        self.roll_ok = roll;
        self
    }
}

pub(super) fn assert_retry(first: &Value, retry: &Value) {
    let mut normalized = retry.clone();
    for (i, unit) in normalized["units"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        let old = &first["units"][i]["revision"];
        assert!(unit["revision"].as_u64().unwrap() > old.as_u64().unwrap());
        unit["revision"] = old.clone();
    }
    assert_eq!(first, &normalized);
}

#[test]
fn only_live_boolean_enables_roll_without_advancing_epoch() {
    let mut gate = Gate::default();
    for (flag, enabled) in [
        (Value::Null, false),
        (json!(true), true),
        (json!(false), false),
        (json!("true"), false),
    ] {
        let fresh = fetch("", Value::Null, flag);
        assert_eq!(fresh.roll_ok, enabled);
        gate.update(fresh, ClockSample::Known(1), 1);
        assert_eq!(gate.roll_ok, enabled);
        assert_eq!(gate.epoch, 1);
        let saved = serde_json::to_value(&gate).unwrap();
        assert!(!saved.to_string().contains("roll_ok"));
        assert!(!serde_json::from_value::<Gate>(saved).unwrap().roll_ok);
    }
}

fn saved_record(e: &Example) -> Record {
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    scope.load_shard(&path, shard_id(KEY)).unwrap();
    scope.files.remove(KEY).unwrap().parse.counts.remove(0)
}

#[test]
fn split_retry_uses_one_higher_revision_and_only_piece_zero_names_parent() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
        r.start = 10;
        r.continues = Some(41);
    });
    e.relay.roll = true;
    e.relay.fail_after = Some(1);
    e.run(false);
    let first = e.relay.bodies.pop().unwrap();
    assert!(saved_record(&e).has_units());
    e.relay.fail_after = None;
    e.run(false);
    assert_retry(&first, &e.relay.bodies[0]);
    let pieces: Vec<_> = e
        .relay
        .bodies
        .iter()
        .flat_map(|body| body["units"].as_array().unwrap())
        .collect();
    assert!(pieces.len() > 1);
    assert_eq!(pieces[0]["pieces"], pieces.len());
    assert_eq!(pieces[0]["continues"], 41);
    for (i, piece) in pieces.iter().enumerate() {
        assert_eq!(piece.get("continues").is_some(), i == 0);
        assert_eq!(piece["piece"], i);
        assert_eq!(piece["revision"], pieces[0]["revision"]);
    }
    assert!(saved_record(&e).has_units());
    assert!(e.ack().windows.values().all(|a| a.answered));
}

#[test]
fn exact_nonempty_day_proofs_are_required_before_roll() {
    let (mut index, mut state) = counted();
    index.gate.roll_ok = true;
    index.gate.checked_at = OffsetDateTime::now_utc().unix_timestamp();
    let r = &mut state.counts[0];
    r.window = None;
    r.units.insert(
        11,
        (
            3,
            DaySums {
                day: 11,
                ..Default::default()
            },
        ),
    );
    let original = r.generation;
    let mut ack = UploadAck::default();
    let first = format!("a/{original}/10");
    let second = format!("a/{original}/11");
    ack.windows.insert(
        first,
        Receipt {
            answered: true,
            revision: 1,
            wire_revision: Some(99),
            ..Default::default()
        },
    );
    assert_eq!(index.roll(r, &ack, 10), None);
    for (answered, rev, invalid) in [
        (true, 2, None),
        (false, 3, Some("build".into())),
        (true, 4, None),
        (true, 3, Some("build".into())),
    ] {
        ack.windows.insert(
            second.clone(),
            Receipt {
                answered,
                revision: rev,
                invalid_build: invalid,
                wire_revision: Some(3),
                ..Default::default()
            },
        );
        assert_eq!(index.roll(r, &ack, 10), None);
        assert_eq!(r.generation, original);
    }
    ack.windows.insert(
        second,
        Receipt {
            answered: true,
            revision: 3,
            ..Default::default()
        },
    );
    index.last_window_ms = 1 << 42;
    assert_eq!(index.roll(r, &ack, 10), None);
    assert_eq!(r.units.len(), 2);
    index.last_window_ms = 1;
    index.gate.fresh_hint = false;
    assert_eq!(index.roll(r, &ack, 10), None);
    index.gate.fresh_hint = true;
    assert_eq!(index.roll(r, &ack, 10), Some(0));
    assert!(r.generation > original);
    assert_eq!(index.roll(r, &ack, 10), None);
    assert_eq!(r.continues, Some(original));
}

#[test]
fn legacy_frozen_retry_rebuilds_above_every_wire_revision_and_strips_arrays() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    let key = format!("a/{}/10", saved_record(&e).generation);
    let file = ack_path(&e.dir, SOURCE, SCOPE);
    let mut legacy = json!(UploadAck::default());
    legacy["windows"] = json!({
        (key):{"answered":false,"revision":7,"wire_revision":7,"folder":null,"withheld":false,"invalid_build":null,"frozen":[{"old":true}]},
        "a/other/11":{"answered":false,"revision":5,"wire_revision":99,"folder":null,"withheld":false,"invalid_build":"older"}
    });
    write_json(&file, &legacy).unwrap();
    let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    write_json(&marker, &8u64).unwrap();
    e.relay.fail_after = Some(1);
    e.run(false);
    let first = &e.relay.bodies[0]["units"][0];
    assert!(first["pieces"].as_u64().unwrap() > 1);
    assert_eq!(first["revision"], 100);
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(100));
    assert!(!read_json::<Value>(&file)
        .unwrap()
        .unwrap()
        .to_string()
        .contains("frozen"));
    e.relay.fail_after = None;
    e.run(false);
    assert_eq!(e.relay.bodies[1]["units"][0]["revision"], 101);
    assert!(e.ack().windows.values().all(|a| a.answered));
}

#[test]
fn missing_corrupt_or_exhausted_marker_stops_posts() {
    for bytes in [None, Some("{"), Some("18446744073709551615")] {
        let mut e = Example::new(|_| {});
        let path = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
        if let Some(value) = bytes {
            fs::write(&path, value).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(e.run(false).windows["scope_failed"], 1);
        assert!(e.index.owed_windows.contains(SCOPE));
        assert!(e.relay.bodies.is_empty());
    }
}

// Saved session-day fields as read by 0.1.291.
#[derive(Deserialize, Serialize)]
struct PreviousRecord {
    destination: String,
    #[serde(default)]
    era: Option<u64>,
    #[serde(default)]
    labels_on_since: Option<i128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    labels_confirmed_at: Option<i64>,
    #[serde(default)]
    from_zero: bool,
    epoch: u64,
    through: u64,
    generation: u64,
    start: u64,
    session: Box<str>,
    agent: bool,
    withheld: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_model: Option<Box<str>>,
    window: Option<Box<Window>>,
    #[serde(default)]
    extra_other_loads: u64,
    units: BTreeMap<i32, (u64, DaySums)>,
    floor: i32,
    #[serde(skip)]
    limit: Option<i32>,
    #[serde(skip)]
    clock_unreadable: bool,
}
#[derive(Deserialize, Serialize)]
struct PreviousReceipt {
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wire_revision: Option<u64>,
    answered: bool,
    invalid_build: Option<String>,
    withheld: bool,
    folder: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    frozen: Vec<Box<RawValue>>,
}
#[derive(Deserialize, Serialize)]
struct PreviousAck {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    windows: BTreeMap<String, PreviousReceipt>,
    #[serde(default)]
    details_enabled: bool,
    #[serde(default)]
    names_enabled: Option<bool>,
    generation: u64,
    state_sha: String,
    posted_at: i64,
    destination: String,
}

#[derive(Deserialize)]
struct PreviousShard {
    schema: u32,
    generation: u64,
    files: BTreeMap<String, PreviousCheckpoint>,
}
#[derive(Deserialize)]
struct PreviousCheckpoint {
    parse: PreviousParse,
}
#[derive(Deserialize)]
struct PreviousParse {
    #[serde(default)]
    counts: Vec<PreviousRecord>,
}

impl PreviousReceipt {
    fn reusable(&self, revision: u64, withheld: bool, folder: Option<&str>) -> bool {
        self.revision == revision
            && !self.frozen.is_empty()
            && self.withheld == withheld
            && self.folder.as_deref() == folder
    }
}

#[test]
fn previous_shapes_load_rolled_checkpoint_and_answered_ack() {
    let mut e = Example::new(|r| {
        let window = r.window.as_mut().unwrap();
        window.measured(crate::context_counter::Usage {
            input: Some(40),
            ..Default::default()
        });
        for sums in window.drain() {
            r.units.get_mut(&10).unwrap().1.merge(&sums);
        }
    });
    let before = saved_record(&e);
    e.run(false);
    let mut saved = before.clone();
    e.index.gate.roll_ok = true;
    e.index.gate.checked_at = OffsetDateTime::now_utc().unix_timestamp();
    assert_eq!(e.index.roll(&mut saved, &e.ack(), 1), Some(0));
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let id = shard_id(KEY);
    scope.load_shard(&path, id).unwrap();
    scope.files.get_mut(KEY).unwrap().parse.counts[0] = saved.clone();
    scope.save_shard(&path, id, 2, |_, _| {}).unwrap();
    let file = path.with_extension(format!("s{id:03}.2.zst"));
    let raw = read_json::<Value>(&file).unwrap().unwrap();
    assert_eq!(
        raw["files"][KEY]["parse"]["counts"][0]["continues"],
        before.generation
    );
    let mut shard = read_json::<PreviousShard>(&file).unwrap().unwrap();
    assert_eq!(shard.schema, raw["schema"].as_u64().unwrap() as u32);
    assert_eq!(shard.generation, 2);
    let previous = shard.files.remove(KEY).unwrap().parse.counts.remove(0);
    assert!(json!(previous).get("continues").is_none());
    assert_eq!((previous.limit, previous.clock_unreadable), (None, false));
    assert_eq!(previous.start, 30);
    assert_eq!(previous.through, 30);
    assert!(previous.units.is_empty());
    assert_eq!(json!(previous.window), json!(before.window));
    let path = ack_path(&e.dir, SOURCE, SCOPE);
    let old = read_json::<PreviousAck>(&path).unwrap().unwrap();
    let a = old.windows.values().next().unwrap();
    assert!(a.answered && a.frozen.is_empty());
    assert_eq!(
        a.wire_revision,
        e.ack().windows.values().next().unwrap().wire_revision
    );
    let (_, mut state) = counted();
    state.counts[0] = serde_json::from_value(json!(previous)).unwrap();
    e.index
        .begin_counts(&mut state, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    request(&mut state, 10);
    let state = save(&mut state, 2, 60);
    assert_eq!(state.counts[0].generation, saved.generation);
    assert_eq!(state.counts[0].units[&10].1.head[0], 1);
    assert!(path.is_file());
}

#[test]
fn partial_load_masks_like_full_and_keeps_the_unloaded_receipt() {
    fn run(partial: bool) -> Value {
        let mut e = Example::new(|r| {
            r.generation = 42;
            r.units
                .get_mut(&10)
                .unwrap()
                .1
                .tools
                .push(("custom_tool".into(), 10, 1));
        });
        let other = (0..100)
            .map(|n| format!("other-{n}.jsonl"))
            .find(|k| shard_id(k) != shard_id(KEY))
            .unwrap();
        let path = scope_path(&e.dir, SOURCE, SCOPE);
        let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
            .unwrap()
            .unwrap();
        let (_, mut state) = counted();
        state.counts[0].generation = 77;
        let id = shard_id(&other);
        scope.files.insert(other, checkpoint(&state));
        scope.save_shard(&path, id, 1, |_, _| {}).unwrap();
        save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
        let mut ack = UploadAck::default();
        ack.windows.insert(
            "a/77/10".into(),
            Receipt {
                answered: false,
                revision: 1,
                withheld: true,
                invalid_build: Some(
                    ottto_core::compiled_build_id()
                        .unwrap_or_else(ottto_core::compiled_release_version),
                ),
                wire_revision: Some(47),
                shard: Some(id),
                ..Default::default()
            },
        );
        ack.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
        if partial {
            e.index
                .window_masks
                .insert(SCOPE.into(), ("a".into(), None, None));
            e.index.gate.current.labels_on_since = None;
            e.index.gate.labels_confirmed_at = None;
            e.index
                .owed_shards
                .insert(SCOPE.into(), BTreeSet::from([shard_id(KEY)]));
            fs::rename(
                path.with_extension(format!("s{id:03}.1.zst")),
                e.dir.join("unvisited"),
            )
            .unwrap();
        }
        e.relay.live.as_mut().unwrap().labels_on_since = None;
        e.run(false);
        assert_eq!(
            json!(e.ack().windows["a/77/10"]),
            json!(ack.windows["a/77/10"])
        );
        let kept = e.ack();
        let held = &kept.windows["a/77/10"];
        assert!(!held.owed(2, held.invalid_build.as_deref().unwrap()));
        assert!(held.withheld);
        assert_eq!(held.wire_revision, Some(47));
        assert_eq!(e.index.owed_shards[SCOPE], BTreeSet::from([id]));
        assert!(e.index.owed_windows.contains(SCOPE));
        if partial {
            fs::rename(
                e.dir.join("unvisited"),
                path.with_extension(format!("s{id:03}.1.zst")),
            )
            .unwrap();
        }
        let mut ack = kept;
        ack.windows.get_mut("a/77/10").unwrap().invalid_build = Some("previous-build".into());
        ack.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
        e.run(false);
        assert_eq!(e.relay.bodies.len(), 2);
        assert_eq!(e.relay.bodies[1]["units"][0]["generation"], 77);
        assert!(e.relay.bodies[1]["units"][0]["revision"].as_u64().unwrap() > 47);
        assert!(!e.index.owed_windows.contains(SCOPE));
        e.relay.bodies.remove(0)
    }
    let full = run(false);
    assert_eq!(run(true), full);
    assert_eq!(full["units"][0]["tools"], json!([["other", 10, 1]]));
    assert!(!full.to_string().contains("custom_tool"));

    let mut e = Example::new(|_| {});
    fs::remove_file(scope_path(&e.dir, SOURCE, SCOPE).with_extension("totals.1.zst")).unwrap();
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
}

thread_local! {
    pub(in crate::context_composition::v2) static UPLOAD_CLOCK: Cell<Option<u64>> = const { Cell::new(None) };
    pub(in crate::context_composition::v2) static FAIL_ACK: Cell<bool> = const { Cell::new(false) };
    pub(in crate::context_composition::v2) static FAIL_INITIAL: Cell<bool> = const { Cell::new(false) };
    pub(in crate::context_composition::v2) static FAIL_MARKER: Cell<bool> = const { Cell::new(false) };
    pub(in crate::context_composition::v2) static SWITCH: Cell<Option<bool>> = const { Cell::new(None) };
}

pub(in crate::context_composition::v2) fn switch(run: &Run, after: bool) {
    if SWITCH.get() == Some(after) {
        SWITCH.set(None);
        let _guard =
            credential_change(&run.state_dir, false, false, || Ok(None), ADMISSION_LIMIT).unwrap();
    }
}

#[test]
fn marker_write_failure_keeps_debt_without_a_post() {
    let mut e = Example::new(|_| {});
    FAIL_MARKER.set(true);
    assert_eq!(e.run(false).windows["scope_failed"], 1);
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
}

#[test]
fn changed_consent_sweeps_answered_neighbour_and_masks_open_window() {
    let mut e = Example::new(|_| {});
    let other = (0..100)
        .map(|i| format!("other-{i}"))
        .find(|k| shard_id(k) != shard_id(KEY))
        .unwrap();
    let id = shard_id(&other);
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let (_, mut state) = counted();
    let r = &mut state.counts[0];
    r.generation = 77;
    r.window
        .as_mut()
        .unwrap()
        .tool_list([("private_tool".into(), 7)]);
    r.units
        .get_mut(&10)
        .unwrap()
        .1
        .tools
        .push(("private_tool".into(), 7, 1));
    scope.files.insert(other.clone(), checkpoint(&state));
    scope.save_shard(&path, id, 1, |_, _| {}).unwrap();
    save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
    let mut ack = UploadAck::default();
    ack.windows.insert(
        "a/77/10".into(),
        Receipt {
            revision: 1,
            answered: true,
            shard: Some(id),
            ..Default::default()
        },
    );
    ack.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
    e.index
        .owed_shards
        .insert(SCOPE.into(), BTreeSet::from([shard_id(KEY)]));
    e.index
        .window_masks
        .insert(SCOPE.into(), e.index.gate.mask_stamp());
    e.relay.live.as_mut().unwrap().labels_on_since = None;
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
    let mut saved = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    saved.load_shard(&path, id).unwrap();
    let record = &saved.files[&other].parse.counts[0];
    assert!(record.withheld);
    assert!(!json!(record).to_string().contains("private_tool"));
    assert!(e.ack().windows["a/77/10"].answered);
}

#[test]
fn clock_failure_mask_survives_loss_of_the_final_ack() {
    let mut e = Example::new(|r| {
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("private_tool".into(), 7, 1))
    });
    let path = e.dir.join(CLOCK_FILE);
    let _ = fs::remove_file(&path);
    std::os::unix::fs::symlink(CLOCK_FILE, &path).unwrap();
    FAIL_ACK.set(true);
    let stats = e.run(false);
    assert_eq!(stats.windows["scope_failed"], 1);
    assert!(saved_record(&e).withheld);
    fs::remove_file(&path).unwrap();
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
    for body in &e.relay.bodies {
        assert!(!body.to_string().contains("private_tool"));
        assert_eq!(body["units"][0]["names_withheld"], true);
    }
}

#[test]
fn changed_consent_masks_an_idle_scope_without_reposting_it() {
    let mut e = Example::new(|r| {
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("sensitive".into(), 7, 1))
    });
    e.run(false);
    assert!(e.index.owed_windows.is_empty());
    e.relay.live.as_mut().unwrap().labels_on_since = None;
    e.run(false);
    assert!(saved_record(&e).withheld);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.index.owed_windows.is_empty());
}

#[test]
fn mismatched_manifest_coverage_rebuilds_missing_shard_debt() {
    let mut e = partial_coverage();
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.index.owed_windows.is_empty());
}

#[test]
fn unknown_receipt_owner_requires_full_sweep_before_retirement() {
    let mut e = partial_coverage();
    e.index.scope_generations.insert(SCOPE.into(), 2);
    let mut ack = e.ack();
    ack.windows.insert(
        "a/retired/10".into(),
        Receipt {
            revision: 1,
            answered: true,
            ..Default::default()
        },
    );
    ack.save(&ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(!e.ack().windows.contains_key("a/retired/10"));
    assert!(e.index.owed_windows.is_empty());
}

fn partial_coverage() -> Example {
    let mut e = Example::new(|_| {});
    let key = (0..100)
        .map(|i| format!("other-{i}"))
        .find(|k| shard_id(k) != shard_id(KEY))
        .unwrap();
    let id = shard_id(&key);
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    scope.save_shard(&path, id, 2, |_, _| {}).unwrap();
    scope.generation = 2;
    save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
    e.index
        .owed_shards
        .insert(SCOPE.into(), BTreeSet::from([id]));
    e.index
        .window_masks
        .insert(SCOPE.into(), e.index.gate.mask_stamp());
    e
}

#[test]
fn expired_is_final_without_stale_evidence() {
    let mut receipt = Receipt {
        revision: 1,
        ..Default::default()
    };
    let words = answers(&["expired".into()], 1).unwrap();
    assert!(!receipt.answer(&words, 1, "build"));
    assert!(receipt.exact(1));
    assert!(!receipt.stale);
}

#[test]
fn two_unsettled_roots_allow_only_one_scope_recheck_per_pass() {
    use super::super::super::checkpoint::IO_BYTES;
    let mut e = Example::new(|_| {});
    let (_, mut state) = counted();
    state.counts[0].generation = 10;
    let mut second = state.counts[0].clone();
    second.generation = 11;
    let mut repair = second.clone();
    repair.generation = 12;
    repair.from_zero = false;
    repair.start = 20;
    state.counts.extend([second, repair]);
    rewrite_scope(&mut e, SCOPE, &state);
    hold_clock_above_passes(&e.dir);

    let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(1));
    let before = IO_BYTES.with(|io| io.get().1);
    let first = e.run(false);
    assert_eq!(first.windows["scopes_loaded"], 2);
    assert_eq!(e.relay.bodies.len(), 2);
    for (i, body) in e.relay.bodies.iter().enumerate() {
        assert_eq!(body["units"].as_array().unwrap().len(), 1);
        assert_eq!(body["units"][0]["generation"], 10 + i);
        assert_eq!(body["units"][0]["revision"], 2 + i);
    }
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(3));
    // Each marker is one JSON digit. Only the install and receipts also changed.
    let bytes = IO_BYTES.with(|io| io.get().1) - before;
    assert_eq!(
        bytes,
        first.session_writes.install + first.session_writes.ack_packed + 2
    );
    assert!(e.index.owed_shards[SCOPE].contains(&shard_id(KEY)));

    let next = e.run(false);
    assert_eq!(next.windows["scopes_loaded"], 1);
    assert_eq!(e.relay.bodies.len(), 3);
    assert_eq!(e.relay.bodies[2]["units"][0]["generation"], 12);
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(4));
    assert!(!e.index.owed_windows.contains(SCOPE));
}

#[test]
fn pending_reply_protects_only_its_own_day_across_passes() {
    let (mut index, mut state) = enabled();
    let mut ack = UploadAck::default();
    for day in 1..=6 {
        let offset = day * 30;
        if day > 1 {
            index
                .begin_counts(
                    &mut state,
                    Mode::Forward,
                    offset - 30,
                    offset,
                    None,
                    day,
                    100 + day,
                )
                .unwrap();
        }
        request(&mut state, day as i64);
        state = save(&mut state, day, offset);
        let r = &state.counts[0];
        assert!(r.pending_measurement());
        for (d, (revision, _)) in &r.units {
            ack.windows.insert(
                format!("a/{}/{d}", r.generation),
                Receipt {
                    revision: *revision,
                    answered: true,
                    ..Default::default()
                },
            );
        }
        index.gate.clear(&mut state.counts, &ack, true);
        let r = &state.counts[0];
        assert_eq!(r.units.len(), 1);
        assert_eq!(r.units[&(day as i32)].1.head[0], 1);
        assert!(r.floor <= day as i32);
    }
    finish(&mut state.counts, 7, true);
    assert_eq!(state.counts[0].units[&6].1.head[1], 1);
}

#[test]
fn zero_revision_or_duplicate_unit_keeps_scope_owed_without_reserving() {
    for duplicate in [false, true] {
        let mut e = Example::new(|_| {});
        let (_, mut state) = counted();
        if duplicate {
            state.counts.push(state.counts[0].clone());
        } else {
            state.counts[0].units.get_mut(&10).unwrap().0 = 0;
        }
        rewrite_scope(&mut e, SCOPE, &state);
        let stats = e.run(false);
        assert_eq!(stats.windows["scope_failed"], 1);
        assert!(e.index.owed_windows.contains(SCOPE));
        assert!(e.relay.bodies.is_empty());
        assert!(e.ack().windows.is_empty());
        let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
        assert_eq!(read_json::<u64>(&marker).unwrap(), Some(1));
    }
}

fn legacy_split_cache() -> (Example, String, PathBuf, PathBuf) {
    let e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    let r = saved_record(&e);
    let key = format!("a/{}/10", r.generation);
    let mut receipt = Receipt {
        revision: 7,
        wire_revision: Some(7),
        ..Default::default()
    };
    receipt.freeze(&r, &r.units[&10].1, KEY, &info()).unwrap();
    assert!(receipt.frozen.len() > 1);
    let mut legacy: PreviousAck = serde_json::from_value(json!(UploadAck::default())).unwrap();
    let mut previous: PreviousReceipt = serde_json::from_value(json!(receipt)).unwrap();
    previous.frozen = receipt.frozen;
    legacy.windows.insert(key.clone(), previous);
    let path = ack_path(&e.dir, SOURCE, SCOPE);
    super::super::super::checkpoint::write_packed(&path, &legacy).unwrap();
    let marker = scope_path(&e.dir, SOURCE, SCOPE).with_extension("committed");
    write_json(&marker, &7u64).unwrap();

    let old = read_json::<PreviousAck>(&path).unwrap().unwrap();
    assert!(old.windows[&key].reusable(7, false, None));
    (e, key, path, marker)
}

#[test]
fn rollback_after_one_higher_piece_cannot_reuse_legacy_split_cache() {
    let (mut e, key, path, marker) = legacy_split_cache();
    FAIL_ACK.set(true);
    assert_eq!(e.run(false).windows["scope_failed"], 1);
    assert!(e.relay.bodies.is_empty());
    assert_eq!(read_json::<u64>(&marker).unwrap(), Some(7));
    // Interrupt after the first POST, before settlement can save anything.
    SWITCH.set(Some(true));
    assert_eq!(e.run(false).windows["fenced"], 1);
    assert_eq!(e.relay.bodies.len(), 1);
    assert_eq!(e.relay.bodies[0]["units"].as_array().unwrap().len(), 1);
    assert_eq!(e.relay.bodies[0]["units"][0]["revision"], 8);
    let saved = read_json::<Value>(&path).unwrap().unwrap();
    let prior = &saved["windows"][&key];
    let old = read_json::<PreviousAck>(&path).unwrap().unwrap();
    assert!(!old.windows[&key].reusable(7, false, None));
    assert!(prior.get("frozen").is_none());
    assert_eq!(prior["wire_revision"], 7);
    assert_eq!(prior["answered"], false);
}

#[test]
fn rollback_after_partial_higher_split_keeps_the_day_owed_without_reusing_pieces() {
    let (mut e, key, path, marker) = legacy_split_cache();
    // Accept piece zero, then time out before the rest under unchanged consent.
    e.relay.fail_after = Some(1);
    let stats = e.run(false);
    assert_eq!(stats.windows["stored"], 1);
    assert!(e.index.owed_windows.contains(SCOPE));
    assert_eq!(e.relay.bodies.len(), 1);
    let posted = e.relay.bodies[0]["units"].as_array().unwrap();
    assert_eq!(posted.len(), 1);
    assert_eq!(posted[0]["piece"], 0);
    assert!(posted[0]["pieces"].as_u64().unwrap() > 1);
    assert_eq!(posted[0]["revision"], 8);

    let manifest = scope_path(&e.dir, SOURCE, SCOPE);
    let scope = super::super::super::scope::load_scope(&manifest, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let id = shard_id(KEY);
    let generation = scope.shards[&id].generation;
    let file = manifest.with_extension(format!("s{id:03}.{generation}.zst"));
    let shard = read_json::<PreviousShard>(&file).unwrap().unwrap();
    let record = &shard.files[KEY].parse.counts[0];
    let revision = record.units[&10].0;
    assert_eq!(
        key,
        format!("{}/{}/10", record.destination, record.generation)
    );
    assert_eq!(revision, 7);

    let ack = read_json::<PreviousAck>(&path).unwrap().unwrap();
    let receipt = &ack.windows[&key];
    // The old clear and stage checks use the day revision, not the wire sequence.
    let settled = receipt.answered && receipt.revision == revision;
    assert!(!settled);
    let build =
        ottto_core::compiled_build_id().unwrap_or_else(ottto_core::compiled_release_version);
    let owed = receipt.invalid_build.as_deref() != Some(build.as_str())
        && (!receipt.answered || revision > receipt.revision);
    assert!(owed);
    assert!(receipt.frozen.is_empty());
    let withheld = record.clock_unreadable || record.withheld || receipt.withheld;
    assert!(!receipt.reusable(revision, withheld, None));

    // With a fresh hint the old sender rebuilds above the reserved attempt.
    let reserved = read_json::<u64>(&marker).unwrap().unwrap();
    assert_eq!(reserved, 8);
    let last = receipt.wire_revision.unwrap_or(receipt.revision);
    let next = (reserved + 1)
        .max(scope.generation)
        .max(revision)
        .max(last + 1);
    assert_eq!(next, 9);
}

#[test]
fn removed_day_receipt_masks_definitions_and_keeps_pending_loads() {
    let (_, mut state) = enabled();
    let r = &mut state.counts[0];
    r.extra_other_loads = 2;
    let mut key = crate::context_counter::Key::part("tool_call_text");
    key.1 = Some("private_row".into());
    r.window.as_mut().unwrap().reply_item(key, 5);
    assert!(json!(r.window).to_string().contains("private_row"));
    r.window
        .as_mut()
        .unwrap()
        .tool_list([("private_one".into(), 1), ("private_two".into(), 2)]);
    let mut ack = UploadAck::default();
    ack.windows.insert(
        format!("a/{}/10", r.generation),
        Receipt {
            withheld: true,
            answered: true,
            revision: 1,
            ..Default::default()
        },
    );
    assert!(r.inherit_mask(&ack.windows).unwrap());
    assert!(!r.inherit_mask(&ack.windows).unwrap());
    assert_eq!(r.extra_other_loads, 3);
    assert!(!json!(r.window).to_string().contains("private_"));
}

#[test]
fn unrelated_root_answer_does_not_recheck_a_held_repair() {
    let mut e = Example::new(|_| {});
    let (_, mut state) = counted();
    state.counts[0].generation = 10;
    let mut repair = state.counts[0].clone();
    repair.generation = 11;
    repair.from_zero = false;
    repair.start = 20;
    state.counts.push(repair);
    let mut other = state.counts[0].clone();
    other.session = "another".into();
    other.generation = 12;
    state.counts.push(other);
    rewrite_scope(&mut e, SCOPE, &state);
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["invalid","stored"]}));
    let stats = e.run(false);
    assert_eq!(stats.windows["scopes_loaded"], 1);
    assert_eq!(stats.windows["reservations"], 1);
    assert_eq!(e.relay.bodies.len(), 1);
    assert_eq!(e.relay.bodies[0]["units"][1]["generation"], 12);
    assert!(e.index.owed_windows.contains(SCOPE));
}

#[test]
fn partial_root_answer_does_not_release_repair_or_retry_malformed_day() {
    let mut e = Example::new(|_| {});
    let (_, mut state) = counted();
    let root = &mut state.counts[0];
    root.generation = 10;
    let mut repair = root.clone();
    repair.generation = 11;
    repair.from_zero = false;
    repair.start = 20;
    let mut day = rows(5000, 56);
    day.day = 11;
    root.units.insert(11, (1, day));
    state.counts.push(repair);
    rewrite_scope(&mut e, SCOPE, &state);
    e.relay.replies.extend([
        json!({"accepted":true,"results":["stored"]}),
        json!({"accepted":true,"results":[]}),
    ]);
    let stats = e.run(false);
    assert_eq!(stats.windows["scopes_loaded"], 1);
    assert_eq!(e.relay.bodies.len(), 2);
    assert!(e.index.owed_windows.contains(SCOPE));
    let retry = e.run(false);
    assert_eq!(retry.windows["scopes_loaded"], 2);
    assert_eq!(e.relay.bodies[2]["units"][0]["generation"], 10);
    assert_eq!(e.relay.bodies[3]["units"][0]["generation"], 11);
    assert!(!e.index.owed_windows.contains(SCOPE));
}

#[test]
fn released_repair_does_not_repeat_an_unrelated_malformed_post() {
    let mut e = Example::new(|_| {});
    let (_, mut state) = counted();
    state.counts[0].generation = 10;
    let mut repair = state.counts[0].clone();
    repair.generation = 11;
    repair.from_zero = false;
    repair.start = 20;
    state.counts.push(repair);
    let mut other = state.counts[0].clone();
    other.session = "another".into();
    other.generation = 12;
    other.units.insert(10, (1, rows(5000, 56)));
    state.counts.push(other);
    rewrite_scope(&mut e, SCOPE, &state);
    e.relay.replies.extend([
        json!({"accepted":true,"results":["stored"]}),
        json!({"accepted":true,"results":[]}),
    ]);
    let stats = e.run(false);
    assert_eq!(stats.windows["scopes_loaded"], 2);
    assert_eq!(e.relay.bodies.len(), 3);
    assert_eq!(e.relay.bodies[2]["units"][0]["generation"], 11);
    assert!(e.index.owed_windows.contains(SCOPE));
    e.run(false);
    assert_eq!(e.relay.bodies[3]["units"][0]["generation"], 12);
    assert!(!e.index.owed_windows.contains(SCOPE));
}
