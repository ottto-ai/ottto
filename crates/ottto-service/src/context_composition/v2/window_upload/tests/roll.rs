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
fn held_invalid_refused_and_incomplete_revisions_cannot_roll() {
    for reply in [
        json!({"accepted":false}),
        json!({"accepted":true,"results":["invalid"]}),
        json!({"accepted":true,"results":[]}),
        json!({"accepted":true,"results":["unknown"]}),
    ] {
        let mut e = Example::new(|_| {});
        let before = saved_record(&e);
        e.relay.roll = true;
        e.relay.replies.push_back(reply);
        e.run(false);
        assert_eq!(json!(saved_record(&e)), json!(before));
        assert!(e.index.owed_windows.contains(SCOPE));
    }

    let mut e = Example::new(days);
    let before = saved_record(&e);
    e.relay.roll = true;
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["stale","expired","stored"]}));
    let stats = e.run(false);
    assert_eq!(stats.session_writes.stale_before_roll, 0);
    assert_eq!(json!(saved_record(&e)), json!(before));
    e.relay.live = Some(hint("a", 13));
    let stats = e.run(false);
    assert_eq!(stats.session_writes.stale_before_roll, 1);
    assert!(stats.session_days(SOURCE).contains(" stale_before_roll=1 "));
    let after = saved_record(&e);
    assert_eq!(after.continues, Some(before.generation));
    assert!(after.generation > before.generation);
    assert_eq!(after.start, before.through);
    assert!(!after.has_units());
    assert!(e.ack().windows.is_empty());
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
    assert!(!saved_record(&e).has_units());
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
                .owed_shards
                .insert(SCOPE.into(), BTreeSet::from([shard_id(KEY)]));
            fs::remove_file(path.with_extension(format!("s{id:03}.1.zst"))).unwrap();
        }
        e.relay.live.as_mut().unwrap().labels_on_since = None;
        if !partial {
            scope.load_all_shards(&path).unwrap();
        }
        let stats = e.run(false);
        assert_eq!(
            json!(e.ack().windows["a/77/10"]),
            json!(ack.windows["a/77/10"])
        );
        let kept = e.ack();
        let held = &kept.windows["a/77/10"];
        assert!(!held.owed(2, held.invalid_build.as_deref().unwrap()));
        assert!(held.withheld);
        assert_eq!(held.wire_revision, Some(47));
        if !partial {
            assert_eq!(e.index.owed_shards[SCOPE], BTreeSet::from([id]));
            assert!(stats.peak_accounted_bytes >= scope.file_bytes());
        }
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

#[test]
fn previous_shapes_load_rolled_checkpoint_and_pending_ack() {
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
    struct PreviousAck {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        windows: BTreeMap<String, Receipt>,
        #[serde(default)]
        details_enabled: bool,
        #[serde(default)]
        names_enabled: Option<bool>,
        generation: u64,
        state_sha: String,
        posted_at: i64,
        destination: String,
    }
    let mut e = Example::new(|_| {});
    e.relay.roll = true;
    let before = saved_record(&e);
    e.run(false);
    let saved = saved_record(&e);
    let previous: PreviousRecord =
        serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
    assert_eq!((previous.limit, previous.clock_unreadable), (None, false));
    assert_eq!(previous.start, 30);
    assert_eq!(previous.through, 30);
    assert!(previous.units.is_empty());
    assert_eq!(json!(previous.window), json!(before.window));
    let (_, mut state) = counted();
    state.counts[0] = serde_json::from_value(json!(previous)).unwrap();
    e.index
        .begin_counts(None, &mut state, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    request(&mut state, 10);
    let state = save(&mut state, 2, 60);
    assert_eq!(state.counts[0].units[&10].1.head[0], 1);
    assert_eq!(state.counts[0].generation, saved.generation);
    let path = ack_path(&e.dir, SOURCE, SCOPE);
    let mut ack = e.ack();
    ack.id_gate = Some(e.index.gate.binding());
    ack.ids.push((
        file_key(KEY),
        before.generation,
        before.start,
        7,
        before.through,
    ));
    ack.save(&path).unwrap();
    let old = read_json::<PreviousAck>(&path).unwrap().unwrap();
    assert_eq!(json!(old), json!(UploadAck::default()));
    assert!(path.is_file());
}

#[test]
fn session_days_reports_thread_cpu_and_estimated_read_cost() {
    let mut stats = SourceStats::default();
    stats.session_writes.upload_us = 12_599;
    stats.session_writes.counted_bytes = 7_000_000;
    assert!(stats.session_days(SOURCE).contains(
        " upload_cpu_ms=12 counted_bytes=7000000 read_cpu_ms_est=3.500 stale_before_roll=0 "
    ));
}

thread_local! {
    static INTERRUPTION: Cell<Option<bool>> = const { Cell::new(None) };
    static LIMIT: Cell<Option<u64>> = const { Cell::new(None) };
}

pub(in crate::context_composition::v2) fn limit_next_read(bytes: u64) {
    LIMIT.set(Some(bytes));
}

pub(in crate::context_composition::v2) fn read_limit(end: u64) -> u64 {
    LIMIT.take().map_or(end, |limit| end.min(limit))
}

pub(in crate::context_composition::v2) fn interrupt_after_post(switch: bool) {
    INTERRUPTION.set(Some(switch));
}

pub(in crate::context_composition::v2) fn after_post(run: &Run) -> Option<()> {
    match INTERRUPTION.take() {
        Some(false) => return None,
        Some(true) => {
            let _guard =
                credential_change(&run.state_dir, false, false, || Ok(None), ADMISSION_LIMIT)
                    .unwrap();
        }
        None => {}
    }
    Some(())
}

#[test]
fn reservations_belong_to_one_gate_and_one_published_record() {
    let e = Example::new(|_| {});
    let r = saved_record(&e);
    let path = ack_path(&e.dir, SOURCE, SCOPE);
    let mut ack = UploadAck {
        ids: vec![(file_key(KEY), r.generation, r.start, 17, r.through)],
        id_gate: Some(e.index.gate.binding()),
        ..Default::default()
    };
    for change in 0..3 {
        let mut gate = e.index.gate.clone();
        match change {
            0 => gate.era = Some(22),
            1 => gate.epoch += 1,
            _ => gate.current.destination = "elsewhere".into(),
        }
        ack.save(&path).unwrap();
        let mut stats = SourceStats::default();
        assert!(UploadAck::for_pass(&path, &gate, &mut stats)
            .unwrap()
            .ids
            .is_empty());
        assert!(e.ack().ids.is_empty());
        assert!(e.ack().id_gate.is_none());
        let discarded = e.ack();
        assert!(!r.protected(&discarded));
        let mut shorter = r.clone();
        shorter.through -= 1;
        assert!(shorter.protected(&discarded));
        let (mut index, mut state) = enabled();
        state.counts.clear();
        index.gate = gate;
        index
            .begin_counts(
                Some((&ack, KEY)),
                &mut state,
                Mode::Forward,
                0,
                30,
                Some(2),
                1,
                999,
            )
            .unwrap();
        assert_ne!(state.counts[0].generation, r.generation);
    }
    ack.cover("other", std::slice::from_ref(&r));
    assert_eq!(ack.ids.len(), 1);
    let mut next = r.clone();
    next.generation += 1;
    next.start = r.through;
    ack.cover(KEY, std::slice::from_ref(&next));
    assert_eq!(ack.ids.len(), 1);
    next.continues = Some(r.generation);
    ack.cover(KEY, &[next]);
    assert!(ack.ids.is_empty());
    assert!(ack.id_gate.is_none());
}

#[test]
fn inactive_reads_do_not_cover_a_reserved_tail() {
    for mode in [Mode::Forward, Mode::Full, Mode::RestartAtEnd] {
        let (mut index, mut state) = counted();
        let r = &mut state.counts[0];
        r.window = None;
        let mut ack = UploadAck {
            ids: vec![(file_key(KEY), r.generation, r.start, 8, 60)],
            id_gate: Some(index.gate.binding()),
            ..Default::default()
        };
        index
            .begin_counts(Some((&ack, KEY)), &mut state, mode, 30, 60, None, 2, 101)
            .unwrap();
        state.counts.last_mut().unwrap().advance(60);
        assert_eq!(state.counts[0].through, 30);
        ack.cover(KEY, &state.counts);
        assert_eq!(ack.ids.len(), 1);
    }
}

thread_local! {
    pub(in crate::context_composition::v2) static BUDGET: Cell<usize> = const { Cell::new(0) };
}

pub(in crate::context_composition::v2) fn resident_budget(bytes: usize) {
    BUDGET.set(bytes);
}

thread_local! {
    static FAIL_SAVE: Cell<bool> = const { Cell::new(false) };
    static UPLOAD_CLOCK: Cell<Option<u64>> = const { Cell::new(None) };
}

pub(in crate::context_composition::v2) fn fail_next_settlement() {
    FAIL_SAVE.set(true);
}

pub(in crate::context_composition::v2) fn mock_upload_clock(start: Option<u64>) {
    UPLOAD_CLOCK.set(start);
}

pub(in crate::context_composition::v2) fn upload_clock() -> Option<u64> {
    UPLOAD_CLOCK.get()
}

pub(in crate::context_composition::v2) fn before_settlement() -> bool {
    if let Some(time) = upload_clock() {
        UPLOAD_CLOCK.set(Some(time + 7_000));
    }
    !FAIL_SAVE.replace(false)
}
