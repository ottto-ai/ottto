use super::*;
use crate::context_footprint::{context_cycle, ContextSchedule};
use crate::session_attribution::{opaque_hmac_id, SessionAttributionFact, SessionFieldEvidence};
use crate::snapshot_client::decode_activity_hint;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

fn hint(source: Source) -> ActivityHintResponse {
    decode_activity_hint(json!({
        "source":source, "server_time":"2026-01-01T00:00:00Z",
        "record_count_15m":0, "record_count_24h":0,
        "recommended_scan_after":"2026-01-01T00:05:00Z",
        "local_usage_reconciliation_enabled":true, "backfill_window_days":30,
        "session_titles_enabled":true, "workspace_labels_enabled":true,
        "mcp_inventory_harvest_enabled":true, "context_footprint_harvest_enabled":false,
        "session_attribution_enabled":true, "session_attribution_labels_enabled":true,
        "session_attribution_scheduler_labels":true, "entrypoint_inherited_supported":true,
        "session_attribution_hmac_key":URL_SAFE_NO_PAD.encode([7;32]),
        "session_attribution_hmac_key_version":"hmac-sha256:v1",
        "scheduled_task_inventory_contract":SCHEMA,
        "launchd_schedule_contract":"launchd_schedule.v1", "task_epoch":1,
    }))
    .unwrap()
}

/// [regress] An ordinary hint alone wakes the list without moving the context clock.
#[test]
fn quiet_tasks() {
    let dir = crate::test_scratch::private_dir("ottto-quiet-tasks");
    let inputs = FootprintInputs::default();
    let source = Source::ClaudeCode;
    let mut hint = hint(source);
    let observe_at = |hint: &ActivityHintResponse, at| {
        observe(
            &inputs,
            &dir,
            source,
            hint,
            ("machine-a", [1; 32]),
            at,
            || [2; 32],
        )
    };
    let mut schedule = ContextSchedule::default();
    hint.mcp_inventory_harvest_enabled = false;
    assert!(observe_at(&hint, Instant::now()).is_none());
    assert!(!inputs.0.lock().unwrap().1);
    hint.mcp_inventory_harvest_enabled = true;
    let now = Instant::now();
    let old = observe_at(&hint, now).unwrap();
    let key = hint.session_attribution_hmac_key.take();
    let saved = serde_json::to_value(&hint).unwrap();
    assert!(saved.get("task_epoch").is_none());
    assert!(saved.get("launchd_schedule").is_none());
    assert!(inputs.0.lock().unwrap().1);
    assert!(context_cycle(&inputs, &mut schedule, &mut |_| panic!(
        "context harvest"
    )));
    assert!(schedule.due.is_none());
    {
        let mut slots = SLOTS.lock().unwrap();
        let slot = &mut slots.get_mut(&dir).unwrap()[source.slot()];
        assert!(slot.pending.take().unwrap().1.as_slice() == [7; 32]);
        assert!(slot.work.0);
    }
    hint.session_attribution_hmac_key = key;
    observe_at(&hint, now).unwrap();
    assert!(!inputs.0.lock().unwrap().1);
    observe_at(&hint, now + SCAN_CEILING).unwrap();
    assert!(std::mem::take(&mut inputs.0.lock().unwrap().1));
    hint.task_epoch = Some(2);
    observe_at(&hint, now + SCAN_CEILING).unwrap();
    assert!(std::mem::take(&mut inputs.0.lock().unwrap().1));
    assert!(!old.active(&SLOTS.lock().unwrap()[&dir][source.slot()]));
    hint.local_usage_reconciliation_enabled = false;
    assert!(observe_at(&hint, now + SCAN_CEILING).is_none());
    assert!(SLOTS.lock().unwrap()[&dir][source.slot()].pending.is_none());
    hint.local_usage_reconciliation_enabled = true;
    hint.task_epoch = None;
    assert!(observe_at(&hint, Instant::now()).is_none());
    assert!(!inputs.0.lock().unwrap().1);
    std::fs::remove_dir_all(dir).unwrap();
}

fn item(id: &str) -> SnapshotItem {
    let fact = |field: &str, value: &str| SessionAttributionFact {
        field: field.into(),
        value: value.into(),
        display_label: None,
        display_label_source: None,
        evidence: SessionFieldEvidence {
            kind: "live_process".into(),
            strength: "direct".into(),
            observed_at: "2026-01-01T00:00:00Z".into(),
            source_version: "example".into(),
            evidence_ref: field.into(),
        },
    };
    SnapshotItem {
        attribution_facts: vec![
            fact("origin_kind", "external_scheduler"),
            fact("scheduler_kind", "launchd"),
            fact("schedule_definition_id", id),
        ],
        ..Default::default()
    }
}

/// [regress] Pending list and timer cancellation
#[test]
fn context_scan_off_blocks_both_uploads() {
    let dir = crate::test_scratch::private_dir("ottto-task-consent");
    let inputs = FootprintInputs::default();
    let source = Source::ClaudeCode;
    let mut hint = hint(source);
    let start = |h: &ActivityHintResponse| {
        observe(
            &inputs,
            &dir,
            source,
            h,
            ("machine-a", [1; 32]),
            Instant::now(),
            || [2; 32],
        )
    };
    let grant = start(&hint).unwrap();
    assert!(std::mem::take(&mut inputs.0.lock().unwrap().1));
    let rows = [item("one")];
    offer_when_ready(&grant, &inputs, &dir, &rows);
    {
        let slots = SLOTS.lock().unwrap();
        let slot = &slots[&dir][source.slot()];
        assert!(slot.pending.is_some() && slot.work.0 && slot.work.1.contains("one"));
    }
    hint.mcp_inventory_harvest_enabled = false;
    assert!(start(&hint).is_none());
    grant.clone().offer(&inputs, &dir, &rows);
    {
        let slots = SLOTS.lock().unwrap();
        let slot = &slots[&dir][source.slot()];
        assert!(!grant.active(slot));
        assert!(slot.pending.is_none() && !slot.work.0 && slot.work.1.is_empty());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// [regress] A triple must be unambiguous on one item, even across pages.
#[test]
fn matched_timer_evidence() {
    let id = opaque_hmac_id(&[7; 32], "external_schedule_definition", "example.timer").unwrap();
    let mut first = item(&id);
    assert_eq!(matched_id(Source::Pi, &first), Some(id.as_str()));
    let mut second = SnapshotItem {
        attribution_facts: first.attribution_facts.split_off(2),
        ..Default::default()
    };
    assert!(matched_id(Source::Pi, &first).is_none());
    assert!(matched_id(Source::Pi, &second).is_none());
    first
        .attribution_facts
        .append(&mut second.attribution_facts);
    let mut conflict = first.attribution_facts[1].clone();
    conflict.value = "cron".into();
    first.attribution_facts.push(conflict);
    assert!(matched_id(Source::Pi, &first).is_none());
    first.attribution_facts.pop();
    first.origin.get_or_insert_default().entrypoint_inherited = Some(true);
    assert!(matched_id(Source::ClaudeCode, &first).is_none());
    first.origin = None;
    for fact in &mut first.attribution_facts {
        fact.evidence.kind = "scheduler_inventory".into();
        fact.evidence.strength = "corroborated".into();
    }
    assert!(matched_id(Source::Pi, &first).is_none());
    assert_eq!(matched_id(Source::Codex, &first), Some(id.as_str()));
    first.attribution_facts[0].evidence.observed_at.clear();
    assert!(matched_id(Source::Codex, &first).is_none());
}

/// [regress] A pause cancels in-flight and queued matches, including a rapid resume.
#[test]
fn matched_timer_source_pause() {
    let dir = crate::test_scratch::private_dir("ottto-task-pause");
    let inputs = FootprintInputs::default();
    for source in [Source::Pi, Source::Codex] {
        let mut hint = hint(source);
        let start = |h: &ActivityHintResponse| {
            observe(
                &inputs,
                &dir,
                source,
                h,
                ("machine-a", [1; 32]),
                Instant::now(),
                || [2; 32],
            )
        };
        let old = start(&hint).unwrap();
        assert!(!inputs.0.lock().unwrap().1);
        let rows = [item("one"), item("one")];
        offer_when_ready(&old, &inputs, &dir, &rows);
        assert_eq!(SLOTS.lock().unwrap()[&dir][source.slot()].work.1.len(), 1);
        stop(&dir, Some(source));
        inputs.0.lock().unwrap().1 = false;
        let new = start(&hint).unwrap();
        old.offer(&inputs, &dir, &rows);
        assert!(!inputs.0.lock().unwrap().1);
        assert!(SLOTS.lock().unwrap()[&dir][source.slot()].pending.is_none());
        hint.workspace_labels_explicit = None;
        assert!(start(&hint).is_none());
        assert!(!new.active(&SLOTS.lock().unwrap()[&dir][source.slot()]));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// [behaviour] Settings travel in whole observations, never an empty replacement.
#[test]
fn matched_timer_envelope() {
    let dir = crate::test_scratch::private_dir("ottto-task-envelope");
    let source = Source::Pi;
    let grant = observe(
        &FootprintInputs::default(),
        &dir,
        source,
        &hint(source),
        ("machine-a", [1; 32]),
        Instant::now(),
        || [2; 32],
    )
    .unwrap();
    let observation = |label, repeats| {
        json!({
            "schedule_definition_id":opaque_hmac_id(&[7;32],"external_schedule_definition",label).unwrap(),
            "seen_at":"2026-01-01T00:00:00Z",
            "schedule":{"kind":"launchd","interval_seconds":30,"calendar":vec!["* * * * *";repeats]}
        })
    };
    let rows = [
        observation("example.timer", 45000),
        observation("other.timer", 45000),
    ];
    let sent = std::cell::Cell::new(0);
    let send = |bytes: &[u8]| {
        let body: Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(body["source"], source.api_slug());
        assert_eq!(body["schema"], "launchd_schedule.v1");
        assert_eq!(body["task_epoch"], 1);
        assert_eq!(body["observations"].as_array().unwrap().len(), 1);
        assert!(bytes.len() <= BODY_BUDGET_BYTES);
        assert_eq!(body["observations"][0], rows[sent.get()]);
        sent.set(sent.get() + 1);
        Ok("uploaded")
    };
    send_timers(&grant.0, &[], &send).unwrap();
    assert_eq!(sent.get(), 0);
    send_timers(&grant.0, &rows, &send).unwrap();
    assert_eq!(sent.get(), 2);
    std::fs::remove_dir_all(dir).unwrap();
}

fn offer_when_ready(grant: &Grant, inputs: &FootprintInputs, dir: &Path, rows: &[SnapshotItem]) {
    let end = Instant::now() + std::time::Duration::from_secs(2);
    while !inputs.0.lock().unwrap().1 {
        assert!(Instant::now() < end);
        grant.clone().offer(inputs, dir, rows);
        std::thread::yield_now();
    }
}

/// [oracle] Compare the same staged page before partial settlement and again
/// on retry. Give both routes the identical matched attribution facts.
pub(crate) fn assert_usage_unchanged(
    index: &crate::snapshots::ScanIndex,
    page: &crate::snapshots::SourceScanResult,
    session: &str,
) {
    use crate::snapshots::sampled_scan::transition_fixture::{
        money_oracle, observe_consumed, Mode,
    };
    let source = Source::Codex;
    let id = opaque_hmac_id(&[7; 32], "external_schedule_definition", "example.timer").unwrap();
    let mut page = page.clone();
    let matched = page
        .snapshots
        .iter_mut()
        .find(|row| row.source_session_id == session)
        .unwrap();
    assert!(matched.input_tokens > 0);
    matched.attribution_facts = item(&id).attribution_facts;
    matched.snapshot_fingerprint = crate::snapshots::snapshot_fingerprint(source, matched);
    let inputs = FootprintInputs::default();
    let dir = crate::test_scratch::private_dir("ottto-timer-usage");
    let route = |enabled: bool| {
        let mut hint = hint(source);
        hint.launchd_schedule = enabled;
        let grant = observe(
            &inputs,
            &dir,
            source,
            &hint,
            ("synthetic-machine", [1; 32]),
            Instant::now(),
            || [2; 32],
        );
        assert_eq!(grant.is_some(), enabled);
        let (result, bytes) = observe_consumed(|| {
            if let Some(grant) = grant {
                offer_when_ready(&grant, &inputs, &dir, &page.snapshots);
            }
            crate::snapshot_sync::codex_transition_acked_route(index, &page, Mode::Ram)
        });
        assert_eq!(bytes, 0);
        assert_eq!(inputs.0.lock().unwrap().1, enabled);
        result
    };
    let off = route(false);
    let on = route(true);
    assert_eq!(
        SLOTS.lock().unwrap()[&dir][source.slot()].work.1,
        BTreeSet::from([id])
    );
    assert_eq!(off.batches, on.batches);
    money_oracle::assert_equivalent(&off, &on);
    stop(&dir, None);
    std::fs::remove_dir_all(dir).unwrap();
}
