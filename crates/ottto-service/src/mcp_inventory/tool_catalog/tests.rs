//! The catalog's authority, read-once cursor, settlement and wire.

use super::*;
use crate::snapshot_client::decode_activity_hint;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Instant;

const CONSENT_SINCE: &str = "2026-12-09T00:00:00Z";

fn hint(epoch: u64, harvest: bool, labels: bool) -> ActivityHintResponse {
    decode_activity_hint(json!({
        "source": "claude_code", "server_time": CONSENT_SINCE,
        "record_count_15m": 0, "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
        "recommended_scan_after": CONSENT_SINCE,
        "session_titles_enabled": labels, "workspace_labels_enabled": labels,
        "mcp_inventory_harvest_enabled": harvest,
        "mcp_tool_catalog_contract": CONTRACT,
        "mcp_tool_catalog_epoch": epoch,
        "mcp_tool_catalog_consent_since": CONSENT_SINCE,
    }))
    .unwrap()
}

fn device() -> LocalDeviceBinding {
    LocalDeviceBinding {
        device_id: "device-1".to_owned(),
        machine_id: Some("machine-1".to_owned()),
        sources: vec!["claude_code".to_owned()],
    }
}

/// One support folder, one transcript root and a scripted receiver. Hint
/// issue times only move forward; `now` follows the newest transcript, so
/// each tick's window ends just past it and later files fall in the next.
struct Harness {
    dir: crate::test_scratch::ScratchDir,
    device: LocalDeviceBinding,
    hint: RefCell<ActivityHintResponse>,
    /// The send-time hint, when it differs from the tick's.
    send_hint: RefCell<Option<ActivityHintResponse>>,
    issued: Cell<SystemTime>,
    last_birth: Cell<i128>,
    bodies: RefCell<Vec<Value>>,
    /// The next POST's answer: `None` fails it; a status answers each list
    /// with it (`"rejected:<reason>"` for a rejection).
    answer: RefCell<Option<String>>,
    /// The authority a pass read before a later stop (stale credentials).
    stale_authority: Cell<Option<u64>>,
    /// Runs inside each POST.
    post_hook: RefCell<Option<Box<dyn Fn()>>>,
}

const IDENTITY: &str = "device-1|machine-1|https://api.test";

impl Harness {
    fn new(name: &str) -> Self {
        let dir = crate::test_scratch::ScratchDir::new(name);
        std::fs::create_dir_all(dir.join("projects/repo")).unwrap();
        Self {
            dir,
            device: device(),
            hint: RefCell::new(hint(1, true, true)),
            send_hint: RefCell::new(None),
            issued: Cell::new(SystemTime::now() + Duration::from_secs(86_400)),
            last_birth: Cell::new(0),
            bodies: RefCell::new(Vec::new()),
            answer: RefCell::new(Some("stored".to_owned())),
            stale_authority: Cell::new(None),
            post_hook: RefCell::new(None),
        }
    }

    fn support(&self) -> PathBuf {
        self.dir.join("support")
    }

    fn next_issued(&self) -> SystemTime {
        let at = self.issued.get() + Duration::from_secs(1);
        self.issued.set(at);
        at
    }

    fn tick_at(&self, now: SystemTime) -> Outcome {
        let support = self.support();
        let seen = Seen {
            support_dir: &support,
            source: SnapshotSource::ClaudeCode,
            device: &self.device,
            identity: IDENTITY,
            authority: self
                .stale_authority
                .get()
                .unwrap_or_else(|| authority(&support)),
        };
        let root = self.dir.join("projects");
        let roots = move || -> Result<Vec<PathBuf>> { Ok(vec![root.clone()]) };
        let fetch_hint = || -> Result<(ActivityHintResponse, SystemTime)> {
            let hint = self.send_hint.borrow().clone();
            Ok((
                hint.unwrap_or_else(|| self.hint.borrow().clone()),
                self.next_issued(),
            ))
        };
        let post = |body: &[u8]| -> Result<Option<Value>> {
            let body: Value = serde_json::from_slice(body).unwrap();
            let answer = self.answer.borrow().clone();
            let lists = body["lists"].as_array().unwrap().clone();
            self.bodies.borrow_mut().push(body);
            if let Some(hook) = self.post_hook.borrow().as_ref() {
                hook();
            }
            let Some(answer) = answer else {
                anyhow::bail!("network down");
            };
            let (status, reason) = match answer.split_once(':') {
                Some((status, reason)) => (status.to_owned(), json!(reason)),
                None => (answer, Value::Null),
            };
            Ok(Some(json!({"results": lists.iter().map(|list| json!({
                "list_hash": list["list_hash"], "status": status, "reason": reason,
            })).collect::<Vec<_>>()})))
        };
        let roster =
            crate::snapshot_roots::confirmed::Scope::capture(&support, &support, seen.source)
                .unwrap();
        let io = Io {
            current: &|| roster.current(),
            roots: &roots,
            fetch_hint: &fetch_hint,
            post: &post,
        };
        let hint = self.hint.borrow().clone();
        tick(&seen, &io, &hint, self.next_issued(), now)
    }

    /// The tick that first sees the gate on: consent starts two hours ago.
    fn open(&self) -> Outcome {
        self.tick_at(SystemTime::now() - Duration::from_secs(2 * 3600))
    }

    /// A tick whose window ends just past the newest transcript.
    fn tick(&self) -> Outcome {
        let end = self.last_birth.get() + 1_000_000;
        let now = UNIX_EPOCH + Duration::from_nanos(u64::try_from(end).unwrap()) + SETTLE;
        self.tick_at(now)
    }

    /// A new daemon run: this process's consent and pending lists are gone.
    fn restart(&self) {
        OWNERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&owner_key(&self.support(), SnapshotSource::ClaudeCode));
    }

    fn record(&self) -> Option<Record> {
        load(&record_path(&self.support(), SnapshotSource::ClaudeCode))
    }

    fn posted_lists(&self) -> Vec<Value> {
        self.bodies
            .borrow()
            .iter()
            .flat_map(|body| body["lists"].as_array().unwrap().clone())
            .collect()
    }

    /// One closed Claude opening deferring `names`. False where the
    /// platform reports no file birth (the test then checks nothing).
    fn transcript(&self, name: &str, names: &[&str]) -> bool {
        std::thread::sleep(Duration::from_millis(20));
        let path = self.dir.join(format!("projects/repo/{name}.jsonl"));
        let stamp = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
        let lines = [
            json!({"type": "attachment", "attachment": {"type": "deferred_tools_delta",
                "addedNames": names}}),
            json!({"type": "user", "message": {"role": "user", "content": "hi"}}),
            json!({"type": "assistant", "requestId": "r1", "message": {"id": "m1",
                "role": "assistant", "model": "claude-fable-5-1",
                "usage": {"input_tokens": 1, "output_tokens": 1}, "content": []}}),
        ];
        let body: String = lines
            .into_iter()
            .map(|mut line| {
                line["sessionId"] = json!(name);
                line["timestamp"] = json!(stamp);
                line.to_string() + "\n"
            })
            .collect();
        std::fs::write(&path, body).unwrap();
        let born = std::fs::metadata(&path)
            .ok()
            .and_then(|metadata| crate::snapshots::file_birth_nanos(&metadata));
        match born {
            Some(born) => {
                self.last_birth.set(born);
                true
            }
            None => {
                eprintln!("no file birth on this platform; catalog tick not exercised");
                false
            }
        }
    }
}

/// The receiver's published hash vectors and its UTF-16 `deferred_chars`.
#[test]
fn list_hash_matches_the_receivers_vectors() {
    let names = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        list_hash(
            "github",
            &names(&["mcp__github__create_issue", "mcp__github__list_prs"])
        ),
        "9bc25c85c31de70c645dfd128f98c87cf157e7b899953ca23b4fb5058688c6d0"
    );
    assert_eq!(
        list_hash("srv", &names(&["mcp__srv__été", "mcp__srv__😀x"])),
        "d1bf9607cebf927a49bd9e0cd49dea5736f610f1f9a83d63d521cccf976e1e01"
    );
    let units = |names: &[&str]| -> u64 {
        names
            .iter()
            .map(|n| crate::codex_prelude_footprint::char_count(n))
            .sum()
    };
    assert_eq!(
        units(&["mcp__github__create_issue", "mcp__github__list_prs"]),
        46
    );
    assert_eq!(units(&["mcp__srv__été", "mcp__srv__😀x"]), 26);
}

/// [regress] The body is exactly the receiver's accepted shape; the first
/// sighting rounds up to the second.
#[test]
fn wire_body_matches_the_receivers_shape() {
    let pending = Pending {
        list: CatalogList {
            server_name: "github".to_owned(),
            tool_names: vec![
                "mcp__github__create_issue".to_owned(),
                "mcp__github__list_prs".to_owned(),
            ],
            deferred_chars: 46,
        },
        first_seen_nanos: 1_765_274_400_000_000_001,
        too_large: false,
    };
    let hash = list_hash(&pending.list.server_name, &pending.list.tool_names);
    let body: Value =
        serde_json::from_slice(&body(&[list_json(&hash, &pending).unwrap()]).unwrap()).unwrap();
    let mut keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["agent_source", "client_version", "contract", "lists"]
    );
    assert_eq!(body["contract"], "mcp_tool_catalog.v1");
    assert_eq!(body["agent_source"], "claude-code");
    assert_eq!(
        body["lists"],
        json!([{"server_name": "github", "list_hash": hash,
            "tool_names": ["mcp__github__create_issue", "mcp__github__list_prs"],
            "deferred_count": 2, "deferred_chars": 46,
            "first_seen_at": "2025-12-09T10:00:01Z"}])
    );
    assert_eq!(
        first_seen_at(1_765_274_400_000_000_000).as_deref(),
        Some("2025-12-09T10:00:00Z")
    );
}

/// [regress] Send once: the first tick only opens consent, the next reads
/// the new opening and sends its lists; a later opening with the same
/// lists sends nothing, and no tick reads a file twice.
#[test]
fn each_list_is_sent_once_and_each_opening_read_once() {
    let h = Harness::new("catalog-send-once");
    let opened = h.open();
    assert_eq!(opened.status, "done");
    assert_eq!(opened.files, 0);
    let record = h.record().expect("record");
    assert!(record.sent.is_empty());
    if !h.transcript(
        "s1",
        &["mcp__github__list_prs", "mcp__github__create_issue"],
    ) {
        return;
    }
    let first = h.tick();
    assert_eq!((first.files, first.new_lists, first.stored), (1, 1, 1));
    assert_eq!(h.posted_lists().len(), 1);
    assert_eq!(h.record().unwrap().sent.len(), 1);
    assert!(h.transcript(
        "s2",
        &["mcp__github__create_issue", "mcp__github__list_prs"]
    ));
    let second = h.tick();
    assert_eq!((second.files, second.already_sent, second.posts), (1, 1, 0));
    let third = h.tick();
    assert_eq!((third.files, third.posts), (0, 0), "nothing is read again");
    assert_eq!(h.posted_lists().len(), 1);
}

/// [regress] A failed POST keeps the list in memory: the next tick sends
/// it without reading any transcript again. A final refusal settles the
/// list like an acceptance: it is never sent again.
#[test]
fn a_failed_send_retries_from_memory_without_rereading() {
    let h = Harness::new("catalog-retry-memory");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    *h.answer.borrow_mut() = None;
    let failed = h.tick();
    assert_eq!(
        (failed.files, failed.post_failed, failed.pending),
        (1, 1, 1)
    );
    *h.answer.borrow_mut() = Some("later".to_owned());
    let kept = h.tick();
    assert_eq!((kept.files, kept.kept, kept.pending), (0, 1, 1));
    *h.answer.borrow_mut() = Some("duplicate".to_owned());
    let settled = h.tick();
    assert_eq!(
        (settled.files, settled.duplicate, settled.pending),
        (0, 1, 0)
    );
    assert_eq!(h.record().unwrap().sent.len(), 1);
    assert!(h.transcript("s2", &["mcp__docs__other"]));
    *h.answer.borrow_mut() = Some("rejected:bad_name".to_owned());
    let refused = h.tick();
    assert_eq!((refused.rejected_final, refused.pending), (1, 0));
    let record = h.record().unwrap();
    assert_eq!(
        (record.sent.len(), record.refused.len()),
        (1, 1),
        "a final refusal settles"
    );
    *h.answer.borrow_mut() = Some("stored".to_owned());
    assert!(h.transcript("s3", &["mcp__docs__other"]));
    let again = h.tick();
    assert_eq!((again.files, again.already_sent, again.posts), (1, 1, 0));
}

/// [regress] A refusal reporting the gate closed ends consent and deletes
/// the record; one reporting this Mac's source off ends consent and keeps
/// it. Either way nothing pending is sent again.
#[test]
fn a_gate_refusal_ends_consent() {
    let h = Harness::new("catalog-gate-refusal");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    assert_eq!(h.tick().stored, 1);
    assert!(h.transcript("s2", &["mcp__docs__other"]));
    *h.answer.borrow_mut() = Some("rejected:harvest_off".to_owned());
    let closed = h.tick();
    assert_eq!((closed.gate_refused, closed.pending), (1, 0));
    assert!(h.record().is_none());
    *h.answer.borrow_mut() = Some("stored".to_owned());
    // On again at the real clock: only later sessions are read.
    h.tick_at(SystemTime::now());
    assert!(h.transcript("s3", &["mcp__docs__third"]));
    *h.answer.borrow_mut() = Some("rejected:source_disabled".to_owned());
    let off = h.tick();
    assert_eq!((off.gate_refused, off.pending), (1, 0));
    assert!(h.record().is_some(), "a source stop keeps the record");
    let posts = h.bodies.borrow().len();
    *h.answer.borrow_mut() = Some("stored".to_owned());
    assert_eq!(h.tick().files, 0, "consent starts again from now");
    assert_eq!(h.bodies.borrow().len(), posts);
}

/// [regress] Consent lives for one daemon run: after a restart, sessions
/// started before the new run's first On are never read, so an Off the
/// last run saw cannot be lost on disk. The sent hashes carry over.
#[test]
fn consent_does_not_survive_a_restart() {
    let h = Harness::new("catalog-restart");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    assert_eq!(h.tick().stored, 1);
    assert!(h.transcript("s2", &["mcp__docs__other"]));
    h.restart();
    let fresh = h.tick();
    assert_eq!((fresh.status, fresh.files, fresh.posts), ("done", 0, 0));
    assert_eq!(h.record().unwrap().sent.len(), 1);
}

/// [regress] A send-time hint naming another epoch ends the old epoch's
/// work before any POST; the next tick arms the new epoch.
#[test]
fn a_new_epoch_at_send_time_fences_the_old_work() {
    let h = Harness::new("catalog-epoch-fence");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    *h.send_hint.borrow_mut() = Some(hint(2, true, true));
    let fenced = h.tick();
    assert_eq!(
        (fenced.status, fenced.files, fenced.posts, fenced.pending),
        ("stopped", 1, 0, 0)
    );
    *h.send_hint.borrow_mut() = None;
    *h.hint.borrow_mut() = hint(2, true, true);
    let armed = h.tick();
    assert_eq!((armed.files, armed.stored), (1, 1));
    assert_eq!(h.record().unwrap().epoch, 2);
}

/// [regress] Harvesting or labels off: no read, no send, and the record
/// (consent and sent hashes) is gone; turning it on again starts fresh.
#[test]
fn gate_off_sends_nothing_and_deletes_the_record() {
    let h = Harness::new("catalog-gate-off");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    assert_eq!(h.tick().stored, 1);
    assert!(h.transcript("s2", &["mcp__docs__other"]));
    let mut off = hint(1, true, true);
    off.context_footprint_harvest_enabled = false;
    *h.send_hint.borrow_mut() = Some(off);
    let rechecked = h.tick();
    assert_eq!((rechecked.status, rechecked.posts), ("stopped", 0));
    *h.send_hint.borrow_mut() = None;
    *h.hint.borrow_mut() = hint(1, false, true);
    let off = h.tick();
    assert_eq!((off.status, off.files, off.posts), ("no_permit", 0, 0));
    assert!(h.record().is_none());
    *h.hint.borrow_mut() = hint(1, true, false);
    assert_eq!(h.tick().status, "no_permit");
    *h.hint.borrow_mut() = hint(1, true, true);
    let back = h.tick();
    assert_eq!(back.files, 0, "consent is forward only");
    let record = h.record().unwrap();
    assert!(record.sent.is_empty());
    assert_eq!(h.posted_lists().len(), 1);
}

/// [regress] A pause keeps the sent hashes and ends consent; forgetting
/// this Mac deletes them.
#[test]
fn local_stop_keeps_sent_hashes_and_forget_clears_them() {
    let h = Harness::new("catalog-stop-forget");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    assert_eq!(h.tick().stored, 1);
    assert!(h.transcript("s2", &["mcp__docs__other"]));
    crate::snapshot_sync::with_source_erasure_turn(|| {
        stop_locked(&h.support(), SnapshotSource::ClaudeCode)
    });
    assert_eq!(h.record().unwrap().sent.len(), 1);
    let resumed = h.tick();
    assert_eq!(
        (resumed.files, resumed.posts),
        (0, 0),
        "a session started under the old consent is not read"
    );
    assert_eq!(h.record().unwrap().sent.len(), 1);
    stop(&h.support(), true).unwrap();
    assert!(
        h.record().is_none(),
        "forget this Mac deletes the sent hashes"
    );
    h.tick();
    assert!(h.record().unwrap().sent.is_empty());
}

/// [regress] An epoch change clears the sent hashes and reads every
/// retained opening once more, then never again.
#[test]
fn epoch_change_resends_with_one_full_pass() {
    let h = Harness::new("catalog-epoch");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    assert_eq!(h.tick().stored, 1);
    *h.hint.borrow_mut() = hint(2, true, true);
    let resend = h.tick();
    assert_eq!((resend.files, resend.stored), (1, 1));
    assert_eq!(h.record().unwrap().epoch, 2);
    let after = h.tick();
    assert_eq!((after.files, after.posts), (0, 0));
    assert_eq!(h.posted_lists().len(), 2);
}

/// [regress] A hint whose fetch began before the last applied one, or
/// before a local stop, grants nothing.
#[test]
fn stale_hint_grants_no_permit() {
    let h = Harness::new("catalog-stale");
    let (support, device) = (h.support(), device());
    let seen = Seen {
        support_dir: &support,
        source: SnapshotSource::ClaudeCode,
        device: &device,
        identity: IDENTITY,
        authority: authority(&support),
    };
    let now = SystemTime::now();
    let on = hint(1, true, true);
    assert!(observe(&seen, &on, now, now, Mode::Establish).is_some());
    observe_hint(
        &support,
        SnapshotSource::ClaudeCode,
        &device,
        &hint(1, false, true),
        now,
    );
    // Nothing was accepted, so the closed gate has no hashes to delete.
    let held = h.record();
    assert!(held.as_ref().is_none_or(|record| record.sent.is_empty()));
    let earlier = now - Duration::from_secs(1);
    assert!(observe(&seen, &on, earlier, now, Mode::Establish).is_none());
    assert_eq!(h.record(), held, "the older On does not reopen");
    stop(&support, false).unwrap();
    let seen = Seen {
        authority: authority(&support),
        ..seen
    };
    assert!(observe(&seen, &on, now, now, Mode::Establish).is_none());
    let later = SystemTime::now() + Duration::from_secs(1);
    assert!(observe(&seen, &on, later, later, Mode::Establish).is_some());
}

/// [regress] A closed hint ends consent and drops pending names whatever
/// its age: an On fetched after it but applied first does not shield it.
#[test]
fn a_delayed_off_ends_consent_whatever_its_age() {
    let h = Harness::new("catalog-delayed-off");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    *h.answer.borrow_mut() = None;
    assert_eq!(h.tick().pending, 1);
    let (support, device) = (h.support(), device());
    let off_fetched = h.next_issued();
    let on_fetched = h.next_issued();
    let claude = SnapshotSource::ClaudeCode;
    observe_hint(&support, claude, &device, &hint(1, true, true), on_fetched);
    observe_hint(
        &support,
        claude,
        &device,
        &hint(1, false, true),
        off_fetched,
    );
    let held = with_owner(&owner_key(&support, claude), |owner| {
        (owner.consent.is_some(), owner.pending.len())
    });
    assert_eq!(held, (false, 0));
    *h.answer.borrow_mut() = Some("stored".to_owned());
    assert_eq!(h.tick().posts, 0, "nothing pending survives the Off");
}

/// [regress] A pass that read its credentials before a logout (or account
/// change) gets no permit from any hint it fetches afterwards.
#[test]
fn a_pass_with_credentials_older_than_a_stop_gets_no_permit() {
    let h = Harness::new("catalog-stale-credentials");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    let before = authority(&h.support());
    stop(&h.support(), false).unwrap();
    h.stale_authority.set(Some(before));
    let stale = h.tick();
    assert_eq!(
        (stale.status, stale.files, stale.posts),
        ("no_permit", 0, 0)
    );
    h.stale_authority.set(None);
    assert_eq!(h.tick().status, "done");
}

/// Waits until a stop has begun (it bumps the authority before it waits).
fn wait_for_stop(support: &Path, before: u64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while authority(support) == before {
        assert!(Instant::now() < deadline, "the stop never began");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Runs `stop` on another thread once the POST is in flight; the POST
/// ends only after the stop has begun. Returns when the stop returned and
/// when the POST ended.
fn stop_during_post(
    h: &Harness,
    stop: impl FnOnce() + Send + 'static,
) -> (Outcome, Instant, Instant) {
    let (entered, on_enter) = mpsc::channel();
    let stopper = std::thread::spawn(move || {
        on_enter.recv().unwrap();
        stop();
        Instant::now()
    });
    let support = h.support();
    let before = authority(&support);
    let left: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));
    let left_in_hook = Rc::clone(&left);
    *h.post_hook.borrow_mut() = Some(Box::new(move || {
        entered.send(()).unwrap();
        wait_for_stop(&support, before);
        std::thread::sleep(Duration::from_millis(50));
        left_in_hook.set(Some(Instant::now()));
    }));
    let sent = h.tick();
    *h.post_hook.borrow_mut() = None;
    let stopped_at = stopper.join().unwrap();
    (sent, stopped_at, left.get().unwrap())
}

/// [regress] A local stop that lands while a POST is in flight returns only
/// after that POST's answer: no POST starts after a stop returns, and the
/// answer settles nothing.
#[test]
fn a_local_stop_waits_out_the_post_in_flight() {
    let h = Harness::new("catalog-stop-in-flight");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    let support = h.support();
    let (sent, stopped_at, left) = stop_during_post(&h, move || {
        stop(&support, false).unwrap();
    });
    assert!(stopped_at >= left, "the stop waited for the POST");
    assert_eq!((sent.posts, sent.stored, sent.pending), (1, 0, 0));
}

/// [regress] A hint observer that finds the local switch off stops the
/// catalog like any local stop: it returns only after the POST in flight.
#[test]
fn a_local_switch_found_off_waits_out_the_post_in_flight() {
    let h = Harness::new("catalog-switch-off-in-flight");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    let support = h.support();
    let (sent, stopped_at, left) = stop_during_post(&h, move || {
        std::fs::write(support.join("mcp_inventory").join("disabled"), b"").unwrap();
        let later = SystemTime::now() + Duration::from_secs(10 * 86_400);
        observe_hint(
            &support,
            SnapshotSource::ClaudeCode,
            &device(),
            &hint(1, true, true),
            later,
        );
    });
    assert!(stopped_at >= left, "the observer waited for the POST");
    assert_eq!((sent.posts, sent.stored, sent.pending), (1, 0, 0));
}

/// [regress] While logout, forget or an account change replaces the
/// credentials no pass gets a permit, and a pass that read its credentials
/// mid-change gets none afterwards either.
#[test]
fn no_permit_while_credentials_change() {
    let h = Harness::new("catalog-credential-change");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    begin_credential_change(&h.support(), false).unwrap();
    let mid = h.tick();
    assert_eq!((mid.status, mid.files, mid.posts), ("no_permit", 0, 0));
    let read_mid_change = authority(&h.support());
    end_credential_change(&h.support(), false).unwrap();
    h.stale_authority.set(Some(read_mid_change));
    let stale = h.tick();
    assert_eq!((stale.status, stale.posts), ("no_permit", 0));
    h.stale_authority.set(None);
    assert_eq!(h.tick().status, "done");
}

/// [regress] A change that starts after a pass's permit was confirmed is
/// caught by the re-check under the dispatch lock: no POST.
#[test]
fn a_credential_change_before_the_post_stops_it() {
    let h = Harness::new("catalog-change-before-post");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    let support = h.support();
    BEFORE_DISPATCH.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            begin_credential_change(&support, false).unwrap();
        }));
    });
    let sent = h.tick();
    BEFORE_DISPATCH.with(|hook| *hook.borrow_mut() = None);
    assert_eq!((sent.status, sent.posts, sent.pending), ("stopped", 0, 0));
    end_credential_change(&h.support(), false).unwrap();
}

/// [regress] A final refusal is never offered again after the gate goes off
/// and on; forgetting this Mac clears it.
#[test]
fn a_final_refusal_survives_a_gate_cycle_and_forget_clears_it() {
    let h = Harness::new("catalog-refusal-lifetime");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    *h.answer.borrow_mut() = Some("rejected:bad_name".to_owned());
    assert_eq!(h.tick().rejected_final, 1);
    *h.hint.borrow_mut() = hint(1, false, true);
    assert_eq!(h.tick().status, "no_permit");
    let record = h.record().expect("the refusal is kept");
    assert_eq!((record.sent.len(), record.refused.len()), (0, 1));
    *h.hint.borrow_mut() = hint(1, true, true);
    *h.answer.borrow_mut() = Some("stored".to_owned());
    h.tick_at(SystemTime::now());
    assert!(h.transcript("s2", &["mcp__docs__fetch"]));
    let again = h.tick();
    assert_eq!((again.files, again.already_sent, again.posts), (1, 1, 0));
    stop(&h.support(), true).unwrap();
    assert!(h.record().is_none(), "forget clears the refusals");
}

/// [regress] Once a hint names a newer epoch, a hint naming the older one
/// never reopens work; the tick with the newer epoch arms its pass.
#[test]
fn an_older_epoch_never_reopens_work() {
    let h = Harness::new("catalog-epoch-latch");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    observe_hint(
        &h.support(),
        SnapshotSource::ClaudeCode,
        &device(),
        &hint(2, true, true),
        h.next_issued(),
    );
    let old = h.tick();
    assert_eq!((old.status, old.files, old.posts), ("no_permit", 0, 0));
    *h.hint.borrow_mut() = hint(2, true, true);
    let armed = h.tick();
    assert_eq!((armed.files, armed.stored), (1, 1));
}

/// A transcript listed twice (hard link, overlapping roots) is read once.
#[cfg(unix)]
#[test]
fn a_hard_linked_transcript_is_read_once() {
    let h = Harness::new("catalog-hard-link");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    std::fs::hard_link(
        h.dir.join("projects/repo/s1.jsonl"),
        h.dir.join("projects/repo/alias.jsonl"),
    )
    .unwrap();
    let read = h.tick();
    assert_eq!((read.files, read.stored), (1, 1));
}

/// [regress] The epoch latch is per destination: a receiver with a lower
/// epoch than another one seen in this run still gets consent, while the
/// first receiver's older epoch still reopens nothing.
#[test]
fn the_epoch_latch_is_per_destination() {
    let h = Harness::new("catalog-epoch-destination");
    let (support, device) = (h.support(), device());
    let at = |identity| Seen {
        support_dir: &support,
        source: SnapshotSource::ClaudeCode,
        device: &device,
        identity,
        authority: authority(&support),
    };
    let now = SystemTime::now();
    let other = "device-1|machine-1|https://other.test";
    let first = observe(
        &at(IDENTITY),
        &hint(2, true, true),
        h.next_issued(),
        now,
        Mode::Establish,
    );
    assert!(first.is_some());
    let second = observe(
        &at(other),
        &hint(1, true, true),
        h.next_issued(),
        now,
        Mode::Establish,
    );
    assert!(
        second.is_some(),
        "another receiver's epoch 1 is not below its own latch"
    );
    let back = observe(
        &at(IDENTITY),
        &hint(1, true, true),
        h.next_issued(),
        now,
        Mode::Establish,
    );
    assert!(
        back.is_none(),
        "the first receiver's older epoch reopens nothing"
    );
}

/// [regress] The context composition worker runs in its own process (its
/// own locks and owner, the same record path): its code names the catalog
/// only to turn it off, first thing, so no catalog hint is observed and no
/// record is written there.
#[test]
fn the_context_composition_worker_never_touches_the_catalog() {
    fn sources(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                out.push((path, text));
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root.join("context_composition"), &mut files);
    files.push((
        root.join("context_composition.rs"),
        std::fs::read_to_string(root.join("context_composition.rs")).unwrap_or_default(),
    ));
    let mentions: Vec<String> = files
        .iter()
        .flat_map(|(path, text)| {
            text.lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .filter(|line| line.contains("tool_catalog") || line.contains("mcp_inventory::"))
                .map(move |line| format!("{}: {}", path.display(), line.trim()))
        })
        .collect();
    assert_eq!(mentions.len(), 1, "{mentions:#?}");
    assert!(mentions[0].ends_with("crate::mcp_inventory::tool_catalog::off_in_this_process();"));
    let harvest = std::fs::read_to_string(root.join("context_composition/v2/harvest.rs")).unwrap();
    let body = &harvest[harvest
        .find("pub fn run_context_composition_worker()")
        .unwrap()..];
    let first_statement = body
        .lines()
        .skip(1)
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("//"))
        .unwrap();
    assert_eq!(
        first_statement,
        "crate::mcp_inventory::tool_catalog::off_in_this_process();"
    );
}

mod inventory_pass;

#[test]
fn a_folder_change_at_dispatch_keeps_the_pending_list_for_the_next_tick() {
    let h = Harness::new("catalog-folder-change");
    h.open();
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    let support = h.support();
    BEFORE_DISPATCH.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            crate::snapshot_roots::confirmed::tests::change_roster(
                &support,
                SnapshotSource::ClaudeCode,
            );
        }));
    });
    let held = h.tick();
    BEFORE_DISPATCH.with(|hook| *hook.borrow_mut() = None);
    assert_eq!((held.status, held.posts), ("stopped", 0));
    assert_eq!(h.tick().posts, 1);
}
