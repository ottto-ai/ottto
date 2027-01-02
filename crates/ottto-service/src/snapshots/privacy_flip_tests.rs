//! A setting or capability flip is delivery debt, never a transcript read:
//! it applies from a file's next ordinary read on. Synthetic inputs.
use super::*;
use crate::snapshots::privacy_flip_modes::{all, link, Flip, Mode, FLIPS};
use serde_json::Value;

#[path = "tests/skill_names_tests.rs"]
mod skill_names;
#[path = "tests/privacy_flip_tail_tests.rs"]
mod tail_rows;

const COLLECTED_AT: &str = "2026-10-29T12:00:00Z";
const SOURCES: [SnapshotSource; 3] = [
    SnapshotSource::ClaudeCode,
    SnapshotSource::Codex,
    SnapshotSource::Pi,
];
const RETAINED: [&str; 9] = [
    "session_display_name",
    "session_display_name_source",
    "workspace_display_label",
    "workspace_label_source",
    "repository_label",
    "repository_label_source",
    "session_artifacts",
    "attribution_facts",
    "activity_summary",
];

fn mode(value: bool) -> Mode {
    Mode {
        policy: all(value),
        key: 0,
        cache: value,
    }
}
fn flipped(mut mode: Mode, flip: &Flip) -> Mode {
    (flip.1)(&mut mode);
    mode
}
/// The attribution context for key epoch `key`.
fn attribution(
    source: SnapshotSource,
    root: &Path,
    key: u8,
) -> crate::session_attribution::SessionAttributionContext {
    use base64::Engine;
    crate::session_attribution::SessionAttributionContext::from_activity_hint(
        source,
        root,
        true,
        Some(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([13 + key; 32])),
        Some(crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
    )
    .unwrap()
}

struct Walked {
    scan: SourceScanResult,
    retained: Vec<Value>,
    modes: (usize, usize, usize),
    bytes: u64,
}

impl Fixture {
    fn flip(&mut self, policy: SnapshotUploadPolicy) {
        self.flip_to(Mode {
            policy,
            ..mode(false)
        });
    }
    /// Activate the service's delivery context. The key namespace exists only
    /// with attribution on.
    fn flip_to(&mut self, mode: Mode) {
        let namespace = mode
            .policy
            .session_attribution_enabled
            .then(|| attribution(self.source, &self.root, mode.key).checkpoint_namespace());
        self.uploader.activate_like_prepare(
            self.source,
            &mut self.index,
            mode.policy,
            namespace.as_deref(),
            mode.cache,
        );
    }
    /// A walk under `policy`, as the service runs it: the scan first, then the
    /// upload filter, then finalization. `retained` is what the scan kept.
    fn flip_walk(
        &mut self,
        policy: SnapshotUploadPolicy,
        attribution: Option<&crate::session_attribution::SessionAttributionContext>,
    ) -> Walked {
        self.walk_as(policy, attribution, |_| {})
    }
    /// `flip_walk` of a version whose items differ by `edit`.
    fn walk_as(
        &mut self,
        policy: SnapshotUploadPolicy,
        attribution: Option<&crate::session_attribution::SessionAttributionContext>,
        edit: impl Fn(&mut SnapshotItem),
    ) -> Walked {
        // A source with a Tail codec continues from its state database route.
        let index = crate::snapshots::e2_pipeline_scan_fixture::route_for_test(
            self.source,
            Some(self.cache.as_ref()),
            std::mem::take(&mut self.index),
        );
        let mut scan = OwnedSourceScan::new(
            self.source,
            std::slice::from_ref(&self.root),
            index,
            COLLECTED_AT,
            BACKFILL_WINDOW_DAYS,
            10,
            None,
            &[],
            false,
        )
        .with_sampled_acquisition(
            self.cache.clone(),
            crate::transcript_acquisition::Scope("upload-context-fixture".into()),
        );
        let (mut modes, mut bytes) = ((0, 0, 0), 0);
        loop {
            if let Some(sampling) = scan.sampling.as_ref() {
                modes = (
                    sampling.full_files,
                    sampling.tail_files,
                    sampling.unchanged_files,
                );
                bytes = sampling.native_bytes;
            }
            match scan.step(attribution) {
                OwnedSourceScanStep::Pending(next) => scan = next,
                OwnedSourceScanStep::Complete {
                    index, mut scan, ..
                } => {
                    self.index = index;
                    scan.census_complete = false;
                    let retained = scan
                        .snapshots
                        .iter()
                        .map(|item| {
                            let body = serde_json::to_value(item).unwrap();
                            let fields = RETAINED.map(|field| (field, body[field].clone()));
                            json!(BTreeMap::from(fields))
                        })
                        .collect();
                    scan.snapshots.iter_mut().for_each(&edit);
                    apply_upload_policy(self.source, &mut scan.snapshots, policy);
                    finalize_scan_after_policy(self.source, &mut scan, &mut self.index);
                    return Walked {
                        scan,
                        retained,
                        modes,
                        bytes,
                    };
                }
            }
        }
    }
    fn append(&self, lines: &[Value]) {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&self.path)
            .unwrap();
        for line in lines {
            writeln!(file, "{line}").unwrap();
        }
    }
    /// A probe walk selects no transcript read: no Full, no Tail, no byte.
    /// The index is restored, so the probe settles nothing.
    fn reads_nothing(&mut self) -> bool {
        let committed = self.index.clone();
        let walked = self.flip_walk(SnapshotUploadPolicy::default(), None);
        self.index = committed;
        walked.modes.0 == 0
            && walked.modes.1 == 0
            && walked.bytes == 0
            && walked.scan.snapshots.is_empty()
    }
    fn assert_flip_quiet(&mut self, mode: Mode, label: &str) {
        let attribution = mode
            .policy
            .session_attribution_enabled
            .then(|| attribution(self.source, &self.root, mode.key));
        let previous = self.index.clone();
        let ((walked, io), group_bytes) = terminal_contract_retry::group_body_bytes(|| {
            OwnedSourceScan::observe_oracle_io(|| self.flip_walk(mode.policy, attribution.as_ref()))
        });
        let activity = io.parse_activity.unwrap();
        assert_eq!(
            (
                activity.header_reads,
                activity.decoders,
                activity.jsonl_parses
            ),
            (0, 0, 0),
            "{label}"
        );
        assert_eq!(
            (io.anchor_reads, io.cheap_checks, io.other_reads),
            (Some(0), Some(0), Some(0)),
            "{label}"
        );
        assert_eq!(
            (io.consumed, walked.bytes, group_bytes),
            (0, 0, 0),
            "{label}"
        );
        assert_eq!((walked.modes.0, walked.modes.1), (0, 0), "{label}");
        assert!(walked.scan.snapshots.is_empty(), "{label}");
        let before = self.uploader.posts.len();
        self.uploader
            .send(
                self.source,
                &mut self.index,
                &previous,
                &walked.scan.snapshots,
            )
            .unwrap();
        assert_eq!(self.uploader.posts.len(), before, "{label}: no POST");
    }
    fn debt(&self) -> bool {
        self.index
            .file_upload_context_requires_adoption(&self.key())
    }
    /// A restart: the index reloads, RAM checkpoints and the cache are gone,
    /// the upload ledger reloads, and the prepare activates `mode` again.
    fn restart(&mut self, mode: Mode) {
        let path = self._scratch.join("restart-index.json");
        let saved = e2_pipeline_scan_fixture::save_reload_for_test(&mut self.index, &path);
        self.index = ScanIndex::default();
        self.cache = Arc::default();
        self.index = e2_pipeline_scan_fixture::cold_restart(saved);
        self.flip_to(mode);
        let context = self
            .index
            .active_upload_context_fingerprint
            .clone()
            .unwrap();
        self.uploader.restart(self.source, &context);
    }
    /// Nothing is read or sent, neither now nor after a restart.
    fn assert_quiet_also_after_a_restart(&mut self, mode: Mode) {
        e2_pipeline_scan_fixture::retain_indexed_walk_for_test(
            &mut self.index,
            self.source,
            std::slice::from_ref(&self.root),
            COLLECTED_AT,
            BACKFILL_WINDOW_DAYS,
        );
        let saved = self.index.clone();
        self.assert_flip_quiet(mode, "unchanged");
        self.assert_quiet();
        self.index = saved;
        self.restart(mode);
        self.assert_flip_quiet(mode, "unchanged after a restart");
        self.assert_quiet();
    }
}

/// Title, workspace and link material where the source's format carries them.
fn material(source: SnapshotSource) -> Vec<Value> {
    match source {
        SnapshotSource::ClaudeCode => vec![
            json!({"timestamp":"2026-10-29T10:00:00Z","sessionId":SESSION,"summary":"Synthetic title","cwd":"/synthetic/repo","gitBranch":"main"}),
            link(SESSION, "2026-10-29T10:00:30Z", 0),
        ],
        _ => Vec::new(),
    }
}
/// A fixture whose file was uploaded and exactly acknowledged under `mode`.
fn settled(source: SnapshotSource, mode: Mode) -> Fixture {
    let mut f = Fixture::new(source);
    f.append(&material(source));
    f.flip_to(mode);
    assert_eq!(f.adopt().files, 1);
    assert!(!f.debt());
    f
}
/// [behaviour] An unchanged file reads zero bytes and sends nothing under
/// every flip, including after a restart. Delivery debt is paid on the next
/// ordinary read.
#[test]
fn flip_reads_and_sends_nothing_on_unchanged_files() {
    // Reopens a store it just published; see `test_isolation`.
    if !crate::test_isolation::run_here() {
        return;
    }
    for source in SOURCES {
        for bit in &FLIPS {
            for start in [false, true] {
                let label = format!("{source:?}/{}/{start}", bit.0);
                let before = mode(start);
                let after = flipped(before, bit);
                let (mut f, consumed) =
                    sampled_scan::transition_fixture::observe_consumed(|| settled(source, before));
                assert!(
                    consumed > 0,
                    "{label}: the initial settled scan reads the transcript"
                );
                let receipt = f.entry().upload_context_receipt.clone().unwrap();
                let context = f.index.active_upload_context_fingerprint.clone();
                // Start from a settled walk between listings, with no queued
                // ordinary candidate or validation work due.
                e2_pipeline_scan_fixture::retain_indexed_walk_for_test(
                    &mut f.index,
                    source,
                    std::slice::from_ref(&f.root),
                    COLLECTED_AT,
                    BACKFILL_WINDOW_DAYS,
                );
                let saved = f.index.clone();
                f.flip_to(after);
                let expects_debt = f.index.active_upload_context_fingerprint != context;
                f.assert_flip_quiet(after, &label);
                assert_eq!(f.debt(), expects_debt, "{label}");
                assert_eq!(
                    f.entry().upload_context_receipt.as_ref(),
                    Some(&receipt),
                    "{label}"
                );
                f.assert_quiet();

                f.index = saved;
                f.restart(after);
                let label = format!("{label} after restart");
                f.assert_flip_quiet(after, &label);
                assert_eq!(f.debt(), expects_debt, "{label}");
                assert_eq!(
                    f.entry().upload_context_receipt.as_ref(),
                    Some(&receipt),
                    "{label}"
                );
                f.assert_quiet();
            }
        }
    }
}

/// [money] The operator's copy-prefix mark alone selects no read. The scoped
/// request re-owes the body-witness revision.
#[test]
fn copy_prefix_reread_mark_alone_reads_nothing() {
    // Reopens a store it just published; see `test_isolation`.
    if !crate::test_isolation::run_here() {
        return;
    }
    let mut f = settled(SnapshotSource::ClaudeCode, mode(false));
    assert!(f.reads_nothing(), "an unaffected file");
    let key = f.key();
    let marks = f
        .index
        .claude_money_birth_store
        .money_marks(claude_money_birth_store::location_key(&key));
    f.index
        .claude_money_birth_store
        .set_money_marks(&key, marks | claude_copy_prefix_reread::REOWED);
    assert!(f.reads_nothing(), "the mark alone selects no read");
}

/// [money] One entity shared by two files. Its proof follows the body
/// delivered for it: the same body acknowledged through the alias under B
/// keeps the untouched file owing delivery only in A -> B -> A. Additive
/// evidence through the alias, which keeps the entity's hash, selects no read
/// of the untouched file either: settings are forward-only.
#[test]
fn shared_entity_body_not_context_decides_the_untouched_alias() {
    // Reopens a store it just published; see `test_isolation`.
    if !crate::test_isolation::run_here() {
        return;
    }
    let mut f = Fixture::new(SnapshotSource::Pi);
    f.flip(all(false));
    let a = f.index.active_upload_context_fingerprint.clone().unwrap();
    let empty = f.index.clone();
    let (mut scan, _) = f.walk(false);
    let mut shared = scan.snapshots[0].clone();
    shared.source_session_id = "synthetic-shared-session".into();
    scan.snapshots.push(shared.clone());
    finalize_scan_after_policy(f.source, &mut scan, &mut f.index);
    f.uploader.activate(f.source, a.clone(), &mut f.index);
    f.uploader
        .send(f.source, &mut f.index, &empty, &scan.snapshots)
        .unwrap();
    let untouched = f.key();
    let shared_entity = scan
        .snapshots
        .iter()
        .find(|item| item.source_session_id == shared.source_session_id)
        .unwrap()
        .snapshot_fingerprint
        .clone();

    let alias_session = "019fa111-2222-7333-8444-777777777777";
    let alias_path = f.root.join(format!("{alias_session}.jsonl"));
    fs::write(
        &alias_path,
        [
            json!({"type":"session","id":alias_session,"timestamp":"2026-10-29T10:00:00Z"}),
            json!({"type":"message_end","message":{"responseId":"synthetic-alias","model":"gpt-5.4","timestamp":"1793268001000","usage":{"input":7,"output":3}}}),
        ]
        .iter()
        .map(|line| format!("{line}\n"))
        .collect::<String>(),
    )
    .unwrap();
    let alias = local_index_key(&alias_path);
    let committed = f.index.clone();
    let (mut scan, _) = f.walk(false);
    assert!(
        scan.snapshots
            .iter()
            .all(|item| item.source_session_id != SESSION),
        "only the new alias is read"
    );
    let alias_file = scan
        .snapshots
        .iter()
        .find(|item| item.source_session_id == alias_session)
        .unwrap()
        .source_file_fingerprint
        .clone();
    scan.snapshots.push(SnapshotItem {
        source_file_fingerprint: alias_file,
        ..shared
    });
    finalize_scan_after_policy(f.source, &mut scan, &mut f.index);
    let alias_items = scan.snapshots;
    f.uploader.activate(f.source, a.clone(), &mut f.index);
    f.uploader
        .send(f.source, &mut f.index, &committed, &alias_items)
        .unwrap();
    for key in [&untouched, &alias] {
        assert!(f.index.file_snapshot_fingerprints[key].contains(&shared_entity));
        assert!(!f.index.file_upload_context_requires_adoption(key));
    }

    // Under B the alias is read and acknowledged; the untouched file is not.
    f.flip(flipped(mode(false), &FLIPS[0]).policy);
    let committed = f.index.clone();
    let b = f.index.active_upload_context_fingerprint.clone().unwrap();
    f.uploader.activate(f.source, b, &mut f.index);
    f.uploader
        .send(f.source, &mut f.index, &committed, &alias_items)
        .unwrap();
    assert!(!f.index.file_upload_context_requires_adoption(&alias));

    f.flip(all(false));
    assert!(
        f.index.file_upload_context_requires_adoption(&untouched),
        "B's stamp owes delivery, and the body it proves is the delivered one"
    );

    // Under A again, the alias delivers additive evidence that keeps the
    // entity's hash. The untouched file's receipt describes another body.
    let mut grown = alias_items.clone();
    let carrier = grown
        .iter_mut()
        .find(|item| item.snapshot_fingerprint == shared_entity)
        .unwrap();
    carrier.tool_usage_truncated = true;
    let witness = snapshot_upload_body_witness(carrier);
    let before = f.index.upload_context_proof.entity_stamps[&shared_entity]
        .body_witness
        .clone();
    assert_ne!(before, witness, "the evidence moves the body witness");
    let committed = f.index.clone();
    f.uploader.activate(f.source, a, &mut f.index);
    f.uploader
        .send(f.source, &mut f.index, &committed, &grown)
        .unwrap();
    assert_eq!(
        f.index.upload_context_proof.entity_stamps[&shared_entity].body_witness,
        witness
    );
    f.flip(flipped(mode(false), &FLIPS[0]).policy);
    assert!(
        f.reads_nothing(),
        "the delivered body moved, and the flip still reads neither file"
    );
}

/// [behaviour] Values persisted by the previous binary. A traversal and
/// carry origin bound to the active delivery context and replay generation
/// are rewritten to the new form; one bound to another context keeps today's
/// mismatch, which starts the walk. Tier receipts and archive contexts are
/// never compared, so neither reads nor holds. Nothing is read or sent.
#[test]
fn upgrade_from_delivery_bound_state_reads_and_holds_nothing() {
    // Reopens a store it just published; see `test_isolation`.
    if !crate::test_isolation::run_here() {
        return;
    }
    for source in SOURCES {
        let mut f = Fixture::new(source);
        f.flip(all(false));
        let delivery = f.index.active_upload_context_fingerprint.clone().unwrap();
        // The previous binary wrote every value under the delivery context.
        assert_eq!(f.adopt().files, 1);
        let mut legacy_wire = serde_json::to_value(&f.index).unwrap();
        legacy_wire["archives"] = json!({
            "synthetic-archive": {"context": delivery, "disposition": "Acquired"},
            "other-archive": {"context": "another-delivery-context", "disposition": "Acquired"}
        });
        let legacy_index: ScanIndex = serde_json::from_value(legacy_wire).unwrap();
        assert!(serde_json::to_value(&legacy_index)
            .unwrap()
            .get("archives")
            .is_none());
        let tier_receipt = || {
            serde_json::from_value::<codex_file_join::AppliedTierReceipt>(json!({
                "version": 1, "derivation": "synthetic", "scope": "another-delivery-context",
                "records": 1, "prefix_digest": "synthetic", "tiers": {}
            }))
            .unwrap()
        };
        let key = f.key();
        let entry = f.index.files.get_mut(&key).unwrap();
        entry.codex_captured_tier_receipt = Some(tier_receipt());
        entry.codex_applied_tier_receipt = Some(tier_receipt());
        let roots = [f.root.clone()];
        let legacy = |context: &str| {
            scan_traversal_context_fingerprint_with(
                source,
                &roots,
                Some([
                    Some(context),
                    f.index.historical_replay_generation.as_deref(),
                ]),
                BACKFILL_WINDOW_DAYS,
            )
        };
        let current = scan_traversal_context_fingerprint(source, &roots, BACKFILL_WINDOW_DAYS);
        for (stored, adopted) in [(legacy(&delivery), true), (legacy("another"), false)] {
            let mut traversal = tests::traversal_checkpoint();
            traversal.context_fingerprint = stored.clone();
            f.index.traversal = Some(traversal);
            adopt_legacy_traversal_fingerprint(source, &roots, &mut f.index, BACKFILL_WINDOW_DAYS);
            let expected = if adopted { &current } else { &stored };
            assert_eq!(
                &f.index.traversal.as_ref().unwrap().context_fingerprint,
                expected,
                "{source:?}/{adopted}"
            );
        }
        f.index.traversal = None;

        f.flip(all(false));
        assert!(serde_json::to_value(&f.index)
            .unwrap()
            .get("archives")
            .is_none());
        let entry = f.index.files.get_mut(&key).unwrap();
        for receipt in [
            entry.codex_captured_tier_receipt.take(),
            entry.codex_applied_tier_receipt.take(),
        ] {
            assert_eq!(receipt, Some(tier_receipt()), "{source:?}: untouched");
        }
        assert!(f.reads_nothing(), "{source:?}");
        f.assert_quiet();
    }
}

/// [money] A session whose text holds the shape of a key, first read with the
/// rule off: the unchanged file is not read and nothing is
/// sent, also after a restart. A read of the same bytes sends one body that
/// differs in that text only, and then it is quiet.
#[test]
fn a_sent_text_with_a_key_shape_is_left_out_from_the_next_read_on() {
    // Reopens a store it just published; see `test_isolation`.
    if !crate::test_isolation::run_here() {
        return;
    }
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
    let line = |more: Value| {
        let mut line = json!({"timestamp":"2026-10-29T10:00:00Z","sessionId":SESSION,"cwd":"/synthetic/repo","gitBranch":"main"});
        line.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        line
    };

    let title = format!("Rotate api_key: {}", "a1b2".repeat(3));
    let [first, second] = sent_before_and_after_the_rule(line(json!({"summary":title})), "api_key");
    assert_eq!(first["session_display_name"], json!(title));
    assert!(second["session_display_name"].is_null());
    assert_eq!(first["tool_usage"], second["tool_usage"]);

    // Only the tool list changes, so the session keeps its fingerprint.
    let call = |id: &str, name: &str| json!({"type":"tool_use","id":id,"name":name,"input":{}});
    let [first, second] = sent_before_and_after_the_rule(
        line(
            json!({"type":"assistant","requestId":"tools-request","message":{"id":"tools","role":"assistant","model":"claude-sonnet-4-6","usage":{"input_tokens":5,"output_tokens":3},"content":[
                call("1", &shaped),
                call("2", &format!("{shaped}_two")),
                call("3", &format!("mcp__server__{shaped}")),
            ]}}),
        ),
        &shaped,
    );
    assert_eq!(first["tool_usage"].as_array().unwrap().len(), 3);
    assert_eq!(
        second["tool_usage"],
        json!([
            {"name":"other","count":2},
            {"name":crate::upload_policy::HIDDEN_MCP_NAME,"count":1},
        ])
    );
    assert_eq!(
        first["snapshot_fingerprint"],
        second["snapshot_fingerprint"]
    );

    // The label of a folder goes, and the session has a new fingerprint.
    let folder = format!("/synthetic/{shaped}");
    let named = line(json!({"summary":"Synthetic title","cwd":folder}));
    let [first, second] = sent_before_and_after_the_rule(named, &shaped);
    assert_eq!(first["workspace_display_label"], json!(shaped));
    assert!(second["workspace_display_label"].is_null());
    assert_eq!(first["workspace_hash"], second["workspace_hash"]);
    assert_ne!(
        first["snapshot_fingerprint"],
        second["snapshot_fingerprint"]
    );
}

/// The body sent with the rule off and the one a later read sends with it on.
fn sent_before_and_after_the_rule(line: Value, shaped: &str) -> [Value; 2] {
    let source = SnapshotSource::ClaudeCode;
    let on = mode(true);
    let mut f = crate::key_shapes::without_the_rule(|| {
        let mut f = Fixture::new(source);
        f.append(&[line]);
        f.flip_to(on);
        assert_eq!(f.adopt().files, 1);
        f
    });
    let first = f.uploader.posts.concat();
    assert!(first[0].to_string().contains(shaped));
    f.assert_quiet_also_after_a_restart(on);

    let posts = f.uploader.posts.len();
    f.rearm_for_read();
    // The settings are the same, so the file owes no new receipt; its new
    // body goes up as an ordinary page.
    let previous = f.index.clone();
    let (scan, _) = f.walk(true);
    f.uploader
        .send(source, &mut f.index, &previous, &scan.snapshots)
        .unwrap();
    // A restart needs every other handle on the index closed.
    drop(previous);
    assert_eq!(f.uploader.posts.len(), posts + 1, "one upload");
    let sent = f.uploader.posts.last().unwrap();
    assert_eq!(sent.len(), 1, "one body");
    let second = sent[0].clone();
    assert!(!second.to_string().contains(shaped));
    for same in [
        "source_session_id",
        "status",
        "request_count",
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_creation_5m_tokens",
        "cache_creation_1h_tokens",
    ] {
        assert_eq!(second[same], first[0][same], "{same}");
    }
    let label = &first[0]["workspace_display_label"];
    if *label != json!(shaped) {
        assert_eq!(second["workspace_display_label"], *label);
    }
    f.assert_quiet_also_after_a_restart(on);
    [first[0].clone(), second]
}

/// [behaviour] Links are collected whatever the toggle says, and the toggle
/// decides the wire.
#[test]
fn links_are_scraped_with_links_off_and_absent_on_the_wire() {
    // Reopens a store it just published; see `test_isolation`.
    if !crate::test_isolation::run_here() {
        return;
    }
    let off = all(false);
    let mut f = Fixture::new(SnapshotSource::ClaudeCode);
    f.append(&material(f.source));
    f.flip(off);
    let walked = f.flip_walk(off, None);
    assert!(walked.retained[0].to_string().contains("pull/0"));
    assert!(walked.scan.snapshots[0].session_artifacts.is_empty());
    let wire = serde_json::to_string(&walked.scan.snapshots).unwrap();
    assert!(!wire.contains("pull/0"));

    let on = flipped(
        Mode {
            policy: off,
            ..mode(false)
        },
        &FLIPS[2],
    )
    .policy;
    let mut f = Fixture::new(SnapshotSource::ClaudeCode);
    f.append(&material(f.source));
    f.flip(on);
    let walked = f.flip_walk(on, None);
    assert!(serde_json::to_string(&walked.scan.snapshots)
        .unwrap()
        .contains("pull/0"));
}

/// [behaviour] The server's limit, 512 characters, applies at upload;
/// nothing is dropped locally and the item is still sent.
#[test]
fn over_limit_link_is_dropped_only_at_upload() {
    // Canonical links, so only the length decides. A canonical link is ASCII:
    // characters and bytes are the same count.
    let long = format!("https://example.com/{}/r/pull/1", "a".repeat(600));
    // Exactly 512 characters: within the receiver's limit.
    let wide = format!("https://example.com/{}/r/pull/1", "a".repeat(483));
    assert_eq!(wide.chars().count(), 512);
    let artifact = |value: &str| SessionArtifact {
        kind: "pull_request".into(),
        value: value.into(),
    };
    let mut item = tests::sample_session_artifact_item();
    item.session_artifacts.push(artifact(&wide));
    // The body that goes out: the over-limit link is left off.
    let before = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
    item.session_artifacts.push(artifact(&long));
    let mut items = vec![item];
    apply_upload_policy(SnapshotSource::ClaudeCode, &mut items, all(true));
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].session_artifacts.len(), 2);
    assert!(items[0].session_artifacts[0].value.len() <= 512);
    assert_eq!(items[0].session_artifacts[1].value, wide);
    assert_eq!(items[0].snapshot_fingerprint, before, "names the sent body");
}

/// [behaviour] Links saved by an older scraper (a restored Claude Tail) that
/// the receiver would refuse, path-like or with credentials, are left off at
/// upload, so they cannot refuse the whole item. Clean links and usage stay.
#[test]
fn saved_path_like_link_is_dropped_at_upload() {
    let artifact = |value: &str| SessionArtifact {
        kind: "pull_request".into(),
        value: value.into(),
    };
    let mut clean = tests::sample_session_artifact_item();
    clean
        .session_artifacts
        .push(artifact("https://github.com/anthropics/claude-code/pull/8"));
    let sent = snapshot_fingerprint(SnapshotSource::ClaudeCode, &clean);
    clean.snapshot_fingerprint = sent.clone();
    let mut item = clean.clone();
    item.session_artifacts
        .push(artifact("https://code.claude.com/o/r/pull/4"));
    item.session_artifacts
        .push(artifact("https://user:pass@github.com/o/r/pull/5"));
    item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
    assert_ne!(item.snapshot_fingerprint, sent);
    let mut items = vec![item, clean.clone()];
    apply_upload_policy(SnapshotSource::ClaudeCode, &mut items, all(true));
    assert_eq!(items.len(), 2, "the item is still sent");
    assert_eq!(items[0].session_artifacts, clean.session_artifacts);
    assert!(items[0]
        .session_artifacts
        .iter()
        .all(crate::snapshots::session_artifact_accepted));
    assert_eq!(items[0].snapshot_fingerprint, sent, "names the sent body");
    assert_eq!(
        serde_json::to_value(&items[0]).unwrap(),
        serde_json::to_value(&items[1]).unwrap(),
        "only the link differs; usage, requests and identity are untouched"
    );
}
