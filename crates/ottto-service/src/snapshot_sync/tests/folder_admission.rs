//! Emitted bodies for disjoint transcript trees on the same synthetic disk.
use super::super::*;
use crate::codex_scan_diagnostics::CREATOR_NAMED;
use crate::snapshots::sampled_scan::transition_fixture::{observe_consumed, with_scan_clock};
use std::fs;

const BORN: &str = "2026-08-02T07:03:00Z";

fn claude_file(c: &mut Corpus, tree: &Path, session: &str, rows: &str, birth: &str) -> PathBuf {
    let path = tree.join(file(session));
    fs::create_dir_all(tree).unwrap();
    fs::write(&path, rows).unwrap();
    c.births.insert(path.clone(), nanos(birth));
    input_clock(&path);
    path
}

fn claude_page(c: &Corpus, scanner: &E2ScanFixture, prior: ScanIndex) -> Page {
    let mut page = c.raw(scanner, prior, 100, true, &[]);
    page.enrich(c);
    page.finish();
    page
}

fn claude_body(page: &Page) -> ReceiptBody {
    let (body, batches) = claude_upload(page, &mut e2_progress());
    assert_eq!(batches, 1);
    body
}

// The uploader can pack a copied family separately from its sibling.
// Preserve the full sequence of envelopes within each stage.
fn claude_upload(page: &Page, progress: &mut SnapshotUploadProgress) -> (ReceiptBody, usize) {
    literal(page);
    let (status, batches, order) = upload(&page.scan.snapshots, progress, ack);
    assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
    assert_eq!(order.iter().flatten().count(), page.scan.snapshots.len());
    let body = ReceiptBody::new(
        canonical(&batches),
        SnapshotSource::ClaudeCode,
        page.scan.snapshots.clone(),
    );
    (body, batches.len())
}

fn codex_file(root: &Path, id: &str, tokens: u64, creator: bool) -> PathBuf {
    fs::create_dir_all(root).unwrap();
    let path = root.join(format!("rollout-2026-10-27T07-00-00-{id}.jsonl"));
    let at = "2026-10-27T07:00:00Z";
    let mut payload = json!({"id":id,"timestamp":at});
    if creator {
        payload["creator_user_id"] = json!("synthetic-user");
        payload["creator_account_id"] = json!("synthetic-workspace");
    }
    let header = json!({"type":"session_meta","timestamp":at,"payload":payload});
    let rows = codex_rows(id, tokens).replace(ROOT, id);
    fs::write(&path, format!("{header}\n{rows}")).unwrap();
    input_clock(&path);
    path
}

fn codex_page(c: &Corpus, prior: ScanIndex, creator: bool) -> (ScanIndex, SourceScanResult) {
    let scanner = E2ScanFixture::default();
    let source = SnapshotSource::Codex;
    let slot = (
        ottto_core::billing_identity_hash("openai", "account", "synthetic-user").unwrap(),
        ottto_core::billing_identity_hash("openai", "workspace", "synthetic-workspace").unwrap(),
        CREATOR_NAMED,
    );
    let prior = crate::snapshots::e2_pipeline_scan_fixture::route_for_test(
        source,
        Some(scanner.cache.as_ref()),
        prior,
    );
    let (index, scan, _) = other_page_with_slots(
        c,
        &scanner,
        source,
        prior,
        std::slice::from_ref(&slot),
        |_| {},
    );
    for item in &scan.snapshots {
        let account = (creator && item.source_session_id == COPY).then_some(&slot.0);
        assert!(!item.model_usage.is_empty());
        assert!(!item.usage_buckets.is_empty());
        for bucket in &item.usage_buckets {
            assert!(!bucket.model_usage.is_empty());
        }
        for row in item.model_usage.iter().chain(
            item.usage_buckets
                .iter()
                .flat_map(|bucket| &bucket.model_usage),
        ) {
            assert_eq!(row.account_identifier_hash.as_ref(), account);
        }
    }
    (index, scan)
}

fn codex_body(scan: SourceScanResult) -> ReceiptBody {
    let source = SnapshotSource::Codex;
    ReceiptBody::new(other_wire(source, &scan), source, scan.snapshots)
}

// Read the emitted order, including the uploader's family packing. The first
// item must survive the second admission byte for byte in the same envelope.
fn envelope(body: &ReceiptBody) -> Value {
    let bytes = body.cross_build();
    match body.source {
        SnapshotSource::ClaudeCode => {
            let [batch]: [Vec<u8>; 1] = serde_json::from_slice(&bytes).unwrap();
            serde_json::from_slice(&batch).unwrap()
        }
        SnapshotSource::Codex => serde_json::from_slice(&bytes).unwrap(),
        SnapshotSource::Pi => unreachable!(),
    }
}

fn project(c: &mut Corpus, source: SnapshotSource, mut prior: ScanIndex) -> ScanIndex {
    let scope =
        crate::snapshot_roots::confirmed::Scope::capture(&c.support, &c.base, source).unwrap();
    assert!(!scope.incomplete());
    let mut roots = c.roots();
    prior.admit_folders(source, &scope, &mut roots);
    c.additional_roots = roots.into_iter().skip(1).collect();
    prior
}
fn register(c: &Corpus, tree: &Path, source: SnapshotSource) -> String {
    let mut registry = crate::snapshot_roots::confirmed::Registry::load(&c.support).unwrap();
    let id = registry
        .add(&c.base, source, tree.parent().unwrap())
        .unwrap()
        .id;
    registry.save(&c.support).unwrap();
    id
}
fn stop(c: &Corpus, id: &str) {
    let mut registry = crate::snapshot_roots::confirmed::Registry::load(&c.support).unwrap();
    registry.remove(SnapshotSource::ClaudeCode, id).unwrap();
    registry.save(&c.support).unwrap();
}
fn paired(c: &Corpus, name: &str, first: ReceiptBody, control: ReceiptBody, admitted: ReceiptBody) {
    let original = envelope(&first);
    assert_eq!(original["snapshots"][0]["source_session_id"], ROOT);
    assert_eq!(original["snapshots"].as_array().unwrap().len(), 1);
    let mut both = envelope(&control);
    let added = both["snapshots"].as_array_mut().unwrap().pop().unwrap();
    assert_eq!(added["source_session_id"], COPY);
    assert!(added.get("config_root_id").is_none());
    assert_eq!(both, original, "{name}: sibling or envelope changed");
    save_inputs(c);
    assert_eq!(admitted.cross_build(), control.cross_build());
    // Bind the expected addition to the control's exact item and receipt
    // position. The comparison uses the same raw segments, including numbers.
    let path = match control.source {
        SnapshotSource::ClaudeCode => json!([0, 0, "snapshots", 1]),
        SnapshotSource::Codex => json!([0, "snapshots", 1]),
        SnapshotSource::Pi => unreachable!(),
    };
    let digest = Sha256::digest(canonical(&json!({"path":path,"value":added})));
    println!("FOLDER_CONTROL {name} sha256={digest:x}");
    receipt(name, &[admitted]);
    let control_name = format!("{name}_control");
    save_inputs_as(c, Path::new(&control_name));
    receipt(&control_name, &[control]);
}

/// [money] An independent cold admission adds either a whole new session or
/// only the new request following two proven copied requests.
#[test]
fn claude_folder_admission() {
    for (name, copied) in [("claude_folder_first", false), ("claude_folder_copy", true)] {
        if !supported(name) {
            return;
        }
        with_e2(|| {
            let mut c = corpus(name);
            let tree = c.base.join("second/projects");
            input_clock(&c.root(ROOT, &resumed(ROOT, &[A, B])));
            let rows = if copied {
                // A different session in another tree cannot prove this
                // prefix. Its original in the same folder predates the
                // claim, so the copy alone can contribute a new body.
                let prefix = |id: &str| {
                    line(id, "old-1", OLD_AT, 10) + &line(id, "old-2", "2026-07-02T07:00:20Z", 10)
                };
                let holder = tree.join(file(THIRD));
                write_aged(
                    &mut c,
                    holder.to_str().unwrap(),
                    &prefix(THIRD),
                    "2026-07-02T07:00:00Z",
                    20,
                );
                claim(&c, "from", Some(SWITCH_CUTOFF), "user-b", "destination-b");
                prefix(COPY) + &resumed(COPY, &[C])
            } else {
                resumed(COPY, &[C])
            };
            claude_file(&mut c, &tree, COPY, &rows, BORN);
            let cold = |c: &Corpus| claude_page(c, &E2ScanFixture::default(), ScanIndex::default());
            let first = cold(&c);
            assert_eq!(total(&first), 2);
            c.additional_roots.push(tree);
            let control = cold(&c);
            let item = body(&control, COPY).unwrap();
            assert_eq!((item.request_count, item.input_tokens), (1, 10));
            assert_eq!(item.removed_request_count, Some(if copied { 2 } else { 0 }));
            let tree = c.additional_roots.pop().unwrap();
            register(&c, &tree, SnapshotSource::ClaudeCode);
            let index = project(&mut c, SnapshotSource::ClaudeCode, ScanIndex::default());
            let admitted = claude_page(&c, &E2ScanFixture::default(), index);
            paired(
                &c,
                name,
                claude_body(&first),
                claude_body(&control),
                claude_body(&admitted),
            );
        });
    }
}

/// [money] A folder supplies no login evidence. Only the native creator
/// pair and its matching independent subscription slot can tag these rows.
#[test]
fn codex_folder_admission() {
    for (name, creator) in [
        ("codex_folder_first", false),
        ("codex_folder_creator", true),
    ] {
        if !supported(name) {
            return;
        }
        let mut c = corpus(name);
        c.root = c.base.join("first/sessions");
        let tree = c.base.join("second/sessions");
        codex_file(&c.root, ROOT, 10, false);
        codex_file(&tree, COPY, 30, creator);
        let (_, first) = codex_page(&c, ScanIndex::default(), creator);
        c.additional_roots.push(tree);
        let (_, control) = codex_page(&c, ScanIndex::default(), creator);
        for item in first.snapshots.iter().chain(&control.snapshots) {
            let expected = match item.source_session_id.as_str() {
                ROOT => 10,
                COPY => 30,
                _ => panic!("unexpected session"),
            };
            assert_eq!(item.input_tokens, expected);
        }
        assert_eq!(
            control
                .snapshots
                .iter()
                .map(|s| s.input_tokens)
                .sum::<u64>(),
            40
        );
        let tree = c.additional_roots.pop().unwrap();
        register(&c, &tree, SnapshotSource::Codex);
        let index = project(&mut c, SnapshotSource::Codex, ScanIndex::default());
        let (_, admitted) = codex_page(&c, index, creator);
        paired(
            &c,
            name,
            codex_body(first),
            codex_body(control),
            codex_body(admitted),
        );
    }
}

/// [money] A second path carrying only the original requests contributes
/// nothing twice, even when both trees are admitted.
#[test]
fn claude_folder_duplicate_only() {
    let name = "claude_folder_duplicate_only";
    if !supported(name) {
        return;
    }
    with_e2(|| {
        let mut c = corpus(name);
        let tree = c.base.join("second/projects");
        let original = resumed(ROOT, &[A, B]);
        input_clock(&c.root(ROOT, &original));
        claude_file(&mut c, &tree, ROOT, &original, BORN);
        c.additional_roots.push(tree);
        let page = claude_page(&c, &E2ScanFixture::default(), ScanIndex::default());
        assert_eq!(page.scan.snapshots.len(), 1);
        assert_eq!(total(&page), 2);
        save_inputs(&c);
        receipt(name, &[claude_body(&page)]);
    });
}

/// [money] Real cross-home collisions hold both files. An independent
/// sibling remains publishable, as with a missing or too-old second input.
#[test]
fn codex_folder_scope() {
    for case in ["empty", "collision_held", "old_unseen", "process_seen"] {
        let name = format!("codex_folder_{case}");
        if !supported(&name) {
            return;
        }
        let mut c = corpus(&name);
        c.root = c.base.join("first/sessions");
        let tree = c.base.join("second/sessions");
        codex_file(&c.root, ROOT, 10, false);
        let other = codex_file(&tree, COPY, 30, false);
        if case != "empty" {
            c.additional_roots.push(tree);
        }
        if case == "collision_held" {
            codex_file(&c.root, COPY, 40, false);
        }
        if case == "old_unseen" {
            fs::File::options()
                .write(true)
                .open(other)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000))
                .unwrap();
        }
        let (_, scan) = codex_page(&c, ScanIndex::default(), false);
        if case == "collision_held" {
            assert_eq!(scan.ownership_incomplete_file_count, 2);
        }
        let mut ids: Vec<_> = scan
            .snapshots
            .iter()
            .map(|item| item.source_session_id.as_str())
            .collect();
        ids.sort_unstable();
        let expected = if case == "process_seen" {
            vec![ROOT, COPY]
        } else {
            vec![ROOT]
        };
        assert_eq!(ids, expected, "{case}");
        save_inputs(&c);
        receipt(&name, &[codex_body(scan)]);
    }
}

/// [money] Omission of an accepted, unchanged tree and retaining it in the
/// next view both leave only a newly written sibling to send.
#[test]
fn claude_folder_accepted_scope() {
    for (name, omit) in [
        ("claude_folder_stopped", true),
        ("claude_folder_unchanged_readd", false),
    ] {
        if !supported(name) {
            return;
        }
        with_e2(|| {
            let mut c = corpus(name);
            let tree = c.base.join("second/projects");
            let path = claude_file(&mut c, &tree, COPY, &resumed(COPY, &[C]), BORN);
            c.additional_roots.push(tree);
            let disk = Disk::new(&c);
            let (scanner, prior) = warm_claude(&c, &disk);
            assert!(prior.files.contains_key(path.to_str().unwrap()));
            let tree = c.additional_roots.pop().unwrap();
            let id = register(&c, &tree, SnapshotSource::ClaudeCode);
            stop(&c, &id);
            if !omit {
                assert_ne!(id, register(&c, &tree, SnapshotSource::ClaudeCode));
            }
            input_clock(&c.root(ROOT, &resumed(ROOT, &[A, B])));
            let prior = project(&mut c, SnapshotSource::ClaudeCode, prior);
            let page = claude_page(&c, &scanner, prior);
            assert_eq!(page.scan.snapshots.len(), 1);
            assert_eq!(body(&page, ROOT).unwrap().request_count, 2);
            save_inputs(&c);
            receipt(name, &[claude_body(&page)]);
        });
    }
}

/// [money] A shared prefix and two different suffixes contribute four
/// accepted requests. Growth on the other carrier must preserve all four
/// on cold Full, retained Tail and a new owner of the committed heads.
#[test]
fn claude_folder_divergent_union() {
    let name = "claude_folder_divergent_union";
    if !supported(name) {
        return;
    }
    with_e2(|| {
        let mut c = corpus(name);
        let tree = c.base.join("second/projects");
        let left = c.root(ROOT, &resumed(ROOT, &[A, B, D]));
        input_clock(&left);
        let right = claude_file(&mut c, &tree, ROOT, &resumed(ROOT, &[A, B, C]), BORN);
        c.additional_roots.push(tree);
        let mut disk = Disk::new(&c);
        let source = SnapshotSource::ClaudeCode;
        let scanner = disk.owner(source);
        let mut initial = claude_page(&c, &scanner, ScanIndex::default());
        assert_eq!(initial.modes, (2, 0, 0));
        let check = |page: &Page, count| {
            assert_eq!(page.scan.snapshots.len(), 1);
            let item = body(page, ROOT).unwrap();
            assert_eq!((item.request_count, item.input_tokens), (count, 10 * count));
        };
        check(&initial, 4);
        let four = claude_body(&initial);
        accept_page(&mut initial);
        let prior = disk.commit(&initial.cache, source, &mut initial.index);
        append(&right, &line(ROOT, "e", "2026-08-02T07:07:10Z", 10));
        input_clock(&right);
        save_inputs(&c);
        let restart = disk.owner(source);
        let cold = E2ScanFixture::default();
        let mut pages =
            [&scanner, &cold, &restart].map(|owner| claude_page(&c, owner, prior.clone()));
        assert_eq!(pages[1].modes, (2, 0, 0));
        for page in [&pages[0], &pages[2]] {
            assert_eq!(page.modes.0, 0);
            assert!(page.modes.1 > 0);
        }
        for page in &pages {
            check(page, 5);
        }
        let five = compare_claude_uploads(&pages);
        let settled = &mut pages[2];
        accept_page(settled);
        let prior = disk.commit(&settled.cache, source, &mut settled.index);
        let (quiet, read) = observe_consumed(|| claude_page(&c, &disk.owner(source), prior));
        assert_eq!(read, 0);
        assert!(quiet.scan.snapshots.is_empty());
        receipt(name, &[four, five]);
    });
}

/// [money] Record every offer while a contributor leaves and rejoins the
/// root set. An independent sibling keeps each intermediate upload visible
/// even when the copied session has nothing to send.
#[test]
fn claude_folder_omitted_copy() {
    for (name, omitted, growth) in [
        ("claude_folder_omit_left_small", 0, 7),
        ("claude_folder_omit_left_large", 0, 80),
        ("claude_folder_omit_right_small", 1, 7),
        ("claude_folder_omit_right_large", 1, 80),
    ] {
        if !supported(name) {
            return;
        }
        with_e2(|| omitted_copy(name, omitted, growth));
    }
}

fn omitted_copy(name: &str, omitted: usize, growth: u64) {
    let mut c = corpus(name);
    let trees = [
        c.base.join("second/projects"),
        c.base.join("third/projects"),
    ];
    let prefix = resumed(COPY, &[A, B]);
    let left = prefix.clone() + &line_by(COPY, D.0, D.1, 50, D.2);
    let right = prefix + &line_by(COPY, C.0, C.1, 30, C.2);
    let copies = [
        claude_file(&mut c, &trees[0], COPY, &left, "2026-08-02T07:00:00Z"),
        claude_file(&mut c, &trees[1], COPY, &right, BORN),
    ];
    c.additional_roots.extend_from_slice(&trees);
    let sibling = c.root(ROOT, "");
    let source = SnapshotSource::ClaudeCode;
    let mut disk = Disk::new(&c);
    let mut owner = disk.owner(source);
    let mut prior = ScanIndex::default();
    let mut offers = Vec::new();
    let mut accepted = None;
    let mut now = 1_793_084_400;
    let id = register(&c, &trees[omitted], source);
    let stages = ["union", "omit", "grow", "restart", "rejoin"];
    for (step, stage) in stages.into_iter().enumerate() {
        match stage {
            "omit" => {
                stop(&c, &id);
                c.additional_roots.remove(omitted);
            }
            "grow" => {
                let survivor = &copies[1 - omitted];
                append(survivor, &line(COPY, "e", "2026-08-02T07:07:10Z", growth));
                input_clock(survivor);
            }
            "restart" => owner = disk.owner(source),
            "rejoin" => {
                assert_ne!(id, register(&c, &trees[omitted], source));
                c.additional_roots = trees.to_vec()
            }
            _ => {}
        }
        let count = step as u64 + 1;
        let at = format!("2026-08-02T07:1{count}:00Z");
        append(&sibling, &line(ROOT, stage, &at, 11));
        input_clock(&sibling);
        save_inputs(&c);
        // A retained traversal can spend one page closing the previous
        // census. Drive the same two pages per stage on both builds, saving
        // every nonempty upload in order, including any copy-only offer.
        let mut sibling_posts = 0;
        for visit in 1..=2 {
            let (page, holds) = with_scan_clock(now, || {
                let prior = project(&mut c, source, prior);
                let mut page = c.raw(&owner, prior, 100, true, &[]);
                page.enrich(&c);
                let holds = page.finish();
                (page, holds)
            });
            if (1..=3).contains(&step) {
                for path in &copies {
                    let key = path.to_str().unwrap();
                    assert!(page.index.parked(key));
                    let before = page.committed.file_snapshot_fingerprints.get(key);
                    assert_eq!(page.index.file_snapshot_fingerprints.get(key), before);
                    for (slot, proof) in &page.committed.upload_context_proof.request_contributions
                    {
                        if before.is_some_and(|set| set.contains(&proof.fingerprint)) {
                            assert_eq!(
                                page.index
                                    .upload_context_proof
                                    .request_contributions
                                    .get(slot),
                                Some(proof)
                            );
                        }
                    }
                    assert_eq!(
                        serde_json::to_value(&page.index.files[key]).unwrap(),
                        serde_json::to_value(&page.committed.files[key]).unwrap()
                    );
                }
                assert!(body(&page, COPY).is_none());
            }
            let independent = body(&page, ROOT);
            if let Some(item) = independent {
                assert_eq!((item.request_count, item.input_tokens), (count, 11 * count));
                sibling_posts += 1;
            }
            let offered = body(&page, COPY).map(|item| (item.request_count, item.input_tokens));
            assert_eq!(
                page.scan.snapshots.len(),
                usize::from(independent.is_some()) + usize::from(offered.is_some())
            );
            let sibling = independent.is_some();
            println!("{name} stage={stage} page={visit} copy={offered:?} sibling={sibling}");
            let mut progress = e2_progress();
            if !page.scan.snapshots.is_empty() {
                offers.push(claude_upload(&page, &mut progress).0);
                accepted = offered.or(accepted);
            }
            // A sibling ACK must not advance a held copy's file offset.
            // Select the committable index using the original hold set.
            prior = with_scan_clock(now, || {
                let mut settled =
                    settle_completed_upload(page.index, &page.committed, &progress, &holds);
                settle_index_after_upload(&mut settled.index, &page.committed, &progress);
                accept_upload_context_acks_for_test(
                    &mut settled.index,
                    &page.scan.snapshots,
                    &progress.fresh_context_body_acks,
                );
                disk.commit(&page.cache, source, &mut settled.index)
            });
        }
        assert_eq!(sibling_posts, 1, "{name} {stage}");
        if stage == "union" {
            assert_eq!(accepted, Some((4, 100)));
        }
        // Separate visits beyond the ordinary growth probe interval.
        now += 7 * 60 * 60;
    }
    assert_eq!(accepted, Some((5, 100 + growth)));
    let prior = project(&mut c, source, prior);
    let quiet = with_scan_clock(now, || claude_page(&c, &disk.owner(source), prior));
    assert!(quiet.scan.snapshots.is_empty());
    receipt(name, &offers);
}

#[test]
fn new_live_member_of_stopped_session_does_not_block_the_census() {
    with_e2(|| {
        let mut c = Corpus::new("parked-live-name");
        let tree = c.base.join("extra/projects");
        let source = SnapshotSource::ClaudeCode;
        claude_file(&mut c, &tree, ROOT, &resumed(ROOT, &[A, B]), BORN);
        let id = register(&c, &tree, source);
        let initial = project(&mut c, source, ScanIndex::default());
        let mut first = claude_page(&c, &E2ScanFixture::default(), initial);
        accept_page(&mut first);
        stop(&c, &id);
        c.additional_roots.clear();
        let live = c.root(ROOT, &resumed(ROOT, &[A, B, C]));
        let prior = project(&mut c, source, first.index);
        let scanner = E2ScanFixture::default();
        let held = claude_page(&c, &scanner, prior);
        assert!(!scanner.paths().contains(&live));
        assert!(held.scan.census_complete);
        assert_eq!(held.scan.ownership_incomplete_file_count, 0);
        assert!(held.index.parked(live.to_str().unwrap()));
        assert!(held.scan.snapshots.is_empty());
    });
}

#[test]
fn returning_differently_named_contributor_requires_the_full_accepted_set() {
    for deleted in [false, true] {
        with_e2(|| {
            let mut c = Corpus::new("returning-content");
            let source = SnapshotSource::ClaudeCode;
            let tree = c.base.join("extra/projects");
            let left = c.root(ROOT, &resumed(ROOT, &[A, B, D]));
            let full = resumed(ROOT, &[A, B, C]) + &line(ROOT, "e", "2026-08-02T07:07:10Z", 10);
            let right = claude_file(&mut c, &tree, COPY, &full, BORN);
            let id = register(&c, &tree, source);
            let mut disk = Disk::new(&c);
            let initial = project(&mut c, source, ScanIndex::default());
            let mut first = claude_page(&c, &disk.owner(source), initial);
            assert_eq!(body(&first, ROOT).unwrap().request_count, 5);
            accept_page(&mut first);
            let mut index = disk.commit(&first.cache, source, &mut first.index);
            stop(&c, &id);
            c.additional_roots.clear();
            index = project(&mut c, source, index);
            assert!(index.parked(right.to_str().unwrap()));
            if deleted {
                fs::remove_file(&right).unwrap();
            } else {
                fs::write(&right, resumed(ROOT, &[A, B])).unwrap();
            }
            assert_ne!(id, register(&c, &tree, source));
            index.activate_effective_upload_body_witness_revision(3);
            assert!(index.re_owe_effective_upload_body_witness_revision(left.to_str().unwrap(), 2));
            for _ in 0..2 {
                index = project(&mut c, source, index);
                for path in [&left, &right] {
                    assert!(index.parked(path.to_str().unwrap()));
                }
                let mut held = claude_page(&c, &disk.owner(source), index);
                assert!(held.scan.snapshots.is_empty());
                assert!(held.index.files.contains_key(right.to_str().unwrap()));
                index = disk.commit(&held.cache, source, &mut held.index);
            }
            fs::write(&right, full + &line(ROOT, "f", "2026-08-02T07:08:10Z", 10)).unwrap();
            let mut recovered = vec![];
            for _ in 0..3 {
                index = project(&mut c, source, index);
                let mut page = claude_page(&c, &disk.owner(source), index);
                if let Some(item) = body(&page, ROOT) {
                    recovered.push(item.request_count);
                    accept_page(&mut page);
                }
                index = disk.commit(&page.cache, source, &mut page.index);
            }
            assert_eq!(recovered, [6]);
        });
    }
}

#[test]
fn post_rejoin_single_location_rewrites_and_deletes_normally() {
    for deleted in [false, true] {
        with_e2(|| {
            let mut c = Corpus::new("post-rejoin-single");
            let source = SnapshotSource::ClaudeCode;
            let tree = c.base.join("extra/projects");
            fs::create_dir_all(&tree).unwrap();
            let id = register(&c, &tree, source);
            stop(&c, &id);
            let empty = project(&mut c, source, ScanIndex::default());
            assert!(!e2_progress().history_parked(&empty));
            assert_ne!(id, register(&c, &tree, source));
            let path = claude_file(&mut c, &tree, ROOT, &resumed(ROOT, &[A, B, D]), BORN);
            let key = path.to_str().unwrap();
            let mut disk = Disk::new(&c);
            let initial = project(&mut c, source, empty);
            let mut first = claude_page(&c, &disk.owner(source), initial);
            assert_eq!(body(&first, ROOT).unwrap().request_count, 3);
            accept_page(&mut first);
            let saved = disk.commit(&first.cache, source, &mut first.index);
            assert!(saved.files.contains_key(key));
            assert!(!saved.upload_context_proof.request_contributions.is_empty());
            if deleted {
                fs::remove_file(&path).unwrap();
            } else {
                fs::write(&path, resumed(ROOT, &[A, B])).unwrap();
            }
            c.additional_roots.clear();
            let prior = project(&mut c, source, saved);
            assert!(!prior.parked(key));
            assert!(!e2_progress().history_parked(&prior));
            let scanner = disk.owner(source);
            let page = claude_page(&c, &scanner, prior);
            assert_eq!(page.index.files.contains_key(key), !deleted);
            if !deleted {
                assert!(scanner.paths().contains(&path));
            }
        });
    }
}
