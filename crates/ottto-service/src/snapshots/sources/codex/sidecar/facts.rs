//! RAM-only home facts; acquisition is separate from ordered per-pass merging.
use super::*;
use crate::codex_scan_diagnostics::{LoaderEvidence, LoaderStage};
use crate::heap_layout_bound::{Counter, HeapLayoutBound};
use crate::local_resource_diagnostics::stage_memory;

type ThreadRows = Vec<(String, Shared<CodexStateThread>)>;
type TitleRows = Vec<(String, Option<String>)>;
type CreatedRows = Vec<(String, Option<String>)>;

#[derive(Clone, Default)]
pub(in crate::snapshots) struct RawRows {
    pub titles: TitleRows,
    pub threads: ThreadRows,
    pub created: CreatedRows,
    pub edges: Option<Vec<(String, String)>>,
    pub edges_complete: bool,
    pub history: Vec<(String, i64, i64)>,
    pub index: CreatedRows,
    pub evidence: [LoaderEvidence; 5],
}
impl std::fmt::Debug for RawRows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RawSidecarRows")
    }
}

#[derive(Default)]
pub(in crate::snapshots) struct SidecarFacts {
    pub homes:
        StampedFacts<PathBuf, Arc<sources::codex::root_copies::RootSidecar>, [SourceStamp; 3]>,
    heap_bytes: usize,
}
impl HeapLayoutBound for SidecarFacts {
    fn heap_bound(&self, c: &mut Counter) -> Option<()> {
        c.add(self.heap_bytes)
    }
}

pub(in crate::snapshots) fn capture(root: &Path) -> [Option<SourceStamp>; 3] {
    [
        SourceStamp::capture_sqlite(&root.join("state_5.sqlite")),
        SourceStamp::capture_sqlite(&root.join("thread_history_1.sqlite")),
        SourceStamp::capture_file(&root.join("session_index.jsonl")).ok(),
    ]
}
fn witness(stamps: &[Option<SourceStamp>; 3]) -> Option<[SourceStamp; 3]> {
    Some([stamps[0].clone()?, stamps[1].clone()?, stamps[2].clone()?])
}

/// The Codex adapter's field of the open prepare scope: heap of the sidecar
/// facts this load read from disk, every reloaded home and a cold fallback
/// load included. Absent when any reloaded home's charge is unknown.
const RELOAD_HEAP_BYTES: &str = "codex_sidecar_reload_heap_bytes";

impl SidecarFacts {
    pub fn load(&mut self, roots: &[PathBuf]) -> CodexTitleMetadata {
        // The charge walks each reloaded home: only inside a prepare.
        let mut reload_bytes = stage_memory::active().then_some(0);
        let metadata = self.load_charged(roots, &mut reload_bytes);
        if let Some(bytes) = reload_bytes {
            stage_memory::adapter_count(RELOAD_HEAP_BYTES, bytes);
        }
        metadata
    }
    /// `load`, adding each reloaded home's charge to `reload_bytes` while it
    /// is known; one unknown charge makes the sum unknown.
    fn load_charged(
        &mut self,
        roots: &[PathBuf],
        reload_bytes: &mut Option<u64>,
    ) -> CodexTitleMetadata {
        let listed = roots
            .iter()
            .filter_map(|root| root.parent().map(Path::to_path_buf))
            .collect::<BTreeSet<_>>();
        let before = listed
            .iter()
            .map(|home| (home.clone(), capture(home)))
            .collect::<BTreeMap<_, _>>();
        let kept = self.homes.kept.len();
        let cause = reload_cause(&before, &self.homes.kept);
        self.homes.retain_listed(&listed);
        // Each home is reused while its own stamps match; the others reload.
        let mut reused = BTreeSet::new();
        let mut after = BTreeMap::new();
        let mut loaded = BTreeMap::new();
        for home in &listed {
            let raw = match (witness(&before[home]), self.homes.kept.get(home)) {
                (Some(now), Some((old, facts))) if now.same(old) => {
                    reused.insert(home.clone());
                    facts.clone()
                }
                _ => {
                    let (facts, witness) = load_home(home, &before[home]);
                    after.insert(home.clone(), witness);
                    // Charged as `charge_homes` charges a kept home.
                    *reload_bytes = reload_bytes.and_then(|sum| {
                        let bytes = crate::heap_layout_bound::completed_bound(&facts, usize::MAX)?;
                        Some(sum.saturating_add(bytes as u64))
                    });
                    Arc::new(facts)
                }
            };
            loaded.insert(home.clone(), raw);
        }
        // The exact kept group: nothing reloaded, added or removed.
        let exact = kept == listed.len() && reused.len() == listed.len();
        let cause = if exact { ("", [0; 3]) } else { cause };
        let mut metadata = CodexTitleMetadata::merge_roots(loaded, &reused);
        metadata.compact_titles();
        // A reused home's views and title prefixes are exact only while the
        // merged pass has no identity conflict and its title inputs are
        // unchanged. Otherwise drop every kept home and load this pass cold
        // once: with nothing kept, nothing is reused or checked again.
        if !exact && !reused.is_empty() {
            let fallback = if !metadata.identity_conflicts.is_empty() {
                "conflict"
            } else if reused.iter().any(|home| {
                let facts = &metadata.root_sidecars[home];
                let now = title_inputs(&metadata.titles, &metadata.state_created_threads, facts);
                facts.title_inputs != now
            }) {
                "title_inputs"
            } else {
                ""
            };
            if !fallback.is_empty() {
                self.homes.kept.clear();
                // The fallback's reloads add to this round's.
                let mut metadata = self.load_charged(roots, reload_bytes);
                let d = &mut metadata.local_diagnostics;
                (d.sidecar_reload_cause, d.sidecar_changed_homes) = (fallback, cause.1);
                return metadata;
            }
        }
        let d = &mut metadata.local_diagnostics;
        (d.sidecar_reload_cause, d.sidecar_changed_homes) = cause;
        if !exact {
            // Both complete flags already imply no identity conflict.
            if !metadata.state_census_incomplete
                && !metadata.sidecar_census_incomplete
                && metadata.identity_conflicts.is_empty()
            {
                let (titles, created) = (&metadata.titles, &metadata.state_created_threads);
                for (home, facts) in &mut metadata.root_sidecars {
                    if reused.contains(home) {
                        continue;
                    }
                    if let Some(unique) = Arc::get_mut(facts) {
                        // The views hold these rows' merged result.
                        unique.raw.threads = Vec::new();
                        unique.raw.history = Vec::new();
                        unique.title_inputs = title_inputs(titles, created, unique);
                    }
                    // The helper consumes the captures already made around
                    // acquisition; compaction must finish before sharing.
                    // An unstamped or changed home is dropped, not kept.
                    let mut stamps = [witness(&before[home]), after[home].clone()].into_iter();
                    let _: Result<_, std::convert::Infallible> = self.homes.reuse_or_load(
                        home.clone(),
                        || {
                            stamps
                                .next()
                                .flatten()
                                .ok_or_else(|| std::io::Error::other("noncacheable sidecar"))
                        },
                        || Ok(facts.clone()),
                    );
                }
            } else {
                self.homes.kept.clear();
            }
            if self.homes.kept.len() != listed.len() {
                metadata.local_diagnostics.sidecar_keep_declined =
                    keep_declined(&metadata, &before, &after);
            }
            self.charge_homes();
        }
        metadata
    }

    /// The kept homes' heap, as charged on their last insertion.
    pub(in crate::snapshots) fn heap_bytes(&self) -> usize {
        self.heap_bytes
    }

    fn charge_homes(&mut self) {
        // Charge immutable entry heaps only on insertion/replacement.
        self.heap_bytes = self
            .homes
            .kept
            .iter()
            .fold(0usize, |total, (home, (stamp, facts))| {
                let facts = crate::heap_layout_bound::completed_bound(&**facts, usize::MAX)
                    .unwrap_or(usize::MAX);
                let stamp = stamp
                    .iter()
                    .map(|stamp| match stamp {
                        SourceStamp::Sqlite { target, .. } => target.capacity(),
                        _ => 0,
                    })
                    .sum::<usize>();
                total
                    .saturating_add(home.capacity())
                    .saturating_add(stamp)
                    .saturating_add(
                        crate::heap_layout_bound::tree_node_bytes::<
                            PathBuf,
                            (
                                [SourceStamp; 3],
                                Arc<sources::codex::root_copies::RootSidecar>,
                            ),
                        >()
                        .unwrap_or(usize::MAX),
                    )
                    .saturating_add(facts)
                    .saturating_add(2 * std::mem::size_of::<usize>())
            });
    }
}

type Captured = BTreeMap<PathBuf, [Option<SourceStamp>; 3]>;

/// Content-free cause of a pass that is not the exact kept group: no home
/// kept, another roster, or per input the sorted-roster positions (below 64)
/// of changed homes. A cold fallback (`load`) replaces the cause with
/// `conflict` or `title_inputs` and keeps these positions.
fn reload_cause<F>(
    before: &Captured,
    kept: &BTreeMap<PathBuf, ([SourceStamp; 3], F)>,
) -> (&'static str, [u64; 3]) {
    let mut homes = [0u64; 3];
    if kept.is_empty() {
        return ("not_kept", homes);
    }
    if !before.keys().eq(kept.keys()) {
        return ("roster_changed", homes);
    }
    for (position, (home, now)) in before.iter().enumerate() {
        for (input, (now, old)) in now.iter().zip(&kept[home].0).enumerate() {
            if position < 64 && !now.as_ref().is_some_and(|now| now.same(old)) {
                homes[input] |= 1 << position;
            }
        }
    }
    ("stamp_changed", homes)
}

/// Why a loaded group is not kept, in the order the keep condition checks.
fn keep_declined(
    metadata: &CodexTitleMetadata,
    before: &Captured,
    after: &BTreeMap<PathBuf, Option<[SourceStamp; 3]>>,
) -> &'static str {
    if metadata.state_census_incomplete || metadata.sidecar_census_incomplete {
        "incomplete"
    } else if !metadata.identity_conflicts.is_empty() {
        "conflict"
    } else if after.iter().any(
        |(home, after)| matches!((witness(&before[home]), after), (Some(b), Some(a)) if !b.same(a)),
    ) {
        "changed_during_load"
    } else {
        "unstamped"
    }
}

fn observe(result: &Result<()>, open: SidecarOpenCounts) -> LoaderEvidence {
    let mut evidence = LoaderEvidence::default();
    evidence.observe_root(result, open, false, "");
    evidence
}

fn finish<T: Default>(result: Result<T>, counts: SidecarOpenCounts) -> (T, LoaderEvidence) {
    match result {
        Ok(value) => (value, observe(&Ok(()), counts)),
        Err(error) => (T::default(), observe(&Err(error), counts)),
    }
}

fn load_home(
    home: &Path,
    before: &[Option<SourceStamp>; 3],
) -> (
    sources::codex::root_copies::RootSidecar,
    Option<[SourceStamp; 3]>,
) {
    let mut facts = sources::codex::root_copies::RootSidecar::default();
    let raw = &mut facts.raw;
    let mut after: [Option<SourceStamp>; 3] = [None, None, None];
    let state_path = home.join("state_5.sqlite");
    if state_path.exists() {
        let mut counts = SidecarOpenCounts::default();
        match open_codex_sidecar_database(&state_path, &mut counts, before[0].as_ref()) {
            Err(error) => {
                let result = Err(error);
                for evidence in &mut raw.evidence[..3] {
                    *evidence = observe(&result, counts);
                }
            }
            Ok(read) => {
                match read.read(thread_rows) {
                    Err(error) => {
                        let result = Err(error);
                        for evidence in &mut raw.evidence[..3] {
                            *evidence = observe(&result, counts);
                        }
                    }
                    Ok((titles, threads, created)) => {
                        let created_ok = created.is_ok();
                        (raw.titles, raw.evidence[0]) = finish(titles, counts);
                        (raw.threads, raw.evidence[1]) =
                            finish(threads, SidecarOpenCounts::default());
                        (raw.created, raw.evidence[2]) =
                            finish(created, SidecarOpenCounts::default());
                        if created_ok {
                            let edges = read.read(|db| {
                                let columns = sqlite_table_columns(db, "thread_spawn_edges")?;
                                if !columns.contains("parent_thread_id") || !columns.contains("child_thread_id") { return Ok(None); }
                                census_rows(db, "SELECT parent_thread_id, child_thread_id FROM thread_spawn_edges", "Codex spawn-edge census", |row| Ok((row.get(0)?, row.get(1)?))).map(Some)
                            });
                            raw.edges_complete = edges.is_ok();
                            if edges.is_ok() {
                                raw.edges = edges.unwrap_or_default();
                            } else {
                                raw.evidence[2] =
                                    observe(&edges.map(|_| ()), SidecarOpenCounts::default());
                            }
                        }
                    }
                }
                after[0] = read.after_stamp();
            }
        }
    } else {
        for evidence in &mut raw.evidence[..3] {
            *evidence = observe(&Ok(()), SidecarOpenCounts::default());
        }
        raw.edges_complete = true;
        after[0] = SourceStamp::capture_sqlite(&state_path);
    }
    let path = home.join("thread_history_1.sqlite");
    let mut counts = SidecarOpenCounts::default();
    let result = if path.exists() {
        open_codex_sidecar_database(&path, &mut counts, before[1].as_ref()).and_then(|read| {
            let result = read.read(history_rows);
            after[1] = read.after_stamp();
            raw.history = result?;
            Ok(())
        })
    } else {
        after[1] = SourceStamp::capture_sqlite(&path);
        Ok(())
    };
    raw.evidence[3] = observe(&result, counts);
    let path = home.join("session_index.jsonl");
    let result = index_rows(&path, &mut raw.index);
    raw.evidence[4] = observe(&result, SidecarOpenCounts::default());
    after[2] = SourceStamp::capture_file(&path).ok();
    // Preserve the existing checked integer conversion boundary.
    let result = apply_extents(
        history_extents(&raw.history),
        &mut BTreeMap::new(),
        &mut BTreeSet::new(),
    );
    if result.is_err() {
        raw.evidence[3] = observe(&result, counts);
    }
    for outcome in &mut raw.evidence[..3] {
        outcome.absent_roots = u32::from(matches!(&after[0], Some(SourceStamp::Absent)));
    }
    raw.evidence[3].absent_roots = u32::from(matches!(&after[1], Some(SourceStamp::Absent)));
    raw.evidence[4].absent_roots = u32::from(matches!(&after[2], Some(SourceStamp::Absent)));
    let complete = raw.evidence.iter().all(|outcome| outcome.failed_roots == 0);
    let witness = complete
        .then(|| Some([after[0].take()?, after[1].take()?, after[2].take()?]))
        .flatten();
    (facts, witness)
}

pub(super) fn history_rows(db: &Connection) -> Result<Vec<(String, i64, i64)>> {
    let columns = sqlite_table_columns(db, "thread_history_projection_state")?;
    if columns.is_empty() {
        return Ok(Vec::new());
    }
    if ![
        "thread_id",
        "next_rollout_byte_offset",
        "next_rollout_ordinal",
    ]
    .iter()
    .all(|column| columns.contains(*column))
    {
        return Err(anyhow::Error::new(IncompleteShape));
    }
    census_rows(db, "SELECT thread_id, next_rollout_byte_offset, next_rollout_ordinal FROM thread_history_projection_state", "Codex rollout-extent census", |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
}

fn index_rows(path: &Path, rows: &mut CreatedRows) -> Result<()> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut invalid = false;
    let report = read_bounded_jsonl_lines(BufReader::new(file), |value| {
        if let Some(id) = codex_identity_at(value, &["id"]) {
            rows.push((
                id,
                string_at(value, &["thread_name"])
                    .or_else(|| string_at(value, &["title"]))
                    .or_else(|| string_at(value, &["name"])),
            ));
        } else {
            invalid = true;
        }
    })?;
    if invalid || !report.complete() {
        return Err(anyhow::Error::new(IncompleteShape));
    }
    Ok(())
}

/// Evaluate membership with SQLite itself, then stage/decode each sub-census
/// independently. A bad title or thread row discards only its own complete-query effects.
fn thread_rows(
    db: &Connection,
) -> Result<(Result<TitleRows>, Result<ThreadRows>, Result<CreatedRows>)> {
    let columns = sqlite_table_columns(db, "threads")?;
    let complete = [
        columns.contains("id") && columns.contains("title"),
        columns.contains("id") && columns.contains("tokens_used"),
        ["id", "thread_source", "first_user_message"]
            .iter()
            .all(|c| columns.contains(*c)),
    ];
    let mut statuses: [Result<()>; 3] = std::array::from_fn(|i| {
        if complete[i] {
            Ok(())
        } else {
            Err(anyhow::Error::new(IncompleteShape))
        }
    });
    if !complete[0] {
        statuses[0] = db
            .prepare("SELECT id, title FROM threads WHERE title IS NOT NULL AND title != ''")
            .context(LoaderStage::Prepare)
            .map(|_| ());
    }
    let fields = [
        "id",
        "title",
        "tokens_used",
        "archived",
        "created_at",
        "updated_at",
        "created_at_ms",
        "updated_at_ms",
        "model",
        "rollout_path",
    ]
    .iter()
    .map(|column| {
        sqlite_select_expr(
            &columns,
            column,
            if *column == "archived" { "0" } else { "NULL" },
        )
    })
    .collect::<Vec<_>>();
    let sql = format!(
        "SELECT {}, {}, {}, {}, {} FROM threads",
        fields.join(", "),
        if complete[0] {
            "CASE WHEN title IS NOT NULL AND title != '' THEN 1 ELSE 0 END"
        } else {
            "0"
        },
        if complete[1] {
            "CASE WHEN tokens_used > 0 THEN 1 ELSE 0 END"
        } else {
            "0"
        },
        if complete[2] {
            "CASE WHEN thread_source = 'agent_created_thread' THEN 1 ELSE 0 END"
        } else {
            "0"
        },
        if complete[2] {
            "CASE WHEN thread_source = 'agent_created_thread' THEN first_user_message END"
        } else {
            "NULL"
        }
    );
    let mut statement = db.prepare(&sql).context(LoaderStage::Prepare)?;
    let mut rows = statement.query([]).context(LoaderStage::Query)?;
    let (mut titles, mut threads, mut created) = (Vec::new(), Vec::new(), Vec::new());
    while let Some(row) = rows.next().context(LoaderStage::Row)? {
        if statuses[0].is_ok() && row.get::<_, i64>(10)? != 0 {
            statuses[0] = (|| -> rusqlite::Result<()> {
                titles.push((
                    row.get(0)?,
                    normalize_display_title(row.get(1)?, "session_index"),
                ));
                Ok(())
            })()
            .context(LoaderStage::Row);
        }
        if statuses[1].is_ok() && row.get::<_, i64>(11)? != 0 {
            statuses[1] = (|| -> rusqlite::Result<()> {
                threads.push((
                    row.get(0)?,
                    Shared::from(CodexStateThread {
                        title: row.get(1)?,
                        tokens_used: non_negative_i64_to_u64(row.get(2)?),
                        archived: row.get::<_, i64>(3)? != 0,
                        created_at: codex_state_timestamp(row.get(6)?, row.get(4)?),
                        updated_at: codex_state_timestamp(row.get(7)?, row.get(5)?),
                        model: row.get(8)?,
                        rollout_path: row.get(9)?,
                        ..Default::default()
                    }),
                ));
                Ok(())
            })()
            .context(LoaderStage::Row);
        }
        if statuses[2].is_ok() && row.get::<_, i64>(12)? != 0 {
            statuses[2] = (|| -> rusqlite::Result<()> {
                created.push((row.get(0)?, row.get(13)?));
                Ok(())
            })()
            .context(LoaderStage::Row);
        }
    }
    let [title, thread, create] = statuses;
    Ok((
        title.map(|_| titles),
        thread.map(|_| threads),
        create.map(|_| created),
    ))
}

crate::heap_layout_bound::fields!(RawRows; titles, threads, created, edges, edges_complete, history, index, evidence);
