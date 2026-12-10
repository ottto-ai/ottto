//! Route seams of the Tail store (`tail.rs`): staging in the route's state,
//! on-demand reads on the graph's session, and the cycle-exit commit.
use super::super::tail::{
    Collection, JobUpdate, Observation, PathCarry, SetAside, SetAsideCause, StagedFile, TailHead,
    TailStage,
};
use super::*;

/// Prepare-time carry: the original RAM graph stays old until COMMIT. The
/// ordinary save owns CAS merge, graph encoding, Tail movement and rollback.
pub(in crate::snapshots) fn carry_tail(
    index: &mut ScanIndex,
    to: &str,
    carry: PathCarry,
) -> Result<()> {
    let path = runtime_path(index)?.ok_or(Hold::ReloadRequired)?;
    let _owner = super::super::super::CheckpointLock::acquire(&path)?;
    let mut next = index.clone();
    with_save_session(
        &path,
        index.v2().persistence_v2.clone(),
        index.generation,
        |state, session, id| {
            let previous = match state.save_digests.take() {
                Some(previous) if !previous.links_only => previous,
                prior => {
                    let (committed, mut cx) = import::hydrate_context(&mut session.db)?;
                    let mut previous = import::baseline(&mut session.db, &committed, &mut cx)?;
                    if let Some(prior) = prior {
                        previous.copy_ownership.1.remember(&prior.copy_ownership.1);
                    }
                    session.cx = cx;
                    previous
                }
            };
            let moved = state.tail.carry_observation(to, &carry)?;
            typed_write(session, |session| {
                session.cx.carry = Some((to.to_owned(), carry));
                session.cx.tail = Some(moved);
                let saved = session.save_graph(&id, previous, &mut next);
                note_head_writes(state, std::mem::take(&mut session.cx.head_writes));
                let digests = saved?;
                session.stamp = session.db.stamp()?;
                state.save_digests = Some(digests);
                Ok(())
            })
        },
    )?
    .ok_or(Hold::ReloadRequired)?;
    *index = next;
    super::super::super::sampled_audit::renew_growth_claims(index, &path);
    Ok(())
}
/// Staged state never declines; a later completion of the file merges into it.
pub(in crate::snapshots) fn stage_tail(path: &Path, key: &str, file: StagedFile) -> Result<()> {
    with_state(path, |state| {
        state.tail.stage(key, file);
        Ok(())
    })
}
pub(in crate::snapshots) fn stage_job(path: &Path, key: &str, job: JobUpdate) -> Result<()> {
    with_state(path, |state| {
        state.tail.stage_job(key, job);
        Ok(())
    })
}

/// Files a save does not keep: their staged heads go, the committed ones stay.
pub(in crate::snapshots) fn unstage_tail(
    path: &Path,
    keys: impl IntoIterator<Item = String>,
) -> Result<()> {
    with_state(path, |state| {
        state.tail.unstage(keys);
        Ok(())
    })
}
/// This file's completion could not encode: its predecessor stays.
pub(in crate::snapshots) fn set_aside_tail(
    path: &Path,
    key: &str,
    cause: SetAsideCause,
) -> Result<()> {
    with_state(path, |state| {
        state.tail.set_aside(key, cause);
        Ok(())
    })
}
/// `keys`: files a complete census proved absent, or whose stored state is void.
/// The next save deletes their rows; anything staged for them is dropped, and a
/// later `Reset` stage of a key cancels its retirement. No sweep or age ever
/// supplies this list.
pub(in crate::snapshots) fn retire_tail(
    path: &Path,
    keys: impl IntoIterator<Item = String>,
) -> Result<()> {
    with_state(path, |state| {
        state.tail.retire(keys);
        Ok(())
    })
}
/// The head this pass staged on `path` for `key`, not yet committed.
#[cfg(test)]
pub(in crate::snapshots) fn staged_head_for_test(path: &Path, key: &str) -> Option<(u32, Vec<u8>)> {
    with_state(path, |state| Ok(state.tail.staged_head(key))).unwrap()
}
/// A debt-only change of one file, committed with the next save or at exit; a
/// later one of the same file before then replaces it. It never publishes the
/// file's graph progress and never clears its marker.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the Tail debt owner (G7) calls this")
)]
pub(in crate::snapshots) fn observe_tail(
    path: &Path,
    key: &str,
    observation: Observation,
) -> Result<()> {
    with_state(path, |state| {
        state.tail.observe(key, observation);
        Ok(())
    })
}
/// `observe_tail` for many files at once: one stage report, not one per file.
pub(in crate::snapshots) fn observe_tails(
    path: &Path,
    observations: Vec<(String, Observation)>,
) -> Result<()> {
    with_state(path, |state| {
        state.tail.observe_all(observations);
        Ok(())
    })
}
/// Source withdrawal or a foreign scope: every Tail row of `keys`, debt included,
/// is erased with the next save. A file that still held unaccepted revisions
/// adds one to `tail_discovery.deleted_unaccepted_files` and contributes its
/// oldest known change to `deleted_unaccepted_oldest_at`; `index` saves both.
pub(in crate::snapshots) fn erase_tail(
    path: &Path,
    index: &mut ScanIndex,
    keys: impl IntoIterator<Item = String>,
) -> Result<()> {
    for key in keys {
        let committed = read_txn(index, |tx| {
            super::super::tail::erasure_debt(tx, key.as_bytes())
        })?
        .0;
        let (counted, oldest) = with_state(path, |state| Ok(state.tail.erase(&key, committed)))?;
        if counted {
            let discovery = &mut index.tail_discovery;
            discovery.deleted_unaccepted_files =
                discovery.deleted_unaccepted_files.saturating_add(1);
            discovery.deleted_unaccepted_oldest_at = discovery
                .deleted_unaccepted_oldest_at
                .into_iter()
                .chain(oldest)
                .min();
        }
    }
    Ok(())
}
#[cfg(test)]
thread_local! {
    /// This test thread's `load_head` calls, and the 1-based call that fails.
    pub(in crate::snapshots) static LOAD_HEAD_CALLS: std::cell::Cell<(usize, Option<usize>)> =
        const { std::cell::Cell::new((0, None)) };
}
/// One file's committed head, on the graph's authenticated session; no page is
/// visited. A future revision holds; a lower one is the caller's to decide.
pub(in crate::snapshots) fn load_head(
    index: &ScanIndex,
    key: &str,
    revision: u32,
) -> Result<Option<TailHead>> {
    #[cfg(test)]
    {
        let (calls, fail) = LOAD_HEAD_CALLS.get();
        LOAD_HEAD_CALLS.set((calls + 1, fail));
        ensure!(fail != Some(calls + 1), "injected load_head failure");
    }
    read_txn_at(index, |tx, stamp| {
        super::super::tail::load_head(tx, key.as_bytes(), revision, stamp.0)
    })
}
/// Full admission needs no reduction pages. Bind the cutoff and common head
/// to the same authenticated graph generation.
pub(in crate::snapshots) fn load_job_head(
    index: &ScanIndex,
    key: &str,
    revision: u32,
) -> Result<(Option<TailHead>, Option<u64>)> {
    read_txn_at(index, |tx, stamp| {
        let head = tail::load_head(tx, key.as_bytes(), revision, stamp.0)?;
        Ok((head, kinds::job_template_since(tx)?))
    })
}
pub(in crate::snapshots) fn carried_sessions(index: &ScanIndex, keys: &[&str]) -> Option<Carriers> {
    let path = runtime_path(index).ok()??;
    let runtime = index.v2().persistence_v2.as_ref()?;
    with_state(&path, |s| {
        let session = runtime.session.lock().map_err(|_| Hold::DbUnavailable)?;
        let session = session.as_ref().ok_or(Hold::ReloadRequired)?;
        ensure!(
            !session.reload && !session.db.reload_required(),
            Hold::ReloadRequired
        );
        let baseline = s.save_digests.as_ref();
        Ok(baseline.map(|b| b.copy_ownership.sessions(index, keys)))
    })
    .ok()?
}
/// A kind of RAM cache that keeps facts derived from committed heads. Each
/// kind has its own head-write log on a route, so one kind's take never
/// drains another's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::snapshots) enum HeadLogConsumer {
    /// The Codex header inventory's durable facts.
    Inventory,
    /// The Codex fresh-data probe's settled answers.
    FreshProbe,
}
impl HeadLogConsumer {
    fn slot(self) -> usize {
        match self {
            Self::Inventory => 0,
            Self::FreshProbe => 1,
        }
    }
}
/// Files whose committed head a commit may have changed since `consumer`'s
/// last call for `kind`. `None` (its first call, another consumer's of the
/// same kind since, or a new session): any head may have.
pub(in crate::snapshots) fn take_head_writes(
    path: &Path,
    kind: HeadLogConsumer,
    consumer: usize,
) -> Result<Option<Vec<String>>> {
    with_state(path, |state| {
        let previous = state.head_writes[kind.slot()].replace((consumer, BTreeSet::new()));
        Ok(previous
            .filter(|(owner, _)| *owner == consumer)
            .map(|(_, keys)| {
                keys.into_iter()
                    .map(|key| String::from_utf8_lossy(&key).into_owned())
                    .collect()
            }))
    })
}
#[cfg(test)]
pub(in crate::snapshots) fn load_tail(
    index: &ScanIndex,
    key: &str,
    head: &TailHead,
    visit: impl FnMut(Collection, u64, Vec<u8>) -> Result<()>,
) -> Result<()> {
    load_tail_pages(index, key, head, |_| true, visit)
}

/// Stream the selected collections from the head's generation in one short read transaction.
pub(in crate::snapshots) fn load_tail_pages(
    index: &ScanIndex,
    key: &str,
    head: &TailHead,
    include: impl Fn(Collection) -> bool,
    mut visit: impl FnMut(Collection, u64, Vec<u8>) -> Result<()>,
) -> Result<()> {
    // The read and its report after the transaction are the route's.
    let _route = index
        .v2()
        .persistence_v2
        .as_ref()
        .map(|runtime| runtime.routed());
    let started = Instant::now();
    let mut bytes = 0u64;
    read_txn_at(index, |tx, stamp| {
        super::super::tail::load_pages(
            tx,
            key.as_bytes(),
            head,
            stamp.0,
            include,
            &mut |collection, page, value: Vec<u8>| {
                bytes = bytes.saturating_add(value.len() as u64);
                visit(collection, page, value)
            },
        )
    })?;
    telemetry::tail_load(started.elapsed().as_millis(), bytes);
    Ok(())
}
/// `head`'s revisions by id, one short read transaction; same outcomes as
/// `load_tail`, and a metadata-only head has them too.
pub(in crate::snapshots) fn load_revisions(
    index: &ScanIndex,
    key: &str,
    head: &TailHead,
    mut visit: impl FnMut(u64, Vec<u8>) -> Result<()>,
) -> Result<()> {
    read_txn_at(index, |tx, stamp| {
        super::super::tail::load_revisions(tx, key.as_bytes(), head, stamp.0, &mut visit)
    })
}
/// The route of `index`'s live session, for a caller holding only the graph:
/// `None` for a v1 graph, which has no Tail store.
pub(in crate::snapshots) fn tail_route_path(
    index: &ScanIndex,
) -> Result<Option<std::path::PathBuf>> {
    runtime_path(index)
}
/// Every key with a committed head, this route's graph generation, keys only.
pub(in crate::snapshots) fn tail_head_keys(
    index: &ScanIndex,
) -> Result<std::collections::BTreeSet<String>> {
    Ok(read_txn(index, super::super::tail::head_keys)?.0)
}
pub(in crate::snapshots) fn tail_set_aside(
    index: &ScanIndex,
    key: &str,
) -> Result<Option<SetAside>> {
    Ok(read_txn(index, |tx| {
        super::super::tail::read_set_aside(tx, key.as_bytes())
    })?
    .0)
}

/// Normal cycle exit: a stage no later save will carry gets one Tail-only commit.
/// On `Err` the stage stays for the pass owner's drop. No external effect follows.
pub(super) fn commit_at_exit(path: &Path, runtime: &std::sync::Weak<Runtime>) -> Result<()> {
    if with_state(path, |state| Ok(state.tail.is_empty()))? {
        return Ok(());
    }
    exit_commit(path, runtime)
}
/// The pass owner's drop never writes, unwinding or not: whatever is left is
/// dropped and counted, its next read replaying from the previous head.
pub(super) fn discard_at_exit(path: &Path) {
    let _ = with_state(path, |state| {
        let dropped = std::mem::take(&mut state.tail);
        if !dropped.is_empty() {
            telemetry::event(
                "tail_stage_dropped",
                &serde_json::json!({"files": dropped.files(), "bytes": dropped.bytes()}),
            );
        }
        Ok(())
    });
}
/// The claim owner's boundaries: owner lock, session checks, ACK recovery, then
/// G authenticated before BEGIN IMMEDIATE. The session's stamp is the lineage:
/// only a confirmed G+1 promotes it, so stale siblings at G then refuse.
fn exit_commit(path: &Path, runtime: &std::sync::Weak<Runtime>) -> Result<()> {
    let runtime = runtime.upgrade().ok_or(Hold::ReloadRequired)?;
    let _route = runtime.routed();
    let _owner = super::super::super::CheckpointLock::acquire(path)?;
    let expected = runtime
        .session
        .lock()
        .map_err(|_| Hold::DbUnavailable)?
        .as_ref()
        .ok_or(Hold::ReloadRequired)?
        .stamp
        .0;
    let _save_window = telemetry::Window::begin("save");
    with_save_session(path, Some(runtime), expected, |state, session, id| {
        typed_write(session, |session| {
            let committed =
                super::super::tail::commit_exit(&mut session.db, &id, expected, &state.tail);
            let written = state.tail.touched().cloned().collect::<Vec<_>>();
            note_head_writes(state, written);
            committed?;
            session.stamp = session.db.stamp()?;
            state.save_digests = None;
            state.tail = TailStage::default();
            Ok(())
        })
    })?
    .ok_or_else(|| Hold::ReloadRequired.into())
}
