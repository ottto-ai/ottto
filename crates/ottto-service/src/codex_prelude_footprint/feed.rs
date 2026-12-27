use super::*;
use crate::context_footprint::FootprintInputs;
use crate::heap_layout_bound::{Counter, HeapLayoutBound};
use crate::snapshots::line_delivery::{
    DeliveryEnd, DeliveryMode, FileView, LineObserver, PhysicalLine, Want,
};
use crate::transcript_acquisition::FileObject;
use std::collections::HashMap;
use std::mem::{align_of, size_of};
use std::sync::{Arc, Mutex, MutexGuard};
const STALE: Duration = Duration::from_secs(14 * 86400);
const FEED_BYTES: usize = 4 * 1024 * 1024;
const ROOT_BYTES: usize = 16 * 1024;
const AGENTS_BYTES: usize = 128 * 1024;
const SKILLS_BYTES: usize = 96 * 1024;
const OBSERVER_BYTES: usize =
    crate::snapshots::line_delivery::checked_observer_heap_bytes(256 * 1024);

/// In increasing order of restriction. Tails keep the strongest observation
/// for this start. A shared root affects only the optional login fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum StartStatus {
    Ready,
    SharedRoot,
    /// A text is over its cap, or Codex names a skill list the start doesn't
    /// show. Its sizes aren't known, so nothing of the start is sent.
    Capped,
}

// The common case keeps the original PathBuf layout and feed capacity.
// A confirmed start alone pays for its capture id.
enum CapturedHome {
    Existing(PathBuf),
    Confirmed(Box<(PathBuf, [u8; 39])>),
}
impl From<PathBuf> for CapturedHome {
    fn from(path: PathBuf) -> Self {
        Self::Existing(path)
    }
}
impl CapturedHome {
    fn path(&self) -> &PathBuf {
        match self {
            Self::Existing(p) => p,
            Self::Confirmed(c) => &c.0,
        }
    }
    fn registration(&self) -> Option<[u8; 39]> {
        match self {
            Self::Existing(_) => None,
            Self::Confirmed(c) => Some(c.1),
        }
    }
    fn capacity(&self) -> usize {
        self.path().capacity()
            + match self {
                Self::Existing(_) => 0,
                Self::Confirmed(c) => std::mem::size_of_val(c.as_ref()) + align_of::<PathBuf>(),
            }
    }
}

pub(super) type Start = (
    FileObject,
    CodexPrelude,
    PathBuf,
    StartStatus,
    SystemTime,
    SkillTokenCounts,
    Option<[u8; 39]>,
);
type Scopes = Vec<(String, String)>;
#[derive(Default)]
pub(crate) struct CodexPreludeFeed(Mutex<Feed>, Arc<FootprintInputs>);
impl std::fmt::Debug for CodexPreludeFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CodexPreludeFeed(..)")
    }
}
#[derive(Default)]
struct Feed {
    files: Vec<(FileObject, Entry)>,
    positions: HashMap<FileObject, usize>,
    table_slots: usize,
    payload_bytes: usize,
    scope_bytes: usize,
    scopes: Vec<(String, String)>,
    evicted: u64,
    text_capped: u64,
    unseen: u64,
    gaps: u64,
    root_missing: u64,
}
struct Entry {
    bytes: usize,
    home: CapturedHome,
    mtime: SystemTime,
    state: State,
}
enum State {
    Pending(Box<Observation>),
    Done(Box<CodexPrelude>, StartStatus, SkillTokenCounts),
    Unseen,
}
struct Observation {
    parser: CodexPreludeParser,
    rows: usize,
    next: u64,
    terminal: bool,
    status: StartStatus,
    names_skills: bool,
    skill_tokens: SkillTokenCounts,
}
impl Entry {
    fn heap_bytes(&self) -> usize {
        let mut c = Counter::new(usize::MAX);
        let bound = match &self.state {
            State::Pending(o) => c
                .add(size_of::<Observation>() + align_of::<Observation>())
                .and_then(|_| o.parser.heap_bound(&mut c))
                .and_then(|_| o.skill_tokens.heap_bound(&mut c)),
            State::Done(p, _, tokens) => {
                p.heap_bound(&mut c).and_then(|_| tokens.heap_bound(&mut c))
            }
            State::Unseen => Some(()),
        };
        self.home
            .capacity()
            .saturating_add(bound.map_or(usize::MAX, |_| c.bytes))
    }
}
impl Feed {
    fn bytes(&self) -> usize {
        size_of::<Self>() + 64 + self.payload_bytes + self.scope_bytes
            + self.files.capacity() * size_of::<(FileObject, Entry)>()
            // High-water includes tombstones and rebuild overlap.
            + self.table_slots * (size_of::<(FileObject, usize)>() + 32) * 2
    }
    fn rebuild(&mut self) {
        self.positions.clear();
        self.positions
            .extend(self.files.iter().enumerate().map(|(i, (id, _))| (*id, i)));
        if self.table_slots > 2 * self.files.len() + 8 {
            self.positions.shrink_to_fit();
            self.table_slots = self.positions.capacity();
        }
        if self.files.capacity() > 2 * self.files.len() + 8 {
            self.files.shrink_to_fit();
        }
    }
    fn take(&mut self, object: FileObject) -> Option<Entry> {
        let i = self.positions.remove(&object)?;
        let (_, entry) = self.files.swap_remove(i);
        if let Some((id, _)) = self.files.get(i) {
            self.positions.insert(*id, i);
        }
        self.payload_bytes -= entry.bytes;
        Some(entry)
    }
    fn put(&mut self, file: &FileView, home: impl Into<CapturedHome>, state: State) {
        self.take(file.object);
        let mut entry = Entry {
            bytes: 0,
            home: home.into(),
            mtime: file.mtime.unwrap_or(SystemTime::UNIX_EPOCH),
            state,
        };
        entry.bytes = entry.heap_bytes();
        let growth = usize::from(self.files.len() == self.files.capacity())
            * self.files.capacity().max(4)
            * size_of::<(FileObject, Entry)>()
            + usize::from(self.positions.len() == self.positions.capacity())
                * self.table_slots.max(4)
                * (size_of::<(FileObject, usize)>() + 32)
                * 2;
        let extra = entry.bytes.saturating_add(growth);
        self.trim(extra);
        let refused = self.bytes().saturating_add(extra) > FEED_BYTES
            || self.positions.try_reserve(1).is_err();
        self.table_slots = self.table_slots.max(self.positions.capacity());
        if refused || self.files.try_reserve(1).is_err() {
            self.evicted += 1;
            return;
        }
        self.payload_bytes += entry.bytes;
        self.positions.insert(file.object, self.files.len());
        self.files.push((file.object, entry));
        if self.table_slots > 2 * self.files.len() + 8 {
            self.rebuild();
        }
    }
    fn trim(&mut self, extra: usize) {
        while !self.files.is_empty() && self.bytes().saturating_add(extra) > FEED_BYTES {
            let n = self.files.len().div_ceil(2);
            self.files
                .select_nth_unstable_by_key(n - 1, |(_, e)| e.mtime);
            for (_, e) in self.files.drain(..n) {
                self.payload_bytes -= e.bytes;
                self.evicted += 1;
            }
            self.rebuild();
        }
    }
}
impl CodexPreludeFeed {
    /// A feed whose usable starts wake the shared footprint harvest thread.
    pub(crate) fn new(inputs: Arc<FootprintInputs>) -> Self {
        Self(Mutex::default(), inputs)
    }
    fn lock(&self) -> MutexGuard<'_, Feed> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    #[cfg(test)]
    pub(crate) fn observer(
        self: &Arc<Self>,
        roots: &[PathBuf],
    ) -> Box<impl LineObserver + Send + use<>> {
        self.observer_for_folders(roots, roots.len(), None)
    }
    pub(crate) fn observer_for_folders(
        self: &Arc<Self>,
        roots: &[PathBuf],
        legacy: usize,
        scope: Option<&crate::snapshot_roots::confirmed::Scope>,
    ) -> Box<impl LineObserver + Send + use<>> {
        // Appended roots are already validated real paths. Borrow them
        // from the scan at begin, preserving the full legacy alias budget.
        let (original, appended) = roots.split_at(legacy);
        let slots = original
            .len()
            .saturating_mul(size_of::<(PathBuf, PathBuf)>());
        let mut bytes = 64usize.saturating_add(slots);
        let mut snapshot = Vec::with_capacity(if bytes <= ROOT_BYTES {
            original.len()
        } else {
            0
        });
        for root in original {
            if bytes.saturating_add(root.as_os_str().len()) > ROOT_BYTES {
                snapshot.clear();
                break;
            }
            let resolved = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            bytes = bytes.saturating_add(resolved.capacity() + root.as_os_str().len());
            if bytes > ROOT_BYTES {
                snapshot.clear();
                break;
            }
            snapshot.push((root.clone(), resolved));
        }
        let mut ids = Vec::new();
        let max_ids = ROOT_BYTES.saturating_sub(bytes) / size_of::<(usize, [u8; 39])>();
        if let Some(scope) = scope {
            for (n, (root, resolved)) in snapshot.iter().enumerate() {
                if root == resolved
                    && let Some(id) = scope.registration(root)
                {
                    if ids.len() == max_ids {
                        break;
                    }
                    ids.push((n, id));
                }
            }
            for (offset, root) in appended.iter().enumerate() {
                if ids.len() == max_ids {
                    break;
                }
                if let Some(id) = scope.registration(root) {
                    ids.push((legacy + offset, id));
                }
            }
            ids.shrink_to_fit();
        }
        let roots = snapshot.into();
        Box::new(Observer {
            legacy,
            feed: Arc::clone(self),
            roots,
            ids,
            active: None,
        })
    }
    pub(super) fn snapshot(&self, now: SystemTime) -> (Vec<Start>, Scopes) {
        let (mut starts, mut scopes): (Vec<Start>, Scopes) = {
            let f = self.lock();
            (
                f.files
                    .iter()
                    .filter_map(|(i, e)| match &e.state {
                        State::Done(p, status, tokens) => Some((
                            *i,
                            (**p).clone(),
                            e.home.path().clone(),
                            *status,
                            e.mtime,
                            tokens.clone(),
                            e.home.registration(),
                        )),
                        _ => None,
                    })
                    .collect(),
                f.scopes.clone(),
            )
        };
        starts.retain(|s| now.duration_since(s.4).unwrap_or_default() <= STALE);
        scopes.retain(|(cwd, _)| starts.iter().any(|s| s.1.cwd.as_ref() == Some(cwd)));
        (starts, scopes)
    }
    pub(super) fn remember_scopes(&self, mut scopes: Scopes) {
        scopes.truncate(512); // Cache only; a miss recomputes git outside callbacks.
        if scopes.capacity() > 2 * scopes.len() {
            scopes.shrink_to_fit();
        }
        let scope_bytes = scopes.iter().fold(
            scopes.capacity() * size_of::<(String, String)>(),
            |n, (k, v)| n + k.capacity() + v.capacity(),
        );
        let mut f = self.lock();
        f.scopes = scopes;
        f.scope_bytes = scope_bytes;
        let now = SystemTime::now();
        for i in (0..f.files.len()).rev() {
            let age = now.duration_since(f.files[i].1.mtime).unwrap_or_default();
            if age > STALE {
                let object = f.files[i].0;
                f.take(object);
            }
        }
        if f.table_slots > 2 * f.files.len() + 8 {
            f.rebuild();
        }
        f.trim(0);
    }
    pub(crate) fn metrics(&self) -> String {
        let f = self.lock();
        format!("feed_files={} feed_bytes={} pending={} evicted={} text_capped={} codex_prelude_unseen_prefix={} codex_prelude_gap_dropped={} root_missing={}", f.files.len(), f.bytes(), f.files.iter().filter(|(_, e)| matches!(e.state, State::Pending(_))).count(), f.evicted, f.text_capped, f.unseen, f.gaps, f.root_missing)
    }
}
// Daemon-owned, capped at 4 MiB; no ticket discard frees it (18b precedent).
impl HeapLayoutBound for CodexPreludeFeed {
    fn heap_bound(&self, _: &mut Counter) -> Option<()> {
        Some(())
    }
}
struct Observer {
    legacy: usize,
    ids: Vec<(usize, [u8; 39])>,
    feed: Arc<CodexPreludeFeed>,
    roots: Arc<[(PathBuf, PathBuf)]>,
    active: Option<(CapturedHome, Observation)>,
}

impl Observer {
    fn start_home(&self, index: usize, roots: &[PathBuf]) -> Option<(CapturedHome, StartStatus)> {
        let (configured, resolved) = if index >= self.legacy {
            let tree = roots.get(index)?;
            (tree, tree)
        } else {
            let (path, target) = self.roots.get(index)?;
            (path, target)
        };
        let home = configured
            .parent()
            .filter(|h| h.as_os_str().len() <= 4096)?;
        // Preserve the first configured parent for all existing measurements.
        let status = if self
            .roots
            .iter()
            .any(|(path, target)| target == resolved && path.parent() != Some(home))
        {
            StartStatus::SharedRoot
        } else {
            StartStatus::Ready
        };
        let home = match self.ids.iter().find(|(i, _)| *i == index) {
            Some((_, id)) => CapturedHome::Confirmed(Box::new((home.to_owned(), *id))),
            None => CapturedHome::Existing(home.to_owned()),
        };
        Some((home, status))
    }
}

impl LineObserver for Observer {
    fn declared_heap_bytes(&self) -> usize {
        OBSERVER_BYTES
    }
    fn root_ordinal(&self, root: &Path, roots: &[PathBuf]) -> Option<u16> {
        self.roots
            .iter()
            .position(|(configured, resolved)| root == configured || root == resolved)
            .or_else(|| {
                roots
                    .get(self.legacy..)?
                    .iter()
                    .position(|p| p == root)
                    .map(|i| self.legacy + i)
            })
            .and_then(|i| u16::try_from(i).ok())
    }
    fn begin(&mut self, file: &FileView) -> Want {
        self.begin_in_roots(file, &[])
    }
    fn begin_in_roots(&mut self, file: &FileView, roots: &[PathBuf]) -> Want {
        self.active = None;
        if file.source != SnapshotSource::Codex {
            return Want::Skip;
        }
        let home = file
            .root
            .and_then(|i| self.start_home(usize::from(i), roots));
        let mut f = self.feed.lock();
        let previous = f.take(file.object);
        let Some((home, status)) = home else {
            f.root_missing += 1;
            f.put(file, PathBuf::new(), State::Unseen);
            return Want::Skip;
        };
        let status = if previous
            .as_ref()
            .is_some_and(|e| e.home.registration() != home.registration())
        {
            StartStatus::SharedRoot
        } else {
            status
        };
        let mut old = previous.map(|e| e.state);
        match &mut old {
            Some(State::Pending(o)) => o.status = o.status.max(status),
            Some(State::Done(_, previous, _)) => *previous = (*previous).max(status),
            _ => {}
        }
        let observation = match (file.mode, old) {
            (DeliveryMode::Full, _) => Observation {
                parser: CodexPreludeParser {
                    agents_md_cap: AGENTS_BYTES,
                    ..CodexPreludeParser::default()
                },
                rows: 0,
                next: file.start,
                terminal: false,
                status,
                names_skills: false,
                skill_tokens: SkillTokenCounts::default(),
            },
            (DeliveryMode::Tail, Some(State::Pending(o))) if file.start == o.next => *o,
            (DeliveryMode::Tail, Some(State::Pending(_))) => {
                f.gaps += 1;
                f.put(file, home, State::Unseen);
                return Want::Skip;
            }
            (_, old) => {
                if old.is_none() {
                    f.unseen += 1;
                }
                f.put(file, home, old.unwrap_or(State::Unseen));
                return Want::Skip;
            }
        };
        self.active = Some((home, observation));
        Want::Lines
    }
    fn line(&mut self, file: &FileView, line: &PhysicalLine<'_>) {
        let Some((_, o)) = self.active.as_mut() else {
            return;
        };
        if o.terminal {
            return;
        }
        if line.end <= o.next {
            let (home, _) = self.active.take().expect("active observation");
            let mut f = self.feed.lock();
            f.gaps += 1;
            f.put(file, home, State::Unseen);
            return;
        }
        o.next = line.end;
        o.rows += 1;
        let value = line.value.unwrap_or(&Value::Null);
        o.names_skills |= !o.parser.prelude().input_closed
            && value
                .pointer("/payload/state/host_skills")
                .is_some_and(Value::is_object);
        let (step, capped) = o.parser.observe_bounded(value, SKILLS_BYTES);
        let prelude = o.parser.prelude();
        o.terminal = step == PreludeStep::Done || o.rows == MAX_PRELUDE_LINES;
        let unshown = o.terminal && o.names_skills && prelude.skills_body.is_none();
        if capped || prelude.agents_md_capped || unshown {
            o.status = StartStatus::Capped;
        }
        // Only line delivery is guaranteed to run inside the scan's lend.
        if o.terminal
            && o.status != StartStatus::Capped
            && is_fresh(prelude, file)
            && let Some(body) = prelude.skills_body.as_deref()
        {
            o.skill_tokens = measure_skill_lines(body, crate::start_token_meter::count);
        }
    }
    fn end(&mut self, file: &FileView, end: &DeliveryEnd) {
        let Some((home, o)) = self.active.take() else {
            return;
        };
        let capped = o.terminal && o.status == StartStatus::Capped;
        let (state, notify) = if o.terminal {
            let mut p = o.parser.finish();
            if capped {
                (p.agents_md, p.skills_body) = (None, None);
            }
            let fresh = is_fresh(&p, file);
            (State::Done(Box::new(p), o.status, o.skill_tokens), fresh)
        } else if *end == DeliveryEnd::Complete {
            (State::Pending(Box::new(o)), false)
        } else {
            (State::Unseen, false)
        };
        {
            let mut f = self.feed.lock();
            f.text_capped += u64::from(capped);
            f.gaps += u64::from(matches!(&state, State::Unseen));
            f.put(file, home, state);
        }
        if notify {
            self.feed.1.deliver(FootprintInputs::CODEX);
        }
    }
}
fn is_fresh(prelude: &CodexPrelude, file: &FileView) -> bool {
    prelude.is_owned_fresh_start() && file.mtime.and_then(|m| m.elapsed().ok()) <= Some(STALE)
}

#[cfg(test)]
#[path = "feed_tests.rs"]
mod tests;
