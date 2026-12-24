//! Conductor app evidence comes from the native start. Cross-session evidence
//! lives only in the consenting scan's shared cache, never in a saved reduction.
use super::{App, HostDispatch, Sender};
use crate::codex_prelude_footprint::{labeled_message, labeled_text, BlockKind};
use crate::snapshot_client::ActivityHintResponse;
use crate::snapshots::{
    claude_subagent_identity, rfc3339_unix_nanos,
    sampled_scan::{Context, SharedCache},
    session_start::SessionStartState,
    sha256_digest, snapshot_fingerprint, SnapshotAccumulator, SnapshotItem, SnapshotOrigin,
    SnapshotSource,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

const TTL: Duration = Duration::from_secs(600);
const WINDOW_NS: i128 = 60_000_000_000;

impl SnapshotSource {
    pub(super) fn supports_conductor(self) -> bool {
        match self {
            Self::ClaudeCode | Self::Codex => true,
            Self::Pi => false,
        }
    }

    fn uses_conductor_prompt(self) -> bool {
        match self {
            Self::Codex => true,
            Self::ClaudeCode | Self::Pi => false,
        }
    }
}

const NAMESPACES: [(&str, [&str; 4]); 2] = [
    (
        "mcp__conductor",
        [
            "mcp__conductor__GetTerminalOutput",
            "mcp__conductor__GetWorkspaceDiff",
            "mcp__conductor__DiffComment",
            "mcp__conductor__GetDiffComments",
        ],
    ),
    (
        "mcp__conductor_app",
        [
            "mcp__conductor_app__GetTerminalOutput",
            "mcp__conductor_app__GetWorkspaceDiff",
            "mcp__conductor_app__DiffComment",
            "mcp__conductor_app__GetDiffComments",
        ],
    ),
];

fn has_claude_marker(roster: &SessionStartState) -> bool {
    // A partial roster can prove the app, but mixed marker namespaces cannot.
    NAMESPACES
        .iter()
        .filter(|(_, tools)| tools.iter().any(|name| roster.has_tool(name)))
        .count()
        == 1
}

fn conductor_app(
    source: SnapshotSource,
    origin: &SnapshotOrigin,
    roster: &SessionStartState,
    workspace_path: Option<&Path>,
) -> bool {
    match source {
        SnapshotSource::ClaudeCode => {
            origin
                .entrypoint
                .as_deref()
                .is_some_and(|e| !e.is_empty() && e != "cli")
                && has_claude_marker(roster)
        }
        SnapshotSource::Codex => {
            origin.originator.as_deref() == Some("codex_sdk_ts")
                && workspace_path.is_some_and(|relative| {
                    !relative.as_os_str().is_empty()
                        && relative
                            .components()
                            .all(|c| matches!(c, Component::Normal(_)))
                })
                && NAMESPACES
                    .iter()
                    .any(|(name, _)| roster.has_opening_namespace(name))
        }
        SnapshotSource::Pi => false,
    }
}

// Lend the cache to native callbacks for just this synchronous step. Like the
// start meter, a parked scan holds no borrowed state and can move to a worker.
struct Active {
    cache: Arc<SharedCache>,
    root: Arc<PathBuf>,
}
thread_local! {
    static READ: Cell<u64> = const { Cell::new(0) };
    static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) };
}

pub(in crate::snapshots) struct Page(Option<Active>);

impl Page {
    pub(in crate::snapshots) fn enter(context: Option<&Context>) -> Self {
        Self(ACTIVE.replace(context.and_then(|context| {
            Some(Active {
                root: context.conductor_root.clone()?,
                cache: context.cache.clone(),
            })
        })))
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        ACTIVE.set(self.0.take());
    }
}

fn active<T>(read: impl FnOnce(&Active) -> Option<T>) -> Option<T> {
    ACTIVE.with_borrow(|page| read(page.as_ref()?))
}

// Only a read with evidence needs a ticket. The parser carries it across
// pauses. Abandoned reads never make their entries visible to other files.
pub(in crate::snapshots) fn reading<T>(ticket: &mut u64, f: impl FnOnce() -> T) -> T {
    let previous = READ.replace(*ticket);
    let result = f();
    *ticket = READ.replace(previous);
    result
}

fn ticket() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    if READ.get() == 0 {
        READ.set(NEXT.fetch_add(1, Ordering::Relaxed));
    }
    READ.get()
}

pub(in crate::snapshots) fn validated(ticket: u64, acc: &SnapshotAccumulator) {
    // The last owned line may contradict the caller seen at the tool result.
    if ticket != 0 && !acc.claude_owned_session_id_conflicted {
        active(|page| {
            let mut slot = page.cache.conductor.lock().ok()?;
            let links = slot.as_mut()?;
            let now = Instant::now();
            links.expire(now);
            links.accept(ticket, now);
            Some(())
        });
    }
}

impl Active {
    fn marked(
        &self,
        source: SnapshotSource,
        origin: &SnapshotOrigin,
        start: &SessionStartState,
    ) -> bool {
        // Use only the first header, never a later turn's working directory.
        let relative = start
            .codex_header()
            .and_then(|h| h.cwd.as_deref())
            .and_then(|cwd| Path::new(cwd).strip_prefix(self.root.as_path()).ok());
        conductor_app(source, origin, start, relative)
    }

    fn record(&self, f: impl FnOnce(&mut Links, Instant)) {
        if let Ok(mut slot) = self.cache.conductor.lock() {
            let links = slot.get_or_insert_with(Box::default);
            let now = Instant::now();
            links.expire(now);
            f(links, now);
        }
    }
}

impl SnapshotAccumulator {
    pub(in crate::snapshots) fn conductor_claude(&self, path: &Path) -> Option<HostDispatch> {
        active(|page| {
            let id = self.source_session_id.as_deref()?;
            if !page.marked(self.source, &self.origin, &self.session_start)
                || self.claude_owned_session_id_conflicted
                || !self.claude_owned_session_id_observed
                || claude_subagent_identity(path).is_some()
                || self.origin.is_sidechain == Some(true)
            {
                return None;
            }
            Some(page.cache.senders(
                self.source,
                id,
                self.started_at.as_deref(),
                self.owned_fresh_start(),
            ))
        })
    }
}

pub(in crate::snapshots) fn dispatch(
    source: SnapshotSource,
    origin: &SnapshotOrigin,
    start: &SessionStartState,
    id: &str,
    at: Option<&str>,
    fresh: bool,
) -> Option<HostDispatch> {
    active(|page| {
        if !source.uses_conductor_prompt() || !page.marked(source, origin, start) {
            return None;
        }
        Some(page.cache.senders(source, id, at, fresh))
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key([u8; 32]);

fn key(parts: &[&str]) -> Key {
    Key(sha256_digest(parts).into())
}

// Feed the opening in reverse character order. Every prefix of this stream
// is an exact suffix of the original, even across multibyte boundaries. A
// process-local random salt keeps even short suffix keys process-specific.
#[derive(Clone, Copy)]
struct Message {
    digest: Key,
    count: usize,
}

fn message(text: &str, opening: bool, mut suffixes: Option<&mut Vec<Key>>) -> Option<Message> {
    if text.is_empty() {
        return None;
    }
    static SALT: OnceLock<Option<[u8; 32]>> = OnceLock::new();
    let salt = SALT
        .get_or_init(|| {
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes).ok()?;
            Some(bytes)
        })
        .as_ref()?;
    let mut hash = Sha256::new_with_prefix(salt);
    let mut count = 1;
    if opening {
        let mut end = text.len();
        for (start, _) in text.char_indices().rev() {
            hash.update(&text.as_bytes()[start..end]);
            if start != 0 {
                if let Some(out) = &mut suffixes {
                    out.push(Key(hash.clone().finalize().into()));
                }
                count += 1;
            }
            end = start;
        }
    } else {
        hash.update(text.as_bytes());
    }
    Some(Message {
        digest: Key(hash.finalize().into()),
        count,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Agent {
    Claude,
    Codex,
}

// Each pair is considered once, when its second endpoint is validated.
// A simultaneous tie stays ambiguous even after a competitor expires.
#[derive(Default)]
struct Matches {
    previous: Option<Instant>,
    ambiguous: bool,
}

impl Matches {
    fn note(&mut self, other: Instant, now: Instant) {
        if let Some(previous) = self.previous.replace(other) {
            self.ambiguous |= now.saturating_duration_since(previous) < TTL;
        }
    }
}

struct Call {
    id: Key,
    target: Key,
    opening: bool,
    at: i128,
    message: Option<Message>,
    read: u64,
    result: Option<(u64, Agent)>,
    matches: Matches,
    seen: Instant,
}
struct Item {
    read: u64,
    matches: Matches,
    session: Key,
    opening: bool,
    at: i128,
    message: Message,
    start: usize,
    seen: Instant,
}
struct Binding {
    session: Key,
    opening: bool,
    at: i128,
    seen: Instant,
}

// Proper suffixes of opening items only, in item order. Flat storage keeps
// heap accounting constant-time and lookup independent of prompt length.
#[derive(Default)]
struct Suffixes {
    first: usize,
    keys: VecDeque<Key>,
}

#[derive(Default)]
pub(in crate::snapshots) struct Links {
    calls: VecDeque<Call>,
    items: VecDeque<Item>,
    claude: VecDeque<Binding>,
    suffixes: Suffixes,
}

crate::heap_layout_bound::no_heap!(true; Key, Message { digest, count }, Agent: Claude | Codex,
    Matches { previous, ambiguous },
    Call { id, target, opening, at, message, read, result, matches, seen },
    Item { read, matches, session, opening, at, message, start, seen },
    Binding { session, opening, at, seen });
crate::heap_layout_bound::fields!(Suffixes; keys; inline first);
crate::heap_layout_bound::fields!(Links; calls, items, claude, suffixes);

impl Item {
    fn link(&mut self, call: &mut Call, suffixes: &Suffixes, now: Instant) {
        if self.matches(call, suffixes) {
            self.matches.note(call.seen, now);
            call.matches.note(self.seen, now);
        }
    }

    fn matches(&self, call: &Call, suffixes: &Suffixes) -> bool {
        self.read == 0
            && call.result == Some((0, Agent::Codex))
            && self.opening == call.opening
            && (0..=WINDOW_NS).contains(&(self.at - call.at))
            && call.message.is_some_and(|m| {
                if m.count == self.message.count {
                    self.message.digest == m.digest
                } else {
                    self.opening
                        && m.count < self.message.count
                        && suffixes.keys.get(self.start - suffixes.first + m.count - 1)
                            == Some(&m.digest)
                }
            })
    }
}

fn release_spare<T>(queue: &mut VecDeque<T>) {
    if queue.len() < queue.capacity() / 2 || queue.is_empty() {
        queue.shrink_to_fit();
    }
}

impl Links {
    fn expire(&mut self, now: Instant) {
        let stale = |seen| now.saturating_duration_since(seen) >= TTL;
        // All insertions take their time under the cache lock. Validation
        // can publish a binding later, so it carries the validation time.
        let expired = self.items.partition_point(|i| stale(i.seen));
        let removed = self
            .items
            .drain(..expired)
            .map(|i| i.message.count - 1)
            .sum::<usize>();
        self.suffixes.keys.drain(..removed);
        self.suffixes.first += removed;
        self.calls
            .drain(..self.calls.partition_point(|c| stale(c.seen)));
        self.claude
            .drain(..self.claude.partition_point(|b| stale(b.seen)));
        release_spare(&mut self.suffixes.keys);
        release_spare(&mut self.items);
        release_spare(&mut self.calls);
        release_spare(&mut self.claude);
    }

    fn accept(&mut self, ticket: u64, now: Instant) {
        self.calls.retain_mut(|call| {
            if call.read == ticket {
                call.read = 0;
            }
            let Some((result, agent)) = call.result else {
                return true;
            };
            if result != ticket {
                return true;
            }
            if agent == Agent::Codex {
                call.result = Some((0, Agent::Codex));
                for item in &mut self.items {
                    item.link(call, &self.suffixes, now);
                }
                return true;
            }
            self.claude
                .retain(|b| b.session != call.target || b.opening != call.opening);
            self.claude.push_back(Binding {
                session: call.target,
                opening: call.opening,
                at: call.at,
                seen: now,
            });
            false
        });
        for item in &mut self.items {
            if item.read == ticket {
                item.read = 0;
                for call in &mut self.calls {
                    item.link(call, &self.suffixes, now);
                }
            }
        }
    }

    fn unique(&self, item: &Item) -> bool {
        !item.matches.ambiguous
            && self
                .calls
                .iter()
                .any(|c| !c.matches.ambiguous && item.matches(c, &self.suffixes))
    }
}

impl SharedCache {
    pub(crate) fn observe_conductor_hint(
        &self,
        source: SnapshotSource,
        hint: &ActivityHintResponse,
    ) {
        if !source.supports_conductor() {
            return;
        }
        let enabled = hint.session_attribution_enabled && hint.host_dispatch_supported;
        if let Ok(mut slot) = self.conductor.lock() {
            if !enabled {
                *slot = None;
            } else if let Some(links) = slot.as_mut() {
                links.expire(Instant::now());
            }
        }
    }

    fn senders(
        &self,
        source: SnapshotSource,
        id: &str,
        start: Option<&str>,
        fresh: bool,
    ) -> HostDispatch {
        let mut dispatch = HostDispatch {
            app: App::Conductor { fresh },
            ..Default::default()
        };
        let Ok(mut slot) = self.conductor.lock() else {
            return dispatch;
        };
        let Some(links) = slot.as_mut() else {
            return dispatch;
        };
        links.expire(Instant::now());
        let session = key(&[id]);
        let mut note = |opening| {
            if opening {
                if fresh {
                    dispatch.opening = Some(Sender::Agent);
                }
            } else {
                dispatch.followups[Sender::Agent as usize] = true;
            }
        };
        match source {
            SnapshotSource::ClaudeCode => {
                let first = start.and_then(rfc3339_unix_nanos);
                for link in &links.claude {
                    if link.session == session
                        && (!link.opening || first.is_some_and(|t| t >= link.at))
                    {
                        note(link.opening);
                    }
                }
            }
            SnapshotSource::Codex => {
                for item in &links.items {
                    if item.session == session && links.unique(item) {
                        note(item.opening);
                    }
                }
            }
            SnapshotSource::Pi => {}
        }
        dispatch
    }

    pub(crate) fn refresh_conductor(&self, source: SnapshotSource, items: &mut [SnapshotItem]) {
        for item in items {
            let Some(HostDispatch {
                app: App::Conductor { fresh },
                ..
            }) = item.host_dispatch
            else {
                continue;
            };
            let updated = self.senders(
                source,
                &item.source_session_id,
                item.source_started_at.as_deref(),
                fresh,
            );
            if item.host_dispatch.is_some_and(|old| {
                old.opening != updated.opening || old.followups != updated.followups
            }) {
                item.host_dispatch = Some(updated);
                item.snapshot_fingerprint = snapshot_fingerprint(source, item);
            }
        }
    }
}

fn tool_key(acc: &SnapshotAccumulator, tool: &Value) -> Option<Key> {
    let id = tool.as_str().filter(|s| !s.is_empty())?;
    let owner = acc.source_session_id.as_deref()?;
    (!acc.claude_owned_session_id_conflicted && acc.claude_owned_session_id_observed)
        .then(|| key(&[owner, id]))
}

pub(in crate::snapshots) fn call(
    acc: &SnapshotAccumulator,
    block: &Value,
    timestamp: Option<&str>,
) {
    let Some((namespace, tool)) = block["name"]
        .as_str()
        .and_then(|name| name.rsplit_once("__"))
    else {
        return;
    };
    if !NAMESPACES.iter().any(|(name, _)| *name == namespace) {
        return;
    }
    let opening = match tool {
        "CreateSession" => true,
        "SendSessionMessage" => false,
        _ => return,
    };
    active(|page| {
        let id = tool_key(acc, &block["id"])?;
        let input = &block["input"];
        let target = input["sessionId"].as_str()?;
        if !crate::hex::is_uuid(target) || target.bytes().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
        let at = rfc3339_unix_nanos(timestamp?)?;
        let message = input["message"]
            .as_str()
            .and_then(|text| message(text, opening, None));
        page.record(|links, seen| {
            let read = ticket();
            links
                .calls
                .retain(|c| c.id != id || c.read == 0 || c.read == read);
            if !links.calls.iter().any(|c| c.id == id) {
                links.calls.push_back(Call {
                    id,
                    target: key(&[target]),
                    opening,
                    at,
                    message,
                    read,
                    result: None,
                    matches: Matches::default(),
                    seen,
                });
            }
        });
        Some(())
    });
}

#[derive(Deserialize)]
struct ResultBody<'a> {
    #[serde(borrow)]
    session: Target<'a>,
    #[serde(rename = "messageError", default, deserialize_with = "is_null")]
    sent: bool,
}
#[derive(Deserialize)]
struct Target<'a> {
    id: &'a str,
    agent: &'a str,
}

fn is_null<'de, D: serde::Deserializer<'de>>(de: D) -> Result<bool, D::Error> {
    Ok(Option::<serde::de::IgnoredAny>::deserialize(de)?.is_none())
}

fn proof(block: &Value) -> Option<ResultBody<'_>> {
    if !matches!(block.get("is_error"), None | Some(Value::Bool(false))) {
        return None;
    }
    let [part] = block["content"].as_array()?.as_slice() else {
        return None;
    };
    if part["type"] != "text" {
        return None;
    }
    // Borrow only the three fields from one block of the admitted native line.
    serde_json::from_str(part["text"].as_str()?).ok()
}

pub(in crate::snapshots) fn results(acc: &SnapshotAccumulator, value: &Value) {
    active(|page| {
        let blocks = value.pointer("/message/content")?.as_array()?;
        for block in blocks.iter().filter(|b| b["type"] == "tool_result") {
            let mut slot = page.cache.conductor.lock().ok()?;
            let links = slot.as_mut()?;
            if links.calls.is_empty() {
                return None;
            }
            let Some(id) = tool_key(acc, &block["tool_use_id"]) else {
                continue;
            };
            links.expire(Instant::now());
            let Some(index) = links
                .calls
                .iter()
                .position(|c| c.id == id && c.result != Some((0, Agent::Codex)))
            else {
                continue;
            };
            let read = ticket();
            let call = &mut links.calls[index];
            if call.read != 0 && call.read != read {
                continue;
            }
            let result = proof(block).filter(|body| {
                key(&[body.session.id]) == call.target && (!call.opening || body.sent)
            });
            match result.map(|body| body.session.agent) {
                Some("claude") => call.result = Some((read, Agent::Claude)),
                Some("codex") if call.message.is_some() => call.result = Some((read, Agent::Codex)),
                _ => {
                    links.calls.remove(index);
                }
            }
        }
        Some(())
    });
}

pub(in crate::snapshots) fn user_item(acc: &SnapshotAccumulator, row: &Value) {
    if row["type"] != "response_item"
        || row["payload"]["role"] != "user"
        || row["payload"]["type"] != "message"
    {
        return;
    }
    active(|page| {
        if !page.marked(acc.source, &acc.origin, &acc.session_start) {
            return None;
        }
        let header = acc.session_start.codex_header()?;
        let opening = !header.input_closed && header.chars(BlockKind::Prompt) == 0;
        if opening && (header.is_fork || acc.codex_is_fork) {
            return None;
        }
        let (blocks, labels) = labeled_message(&row["payload"])?;
        let mut prompts = blocks
            .iter()
            .zip(labels)
            .filter_map(|(b, l)| labeled_text(b, l))
            .filter(|(kind, _)| *kind == BlockKind::Prompt);
        let (_, text) = prompts.next()?;
        if prompts.next().is_some() {
            return None;
        }
        let at = if opening {
            let t = rfc3339_unix_nanos(acc.started_at.as_deref()?)?;
            if t.div_euclid(1_000_000_000) != i128::from(header.started_at?) {
                return None;
            }
            t
        } else {
            rfc3339_unix_nanos(row["timestamp"].as_str()?)?
        };
        let session = key(&[acc.source_session_id.as_deref()?]);
        let mut suffixes = if opening {
            Vec::with_capacity(text.chars().count().saturating_sub(1))
        } else {
            Vec::new()
        };
        let message = message(text, opening, Some(&mut suffixes))?;
        page.record(|links, seen| {
            let read = ticket();
            // A replay of an already validated user item adds no candidate.
            if links.items.iter().any(|i| {
                i.read == 0
                    && i.session == session
                    && i.opening == opening
                    && i.at == at
                    && i.message.digest == message.digest
            }) {
                return;
            }
            let start = links.suffixes.first + links.suffixes.keys.len();
            if links.suffixes.keys.is_empty() {
                links.suffixes.keys = suffixes.into();
            } else {
                links.suffixes.keys.extend(suffixes);
            }
            links.items.push_back(Item {
                read,
                matches: Matches::default(),
                session,
                opening,
                at,
                message,
                start,
                seen,
            });
        });
        Some(())
    });
}
