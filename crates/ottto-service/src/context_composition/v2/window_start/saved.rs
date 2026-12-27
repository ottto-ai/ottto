//! File-owned evidence until the first measurement and places shared across days.
use super::super::{decode::Raw, window_upload::model_id_ok};
use super::claude::{At, Reply, Starts};
use super::codex::{usage_digest, Input, Pending};
use super::{Key, NameRules, Parts, Places};
use crate::context_counter::{Day, DaySums, Model, Window};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Origin {
    SessionStart,
    AfterCompaction,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Start {
    pub(super) origin: Origin,
    pub(super) places: Places,
    pub(super) day: Option<Day>,
    pub(super) model: Model,
    /// The skills whose description the session's first list cuts short.
    /// `None` when that is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) skills_cut: Option<Parts>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(in super::super) struct Saved {
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<Box<(Origin, Pending)>>,
    // Match a compaction even when its receipt was on the previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<[u8; 32]>,
    // Claude Code logs what a start is made of; Codex starts use `pending`.
    #[serde(skip_serializing_if = "Option::is_none")]
    claude: Option<Box<Starts>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) windows: BTreeMap<i64, Start>,
}

impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved")
            .field("windows", &self.windows.len())
            .finish_non_exhaustive()
    }
}

impl Saved {
    pub(in super::super) fn is_empty(&self) -> bool {
        self.pending.is_none()
            && self.previous.is_none()
            && self.claude.is_none()
            && self.windows.is_empty()
    }

    pub(in super::super) fn heap_bytes(&self) -> usize {
        self.pending
            .as_deref()
            .map_or(0, |p| std::mem::size_of_val(p) + p.1.parts.heap_bytes())
            + self
                .claude
                .as_deref()
                .map_or(0, |c| std::mem::size_of_val(c) + c.heap_bytes())
            + self
                .windows
                .values()
                .map(|s| {
                    size_of::<(i64, Start)>()
                        + s.places.0.heap_bytes()
                        + s.model.as_deref().map_or(0, str::len)
                        + s.skills_cut.as_ref().map_or(0, Parts::heap_bytes)
                })
                .sum::<usize>()
    }

    pub(in super::super) fn hide_names(&mut self) {
        if let Some(p) = &mut self.pending {
            p.1.parts.hide_names(NameRules::default());
        }
        if let Some(claude) = &mut self.claude {
            claude.hide_names();
        }
        for start in self.windows.values_mut() {
            start.places.hide_names(NameRules::default());
            if let Some(cut) = &mut start.skills_cut {
                cut.hide_names(NameRules::default());
            }
        }
    }

    /// For a session that starts on `day`: its second of the day, how many
    /// descriptions its skill list cuts short, and the names that may go.
    pub(in super::super) fn skills_cut(
        &self,
        day: Day,
        names: NameRules,
    ) -> Option<(i64, usize, Vec<Box<str>>)> {
        let mut of_day = self.windows.iter().filter(|(_, s)| s.day == Some(day));
        let (ms, mut cut) = of_day.find_map(|(ms, s)| Some((ms, s.skills_cut.clone()?)))?;
        cut.hide_names(names);
        let count = cut.0.len();
        let names = cut.0.into_iter().filter_map(|(key, _)| match key {
            Key::Start(_, _, name) => name,
            Key::Item(_) => None,
        });
        Some((ms.rem_euclid(86_400_000) / 1000, count, names.collect()))
    }

    /// Whether a later line can still change the start that waits.
    pub(in super::super) fn waiting(&self) -> bool {
        self.pending.as_ref().is_some_and(|p| p.1.open())
    }

    pub(in super::super) fn first(&mut self, header: Raw) {
        self.pending = header
            .value()
            .and_then(|meta| Pending::first(&meta))
            .map(|p| Box::new((Origin::SessionStart, p)));
    }

    pub(in super::super) fn observe(&mut self, item: Raw, input: &Input) {
        if let Some(p) = &mut self.pending {
            p.1.observe(item, input);
        }
    }

    pub(in super::super) fn discard_pending(&mut self) -> bool {
        let waited = self.claude.as_mut().is_some_and(|c| c.discard_waiting());
        let changed = waited || self.previous.is_some() || self.pending.is_some();
        self.previous = None;
        self.pending = None;
        changed
    }

    /// No later line of the file belongs to this record: a place in the file
    /// is of no use any more. Divided starts stay for the upload.
    pub(in super::super) fn forget_lines(&mut self) {
        self.claude = None;
    }

    pub(in super::super) fn compacted(&mut self, raw: Raw, input: &Input) {
        self.pending = self
            .previous
            .take()
            .and_then(|previous| Pending::replacement(raw, previous, input))
            .map(|p| Box::new((Origin::AfterCompaction, p)));
    }

    pub(in super::super) fn receipt(&mut self, value: &Value) {
        self.previous = usage_digest(value);
    }

    pub(in super::super) fn measured(&mut self, window: &Window) {
        let Some(input) = window.opening_input() else {
            return;
        };
        let Some(pending) = self.pending.take() else {
            return;
        };
        let (origin, pending) = *pending;
        self.divided(window, origin, pending.finish(input));
    }

    fn divided(&mut self, window: &Window, origin: Origin, places: Option<Places>) {
        // Two windows of one time cannot be told apart later: neither divides.
        if self.windows.remove(&window.start_ms()).is_some() {
            return;
        }
        let Some(places) = places else { return };
        let model = window.model().filter(|id| model_id_ok(id)).map(Into::into);
        self.windows.insert(
            window.start_ms(),
            Start {
                origin,
                places,
                day: None,
                model,
                skills_cut: None,
            },
        );
    }

    /// Whether a Claude Code line of this type can matter now.
    pub(in super::super) fn reads_line(&self, kind: &str) -> bool {
        match kind {
            "api-request-shape" => true,
            "api-request" | "api-request-blob" | "attachment" | "user" => self.awaits_reply(),
            _ => false,
        }
    }

    /// Whether a Claude Code window still waits for its first measured reply.
    pub(in super::super) fn awaits_reply(&self) -> bool {
        self.claude.as_ref().is_some_and(|c| c.waiting().is_some())
    }

    /// Whether a body read next may name anything. Gives what held before.
    pub(in super::super) fn allow_names(&mut self, allowed: bool) -> bool {
        self.claude
            .as_mut()
            .is_some_and(|claude| claude.allow_names(allowed))
    }

    /// The Claude Code index, made at the file's first use of it.
    pub(in super::super) fn claude(&mut self) -> &mut Starts {
        self.claude.get_or_insert_default()
    }

    /// A Claude Code reply. The first measured one divides its window; a
    /// window already past its first request stays undivided.
    pub(in super::super) fn replied(
        &mut self,
        window: &Window,
        mut reply: Reply,
        read: impl FnMut(At) -> Option<String>,
        path: impl FnMut(&str) -> Option<Box<str>>,
    ) {
        let Some(starts) = &mut self.claude else {
            return;
        };
        let Some(origin) = starts.waiting() else {
            return;
        };
        let Some(input) = window.opening_input() else {
            if window.past_first_request() {
                starts.discard_waiting();
            }
            return;
        };
        reply.measured_input = input;
        let skills_cut = starts.take_skills_cut();
        let places = starts.reply(&reply, read, path);
        self.divided(window, origin, places);
        if let Some(start) = self.windows.get_mut(&window.start_ms()) {
            start.skills_cut = skills_cut;
        }
    }

    // The first drain fixes the day after the floor. Never move it when a
    // receipt removes that day while the window still spans later days.
    pub(in super::super) fn retain(
        &mut self,
        open: Option<&Window>,
        units: &BTreeMap<Day, (u64, DaySums)>,
    ) {
        if open.is_none() {
            self.discard_pending();
        }
        if self.windows.is_empty() {
            return;
        }
        let mut days = BTreeMap::new();
        for (_, sums) in units.values() {
            for (ms, ..) in &sums.starts {
                days.entry(*ms).or_insert(sums.day);
            }
        }
        self.windows.retain(|ms, start| {
            if let Some(&day) = days.get(ms) {
                start.day.get_or_insert(day);
                return true;
            }
            open.is_some_and(|w| w.start_ms() == *ms)
        });
    }
}

#[cfg(test)]
impl Saved {
    /// One name longer than a piece can hold.
    pub(in super::super) fn lengthen_names(&mut self, bytes: usize) {
        for start in self.windows.values_mut() {
            start.places.lengthen_name(bytes);
        }
    }
}
