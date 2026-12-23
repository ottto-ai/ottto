//! File-owned evidence until the first measurement and places shared across days.
use super::super::{decode::Raw, window_upload::model_id_ok};
use super::codex::{usage_digest, Input, Pending};
use super::Places;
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
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(in super::super) struct Saved {
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<Box<(Origin, Pending)>>,
    // Match a compaction even when its receipt was on the previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<[u8; 32]>,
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
        self.pending.is_none() && self.previous.is_none() && self.windows.is_empty()
    }

    pub(in super::super) fn heap_bytes(&self) -> usize {
        self.pending
            .as_deref()
            .map_or(0, |p| std::mem::size_of_val(p) + p.1.parts.heap_bytes())
            + self
                .windows
                .values()
                .map(|s| {
                    size_of::<(i64, Start)>()
                        + s.places.0.heap_bytes()
                        + s.model.as_deref().map_or(0, str::len)
                })
                .sum::<usize>()
    }

    pub(in super::super) fn hide_names(&mut self) {
        if let Some(p) = &mut self.pending {
            p.1.parts.hide_names();
        }
        for start in self.windows.values_mut() {
            start.places.hide_names();
        }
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
        let changed = self.previous.is_some() || self.pending.is_some();
        self.previous = None;
        self.pending = None;
        changed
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
        let places = pending.finish(input);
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
            },
        );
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
