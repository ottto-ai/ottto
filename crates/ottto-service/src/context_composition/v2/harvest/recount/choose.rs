//! Choose pins for a rule and close swaps published before a restart.

use super::{Binding, Index, Journal, Pass, Report};
use crate::context_composition::v2::checkpoint::Pin;
use crate::context_composition::v2::window_upload::recount::swapped;
use crate::context_counter::{Day, TYPE_RULES};
use std::path::Path;
use std::{fs, io};

const SELECTION_DAYS: Day = 14;
const MAX_WAIT_DAYS: Day = 14;

impl Pass<'_, '_> {
    pub(super) fn pin<'a>(&'a self, index: &'a Index, id: &str) -> Option<(&'a str, &'a Pin)> {
        let key = self.pins.get(id)?;
        Some((key, index.files.get(key)?))
    }

    pub(super) fn metadata(&self, path: &Path) -> io::Result<fs::Metadata> {
        fs::metadata(path).map_err(|error| {
            // A missing tree cannot prove that its file is gone.
            if error.kind() == io::ErrorKind::NotFound
                && self
                    .roots
                    .iter()
                    .any(|root| path.starts_with(root) && fs::read_dir(root).is_err())
            {
                io::Error::other(error)
            } else {
                error
            }
        })
    }

    pub(super) fn admitted(&self, pin: &Pin) -> bool {
        self.run
            .roster
            .as_ref()
            .is_none_or(|r| r.admits_pin(self.roots, Path::new(&pin.path)))
    }

    pub(super) fn admitted_scope<'a>(
        &self,
        index: &Index,
        pin: &'a Pin,
        repair: bool,
    ) -> Result<&'a str, &'static str> {
        let flag = if pin.done {
            Some("archived")
        } else if pin.quarantined {
            Some("quarantined")
        } else if pin.waiting && (!repair || !pin.restart_at_end) {
            Some("waiting")
        } else if pin.restart_at_end {
            Some("restart_at_end")
        } else {
            None
        };
        // Selection reports pin flags first. A repair checks folder access first.
        if !repair && let Some(reason) = flag {
            return Err(reason);
        }
        let id = pin.scope.as_deref().ok_or("no_folder")?;
        if !index.scope_info.contains_key(id) || !self.admitted(pin) {
            return Err("no_folder");
        }
        flag.map_or(Ok(id), Err)
    }

    fn skip(&self, index: &Index, pin: &Pin, selected: Day) -> io::Result<Option<&'static str>> {
        if let Err(reason) = self.admitted_scope(index, pin, false) {
            return Ok(Some(reason));
        }
        let modified = self.metadata(Path::new(&pin.path))?.modified()?;
        let since = i64::from(selected) - i64::from(SELECTION_DAYS - 1);
        let recent = modified
            .duration_since(std::time::UNIX_EPOCH)
            .is_ok_and(|time| time.as_secs() as i64 >= since * 86_400);
        Ok((!recent).then_some("too_old"))
    }
}

impl Journal {
    fn close_swapped(&mut self, pass: &Pass, index: &Index) {
        let mut closed = Vec::new();
        for (id, entry) in &self.files {
            if let Some(generation) = entry.r#gen
                && let Some((key, pin)) = pass.pin(index, id)
                && let Some(scope) = pin.scope.as_deref()
                && swapped(&pass.run.state_dir, pass.source, scope, key, generation)
                    .unwrap_or(false)
            {
                closed.push(id.clone());
            }
        }
        for key in closed {
            self.close(&key);
        }
    }

    pub(super) fn choose(
        &mut self,
        pass: &Pass,
        index: &Index,
        binding: Binding,
        report: &mut Report,
    ) {
        self.close_swapped(pass, index);
        self.active = None;
        if let Some(old) = &self.bound
            && *old != binding
        {
            let reason = if old.machine_id != binding.machine_id {
                "machine_changed"
            } else {
                "login_changed"
            };
            let remaining = self.todo();
            if remaining > 0 {
                *self.left.entry(reason.into()).or_default() += remaining as u64;
            }
            self.files.clear();
            self.unread.clear();
        }
        self.bound = Some(binding);
        if pass.cut.is_none() {
            return;
        }
        let choosing = self.rule < TYPE_RULES;
        if choosing {
            self.rule = TYPE_RULES;
            self.lost = 0;
            self.selected = Some(pass.today);
            self.done = 0;
            self.repaired = 0;
            self.left.clear();
            self.unread.clear();
            // Keep an earlier post visible to stale answers even if its file is now too old.
            self.files.retain(|_, entry| {
                entry.tries = 0;
                entry.wait_until = None;
                let carry = entry.behind.is_some() || entry.watched(pass.today);
                if carry {
                    entry.ended = Some("not_chosen".into());
                }
                carry
            });
        }
        let Some(selected) = self.selected else {
            return;
        };
        let expired = pass.today.saturating_sub(selected) >= MAX_WAIT_DAYS;
        for entry in self.files.values_mut() {
            if expired && entry.ended.is_none() && entry.behind.is_none() {
                entry.ended = Some("waited".into());
                *self.left.entry("waited".into()).or_default() += 1;
            }
        }
        self.files
            .retain(|_, e| e.ended.is_none() || e.behind.is_some() || e.watched(pass.today));
        let unread = std::mem::take(&mut self.unread);
        if expired {
            if !unread.is_empty() {
                *self.left.entry("waited".into()).or_default() += unread.len() as u64;
            }
            return;
        }
        let consider = |key: &String| {
            let reason = match pass
                .pin(index, key)
                .map(|(_, pin)| pass.skip(index, pin, selected))
            {
                Some(Ok(None)) => {
                    self.files.entry(key.to_owned()).or_default().ended = None;
                    return;
                }
                Some(Ok(Some(reason))) => reason,
                Some(Err(error)) if error.kind() != io::ErrorKind::NotFound => {
                    self.unread.insert(key.to_owned());
                    return;
                }
                _ => "gone",
            };
            *report.not_chosen.entry(reason).or_default() += 1;
        };
        if choosing {
            pass.pins.keys().for_each(consider);
        } else {
            unread.iter().for_each(consider);
        }
    }
}
