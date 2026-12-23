//! The most recent billed reply and the newest usage time it has proved.
use super::super::aggregate::stable_hash;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(in super::super) struct ClaudeBilled {
    reply: u64,
    newest: Option<i64>,
}

pub(super) enum BilledLine {
    First,
    Later,
    BeforeBirth,
    No,
}

impl ClaudeBilled {
    pub(super) fn has_reply(&self) -> bool {
        self.newest.is_some()
    }

    pub(super) fn line(
        &mut self,
        reply: Option<&str>,
        at: Option<i64>,
        own_from: Option<i64>,
        suspect: bool,
    ) -> BilledLine {
        let key = reply.map_or(0, |id| stable_hash(id.as_bytes()));
        if key != 0 && key == self.reply {
            self.newest = self.newest.max(at);
            return BilledLine::Later;
        }
        // Replayed lines keep their original times. A user line can run
        // ahead of the reply clock, so only billed replies advance it.
        if at.is_some() && at < own_from {
            return BilledLine::BeforeBirth;
        }
        if at <= self.newest || (self.newest.is_none() && suspect) {
            return BilledLine::No;
        }
        self.reply = key;
        self.newest = at;
        BilledLine::First
    }
}
