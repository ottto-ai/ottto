//! Active time between session events, with at most five minutes per gap.

const SECOND: u64 = 1_000_000_000;
const MAX_GAP: u64 = 300 * SECOND;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::snapshots) struct ActiveClock {
    first_ns: i64,
    last_ns: Option<i64>,
    total_ns: u64,
}

crate::heap_layout_bound::no_heap!(true; ActiveClock { first_ns, last_ns, total_ns });
crate::durable_tail_codec::durable_struct!(ActiveClock {
    N first_ns: i64,
    N last_ns: Option<i64>,
    N total_ns: u64,
});

impl ActiveClock {
    /// A present but undecodable page still counts toward the head's fact
    /// count. This impossible unstarted clock is discarded at validation.
    pub(in crate::snapshots) const DAMAGED: Self = Self {
        first_ns: 0,
        last_ns: None,
        total_ns: 1,
    };

    pub(in crate::snapshots) fn started(&self) -> bool {
        self.last_ns.is_some()
    }

    pub(in crate::snapshots) fn valid(&self) -> bool {
        match self.last_ns {
            None => *self == Self::default(),
            Some(last) => {
                let span = last.abs_diff(self.first_ns);
                last >= self.first_ns && (span.min(MAX_GAP)..=span).contains(&self.total_ns)
            }
        }
    }

    pub(in crate::snapshots) fn note(&mut self, at: i64) {
        if let Some(last) = self.last_ns {
            if at <= last {
                return;
            }
            self.total_ns += at.abs_diff(last).min(MAX_GAP);
        } else {
            self.first_ns = at;
        }
        self.last_ns = Some(at);
    }

    pub(in crate::snapshots) fn seconds(&self) -> Option<u64> {
        self.last_ns.map(|_| self.total_ns / SECOND)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [behaviour] Ignore backward steps, cap each gap and round only the sum.
    #[test]
    fn active_time_follows_the_latest_event() {
        let mut clock = ActiveClock::default();
        assert_eq!(clock.seconds(), None);
        clock.note(0);
        assert_eq!(clock.seconds(), Some(0));
        clock.note(700_000_000);
        clock.note(100_000_000);
        clock.note(1_500_000_000);
        assert_eq!(clock.seconds(), Some(1));
        clock.note(500_000_000_000);
        assert_eq!(clock.seconds(), Some(301));
    }
}
