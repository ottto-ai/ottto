//! Active time between session events, with at most five minutes per gap.

const SECOND: u64 = 1_000_000_000;

#[derive(Default)]
pub(in crate::snapshots) struct ActiveClock {
    last_ns: Option<i64>,
    total_ns: u64,
}

impl ActiveClock {
    pub(in crate::snapshots) fn note(&mut self, at: i64) {
        if let Some(last) = self.last_ns {
            if at <= last {
                return;
            }
            self.total_ns += at.abs_diff(last).min(300 * SECOND);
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
