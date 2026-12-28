//! Session days that leave this Mac's record without having gone out.
use super::{day_from_1970, Gate, Record, UploadAck};

impl Gate {
    /// Days `clear` drops now as too old for the server, without an answer.
    /// Only the current account's, from its start on, and only days an earlier
    /// pass could have sent: the server had answered on a later day. A day
    /// given up was counted when it was.
    pub(in super::super) fn dropped_unsent(
        &self,
        records: &[Record],
        ack: &UploadAck,
        start: Option<super::super::aggregate::Day>,
    ) -> usize {
        let destination = &self.current.destination;
        let first = start.map_or(i32::MIN, day_from_1970);
        let end =
            (self.day(destination) - super::super::SESSION_DAYS + 1).min(self.answered_before);
        let ours = records.iter().filter(|r| r.destination == *destination);
        ours.flat_map(|r| {
            r.units
                .iter()
                .map(move |(day, (revision, _))| (r, *day, *revision))
        })
        .filter(|(r, day, revision)| {
            let key = format!("{destination}/{}/{day}", r.generation);
            let receipt = ack.windows.get(&key);
            (first..end).contains(day)
                && !receipt.is_some_and(|a| {
                    a.invalid_build.is_some() || (a.answered && a.revision == *revision)
                })
        })
        .count()
    }
}
