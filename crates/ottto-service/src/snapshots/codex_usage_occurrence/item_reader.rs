//! Native request coverage retained between passes of the item reader.
use super::{native_record, Epoch, OccurrenceReducer, MAX_TURN_ID_BYTES, T6};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CodexCharged {
    covered: Option<(T6, T6, String, bool)>,
    turn: Turn,
    closed: Option<String>,
    // Keep the latest id of the other kind when switching between UUIDv7 and other ids.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    other_closed: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
enum Turn {
    #[default]
    Unknown,
    Open(String),
    Closed,
}

fn valid(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_TURN_ID_BYTES
}

fn time_ordered(id: &str) -> bool {
    crate::hex::is_uuid(id) && id.as_bytes()[14] == b'7'
}

impl CodexCharged {
    pub(crate) fn new(from_zero: bool) -> Self {
        Self {
            turn: if from_zero {
                Turn::Closed
            } else {
                Turn::Unknown
            },
            ..Self::default()
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.covered.is_none() && matches!(self.turn, Turn::Unknown)
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.covered.as_ref().map_or(0, |c| c.2.capacity())
            + self.closed.as_ref().map_or(0, String::capacity)
            + self.other_closed.as_ref().map_or(0, String::capacity)
            + match &self.turn {
                Turn::Open(id) => id.capacity(),
                _ => 0,
            }
    }

    fn close_turn(&mut self, id: String) {
        if self
            .closed
            .as_deref()
            .is_some_and(|last| time_ordered(last) != time_ordered(&id))
        {
            self.other_closed = self.closed.take();
        }
        self.closed = Some(id);
    }

    pub(crate) fn turn_line(&mut self, kind: &str, id: Option<&str>) {
        if let Turn::Open(open) = std::mem::replace(&mut self.turn, Turn::Closed) {
            self.close_turn(open);
        }
        let Some(id) = id.filter(|id| valid(id)) else {
            return;
        };
        // Only UUIDv7 ids sort by time. Other ids can prove an exact reopen.
        if [self.closed.as_deref(), self.other_closed.as_deref()]
            .into_iter()
            .flatten()
            .any(|last| id == last || (time_ordered(id) && time_ordered(last) && id <= last))
        {
            return;
        }
        if kind == "task_started" {
            self.turn = Turn::Open(id.to_owned());
        } else {
            self.close_turn(id.to_owned());
        }
    }

    #[cfg(test)]
    fn bills(&mut self, payload: Value, session: &str) -> bool {
        self.admission(payload, session).0
    }

    /// Whether this request is charged and whether the sequence is continuous.
    pub(crate) fn admission(&mut self, payload: Value, session: &str) -> (bool, bool) {
        let mut line = Value::Null;
        line["payload"] = payload;
        let Some(native) = native_record(&line, Some(session)) else {
            return (false, false);
        };
        // Coverage advances even for a record outside the bound turn.
        let mut reducer = OccurrenceReducer {
            epoch: self
                .covered
                .take()
                .map(|(base, hwm, first_id, contiguous)| Epoch {
                    base,
                    hwm,
                    first_id,
                    contiguous,
                }),
            ..Default::default()
        };
        let counted = reducer.cover(&native);
        self.covered = reducer
            .epoch
            .map(|e| (e.base, e.hwm, e.first_id, e.contiguous));
        let repeated = reducer.counters.native_restated != 0;
        let Some(id) = native.turn_id.filter(|id| valid(id)) else {
            return (false, repeated);
        };
        // Counting may begin inside a turn. Only the first native can bind it.
        match &self.turn {
            Turn::Unknown => self.turn = Turn::Open(id),
            Turn::Open(open) if *open == id => {}
            _ => return (false, repeated),
        }
        let charged = counted == native.usage && counted[..5].iter().any(|&n| n != 0);
        let continuous = repeated
            || (charged
                && reducer.counters.native_chain_gap == 0
                && reducer.counters.native_chain_overlap == 0
                && reducer.counters.native_epoch_reset == 0);
        (charged, continuous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(turn: &str) -> Value {
        let tokens = json!({"input_tokens":10,"cached_input_tokens":0,"output_tokens":2,
            "reasoning_output_tokens":0,"total_tokens":12});
        json!({"thread_id":"thread","response_id":"a","turn_id":turn,
            "usage":tokens,"thread_token_usage":tokens})
    }

    #[test]
    fn random_turns_only_exclude_an_exact_reopen() {
        let random = "ffffffff-ffff-4000-8000-000000000001";
        let ordered = "0199f7a0-0000-7000-8000-000000000002";
        let mut state = CodexCharged::new(true);
        state.turn_line("task_started", Some(random));
        state.turn_line("task_complete", Some(random));
        let mut reopened = state.clone();
        reopened.turn_line("task_started", Some(random));
        assert!(!reopened.bills(record(random), "thread"));
        state.turn_line("task_started", Some(ordered));
        assert!(state.bills(record(ordered), "thread"));
    }

    #[test]
    fn a_closed_turn_stays_closed_after_a_turn_of_the_other_kind() {
        let ordered = "0199f7a0-0000-7000-8000-000000000002";
        let random = "ffffffff-ffff-4000-8000-000000000001";
        for (first, second) in [(ordered, random), (random, ordered)] {
            let mut state = CodexCharged::new(true);
            for id in [first, second] {
                state.turn_line("task_started", Some(id));
                state.turn_line("task_complete", Some(id));
            }
            let mut state: CodexCharged = serde_json::from_value(json!(state)).unwrap();
            state.turn_line("task_started", Some(first));
            assert!(!state.bills(record(first), "thread"), "{first}");
        }
    }

    #[test]
    fn earlier_ordered_turns_stay_closed() {
        let mut state = CodexCharged::new(true);
        let earlier = "0199f7a0-0000-7000-8000-000000000001";
        state.turn_line(
            "task_complete",
            Some("0199f7a0-0001-7000-8000-000000000001"),
        );
        state.turn_line("task_started", Some(earlier));
        assert!(!state.bills(record(earlier), "thread"));
    }

    #[test]
    fn coverage_precedes_turn_checks_and_survives_restore() {
        let mut state = CodexCharged::default();
        state.turn_line("task_started", Some("1"));
        assert!(!state.bills(record("2"), "thread"));
        let mut state: CodexCharged = serde_json::from_value(json!(state)).unwrap();
        assert!(!state.bills(record("1"), "thread"));
        assert!(state.heap_bytes() > 0);
        assert!(CodexCharged::new(false).bills(record("1"), "thread"));
        assert!(!CodexCharged::new(true).bills(record("1"), "thread"));
    }
}
