//! Native request coverage retained between passes of the item reader.
use super::{native_record, Epoch, OccurrenceReducer, MAX_TURN_ID_BYTES, T6};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CodexBilled {
    covered: Option<(T6, T6, String, bool)>,
    turn: Turn,
    closed: Option<String>,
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

impl CodexBilled {
    pub(crate) fn heap_bytes(&self) -> usize {
        self.covered.as_ref().map_or(0, |c| c.2.capacity())
            + self.closed.as_ref().map_or(0, String::capacity)
            + match &self.turn {
                Turn::Open(id) => id.capacity(),
                _ => 0,
            }
    }

    pub(crate) fn turn_line(&mut self, kind: &str, id: Option<&str>) {
        if !matches!(kind, "task_started" | "task_complete" | "turn_aborted") {
            return;
        }
        if let Turn::Open(open) = std::mem::replace(&mut self.turn, Turn::Closed) {
            self.closed = self.closed.take().max(Some(open));
        }
        let Some(id) = id.filter(|id| valid(id)) else {
            return;
        };
        // Turn ids increase with time. Keep only the highest closed id and
        // decline out-of-order starts as well as reopens.
        if self.closed.as_deref().is_some_and(|last| id <= last) {
            return;
        }
        if kind == "task_started" {
            self.turn = Turn::Open(id.to_owned());
        } else {
            self.closed = Some(id.to_owned());
        }
    }

    pub(crate) fn bills(&mut self, payload: Value, session: &str) -> bool {
        let mut line = Value::Null;
        line["payload"] = payload;
        let Some(native) = native_record(&line, Some(session)) else {
            return false;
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
        let Some(id) = native.turn_id.filter(|id| valid(id)) else {
            return false;
        };
        // Counting may begin inside a turn. Only the first native can bind it.
        if matches!(self.turn, Turn::Unknown) {
            self.turn = Turn::Open(id.clone());
        }
        matches!(&self.turn, Turn::Open(open) if *open == id)
            && counted == native.usage
            && counted[..5].iter().any(|&n| n != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn coverage_precedes_turn_checks_and_survives_restore() {
        let tokens = json!({"input_tokens":10,"cached_input_tokens":0,"output_tokens":2,
            "reasoning_output_tokens":0,"total_tokens":12});
        let record = |turn| {
            json!({"thread_id":"thread","response_id":"a","turn_id":turn,
            "usage":tokens,"thread_token_usage":tokens})
        };
        let mut state = CodexBilled::default();
        state.turn_line("task_started", Some("1"));
        assert!(!state.bills(record("2"), "thread"));
        let mut state: CodexBilled = serde_json::from_value(json!(state)).unwrap();
        assert!(!state.bills(record("1"), "thread"));
        assert!(state.heap_bytes() > 0);
        assert!(CodexBilled::default().bills(record("1"), "thread"));
    }
}
