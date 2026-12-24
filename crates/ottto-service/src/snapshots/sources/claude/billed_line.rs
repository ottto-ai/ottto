//! Read a single prompt for item attribution using the transcript money fields.
use super::line::{
    claude_code_delta_usage, claude_code_effective_input_context, claude_code_usage_dedup_key,
};
use serde_json::{json, Value};

pub(crate) struct ClaudeChargedLine {
    pub(crate) reply: Option<String>,
    pub(crate) types: [u64; 4],
    pub(crate) output: u64,
    pub(crate) thinking: u64,
}

pub(crate) fn claude_charged_line(
    message: Option<&str>,
    request: Option<&str>,
    usage: Value,
) -> Option<ClaudeChargedLine> {
    let mut record = json!({"message":{"id":message},"requestId":request});
    record["message"]["usage"] = usage;
    let billed = claude_code_delta_usage(&record)?;
    // Several calls can share one record. Their sum has no single item order.
    if billed.effective_input_context()
        != claude_code_effective_input_context(&record["message"]["usage"])
    {
        return None;
    }
    Some(ClaudeChargedLine {
        reply: claude_code_usage_dedup_key(&record),
        types: [
            billed.cache_read_tokens,
            billed.cache_creation_1h_tokens,
            billed.cache_creation_5m_tokens,
            billed.input_tokens,
        ],
        output: billed.output_tokens,
        thinking: billed.reasoning_output_tokens,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_one_iteration_and_refuses_a_sum_of_prompts() {
        let one = json!({"input_tokens":3, "cache_read_input_tokens":5,
            "cache_creation":{"ephemeral_1h_input_tokens":7,"ephemeral_5m_input_tokens":2}});
        let read = |id, calls: Value| {
            claude_charged_line(
                Some("m"),
                Some(id),
                json!({"input_tokens":0,
                "iterations":calls,"output_tokens":9,"reasoning_output_tokens":4}),
            )
        };
        let a = read("a", json!([one])).unwrap();
        assert_eq!(a.types, [5, 7, 2, 3]);
        assert_eq!((a.output, a.thinking), (9, 4));
        assert_ne!(a.reply, read("b", json!([one])).unwrap().reply);
        assert!(read("a", json!([one, one])).is_none());
    }

    // An advisor's call ran on another model and has a cost row of its own.
    // The reply's own call is the request its items belong to.
    #[test]
    fn an_advisor_part_leaves_the_replys_own_call_as_the_charge() {
        let own = json!({"type":"message","input_tokens":3,"cache_read_input_tokens":5,
            "cache_creation":{"ephemeral_1h_input_tokens":7,"ephemeral_5m_input_tokens":2},
            "output_tokens":9});
        let advisor = json!({"type":"advisor_message","model":"claude-opus-4-8",
            "input_tokens":11,"cache_read_input_tokens":13,"output_tokens":17});
        // The top level states the reply's own calls and never the advisor's.
        let usage = |calls: u64| {
            let mut entries: Vec<Value> = (0..calls).map(|_| own.clone()).collect();
            entries.push(advisor.clone());
            json!({"input_tokens":3 * calls,"cache_read_input_tokens":5 * calls,
                "cache_creation":{"ephemeral_1h_input_tokens":7 * calls,
                    "ephemeral_5m_input_tokens":2 * calls},
                "output_tokens":9 * calls,"iterations":entries})
        };
        let cost = |of: &Value| {
            let record = json!({"message":{"id":"m","usage":of},"requestId":"a"});
            let cost = claude_code_delta_usage(&record).unwrap();
            let types = [
                cost.cache_read_tokens,
                cost.cache_creation_1h_tokens,
                cost.cache_creation_5m_tokens,
                cost.input_tokens,
            ];
            (types, cost.output_tokens)
        };
        let one = usage(1);
        let line = claude_charged_line(Some("m"), Some("a"), one.clone()).unwrap();
        assert_eq!((line.types, line.output), ([5, 7, 2, 3], 9));
        assert_eq!((line.types, line.output), cost(&one));
        let rows = super::super::line::claude_code_advisor_usage(&one);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].model, "claude-opus-4-8");
        let row = &rows[0].usage;
        assert_eq!((row.input_tokens, row.cache_read_tokens), (11, 13));
        // Several calls of the reply's own model in one record: cost keeps
        // their sum, and no single prompt has that size.
        let two = usage(2);
        assert_eq!(cost(&two), ([10, 14, 4, 6], 18));
        assert!(claude_charged_line(Some("m"), Some("a"), two).is_none());
    }
}
