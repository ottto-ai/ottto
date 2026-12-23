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
}
