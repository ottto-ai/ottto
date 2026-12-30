//! Claude output selection through the evidence and identity pipeline.

use super::*;

/// [regress] Only a larger output on an otherwise matching, counted request
/// without advisor parts can replace the file's output.
#[test]
fn reported_output_follows_its_own_request() {
    let root = "1338a80a-f36e-4cbc-a5bb-50fc66430ba5";
    // File and reported output, expected total input and output, coverage.
    for (case, file, reported, input, output, covered) in [
        ("higher", 2, 9, 10, 9, true),
        ("unpriced", 2, 9, 10, 9, true),
        ("lower", 9, 2, 10, 9, false),
        ("input differs", 2, 9, 10, 2, false),
        ("empty", 0, 9, 7, 3, false),
        ("advisor", 2, 9, 13, 2, false),
        ("empty beside idless", 0, 0, 7, 3, false),
    ] {
        let dir = temp_dir("reported-output");
        let support = dir.join("support");
        let native_input = if file == 0 { 0 } else { 10 };
        let mut request = json!({
            "type":"assistant", "sessionId":root, "timestamp":"2026-08-02T07:00:01Z",
            "requestId":"r", "message":{"id":"first", "model":"claude-haiku-4-5",
                "usage":{"input_tokens":native_input,"output_tokens":file}}
        });
        if case == "advisor" {
            request["message"]["usage"]["iterations"] = json!([
                {"type":"message","input_tokens":10,"output_tokens":2},
                {"type":"advisor_message","model":"claude-opus-4-8","input_tokens":3}
            ]);
        }
        let mut lines = vec![request];
        if file == 0 {
            let mut other = lines[0].clone();
            other.as_object_mut().unwrap().remove("requestId");
            other["message"]["id"] = json!("second");
            other["message"]["usage"] = json!({"input_tokens":7,"output_tokens":3});
            lines.push(other);
        }
        fs::write(dir.join(format!("{root}.jsonl")), jsonl_body(&lines)).unwrap();
        let mut row = complete_api_row(root, "r", 1, native_input, reported, 0);
        if case == "input differs" {
            row.input_tokens += 1;
        }
        if case == "unpriced" {
            row.cost_usd_micros = None;
        }
        e2_resign(&mut row);
        e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, root, &[row]);
        e2_write_rows(
            &support,
            "local-otel/claude-code-trace-ownership",
            root,
            &[complete_trace_row(root, "r", "")],
        );
        // Keep the idless neighbor in the same hour and outside any copied prefix.
        let (items, _, failed) =
            claude_request_money::e2::with_fixture_birth(1_785_542_400_000_000_000, || {
                e2_page(
                    std::slice::from_ref(&dir),
                    &support,
                    &mut ScanIndex::default(),
                )
            });
        assert!(!failed, "{case}");
        assert_eq!(items.len(), 1, "{case}");
        let item = &items[0];
        assert_eq!(
            (item.request_count, item.input_tokens, item.output_tokens),
            (1, input, output),
            "{case}"
        );
        assert_eq!(item.telemetry_owned_complete, Some(covered), "{case}");
        let cost = item
            .cost
            .as_ref()
            .and_then(|cost| cost.total_cost_usd.as_deref());
        assert_eq!(cost, (case == "higher").then_some("0.0001"), "{case}");
        fs::remove_dir_all(dir).unwrap();
    }
}
