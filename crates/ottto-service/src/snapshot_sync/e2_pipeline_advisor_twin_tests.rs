//! Same-session twins of one request with an advisor part compare model by
//! model.

use super::*;

/// One uncopied row: `(id, own input, advisor input, executor model)`.
type AdvisorRow<'a> = (&'a str, u64, Option<u64>, &'a str);
/// Twin rows a and b, then emitted input, dropped copies, disclosed overcounts.
type AdvisorTwinCase<'a> = (&'a [AdvisorRow<'a>], &'a [AdvisorRow<'a>], u64, u64, u64);

/// Uncopied rows of one request with an advisor part.
fn uncopied_advisor_rows(rows: &[AdvisorRow<'_>]) -> String {
    rows.iter()
        .map(|(id, own, advisor, model)| {
            let mut row: serde_json::Value =
                serde_json::from_str(&line(ROOT, id, AT, *own)).unwrap();
            row["message"]["model"] = json!(model);
            let mut iterations =
                vec![json!({"type":"message","input_tokens":own,"output_tokens":0})];
            if let Some(advisor) = advisor {
                iterations.push(json!({"type":"advisor_message","model":"claude-opus-4-8",
                    "input_tokens":advisor,"output_tokens":0}));
            }
            row["message"]["usage"] =
                json!({"input_tokens":own,"output_tokens":0,"iterations":iterations});
            row.to_string() + "\n"
        })
        .collect()
}

/// [money] Same-session twins of one request compare model by model: a copy
/// is dropped only for one that holds its own usage and each advisor part. A
/// larger executor without the advisor part never erases the advisor row;
/// both copies stay counted and the overcount is disclosed; so do copies
/// whose executors price under different models. Both discovery orders.
#[test]
fn e2_pipeline_uncopied_t_advisor_parts() {
    const H: &str = "claude-haiku-4-5";
    const S: &str = "claude-sonnet-4-5";
    let cases: [AdvisorTwinCase<'_>; 4] = [
        (&[("R", 10, Some(3), H)], &[("R", 10, Some(3), H)], 13, 1, 0),
        (&[("R", 10, None, H)], &[("R", 10, Some(3), H)], 13, 1, 0),
        (&[("R", 10, Some(3), H)], &[("R", 12, None, H)], 25, 0, 1),
        (&[("R", 10, Some(3), H)], &[("R", 10, Some(3), S)], 26, 0, 1),
    ];
    for (n, (a, b, input, drops, overcount)) in cases.into_iter().enumerate() {
        for a_first in [true, false] {
            with_e2(|| {
                let (c, _) = uncopied_pair(
                    &format!("advisor-{n}"),
                    a_first,
                    &uncopied_advisor_rows(a),
                    &uncopied_advisor_rows(b),
                );
                e2::take_diag();
                let page = ready(
                    &c,
                    &E2ScanFixture::default(),
                    ScanIndex::default(),
                    100,
                    false,
                );
                literal(&page);
                let result = body(&page, ROOT).unwrap();
                assert_eq!(result.input_tokens, input, "case {n} a_first {a_first}");
                assert_eq!(result.removed_request_count.unwrap_or(0), drops);
                assert_eq!(
                    copy_diag(&["copy_prefix_twin_page_removed", "twin_overcount_kept"]),
                    [drops, overcount],
                    "case {n} a_first {a_first}"
                );
                if n == 0 {
                    // The dropped copy is removed whole; each model's row once.
                    assert_eq!(
                        result
                            .removed_usage
                            .as_ref()
                            .map(|usage| usage.input_tokens),
                        Some(13),
                        "a_first {a_first}"
                    );
                    let mut rows = std::collections::BTreeMap::<&str, (u64, u64)>::new();
                    for row in &result.model_usage {
                        let entry = rows.entry(row.model.as_str()).or_default();
                        entry.0 += row.input_tokens;
                        entry.1 += row.request_count;
                    }
                    assert_eq!(
                        rows,
                        std::collections::BTreeMap::from([
                            (H, (10, 1)),
                            ("claude-opus-4-8", (3, 0))
                        ]),
                        "a_first {a_first}"
                    );
                }
            });
        }
    }
}
