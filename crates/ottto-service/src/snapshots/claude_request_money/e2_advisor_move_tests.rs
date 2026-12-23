//! An advisor part moves with its request's identity.

use super::*;

/// [money] An advisor-bearing request (executor 10 input, advisor 3 on
/// another model) that its identity moves to another account after
/// attachment. Priced, its reported slot holds the whole request and moves
/// it: 13 input, 1 request, 7 micros. Costless, the unpriced executor slot
/// (10 input, 1 request) and the advisor part (3 input, no request) move
/// together. Nothing stays under the first account and nothing fails.
#[test]
fn e2_identity_move_carries_the_advisor_part() {
    const ADVISOR: &str = "claude-opus-4-8";
    for cost in [Some(7), None] {
        let p = root_file("advisor-move");
        let index = ScanIndex::default();
        let mut advised = line("r", &at(1), 10);
        advised["message"]["usage"]["iterations"] = json!([
            {"type":"message","input_tokens":10,"output_tokens":1},
            {"type":"advisor_message","model":ADVISOR,"input_tokens":3,"output_tokens":0}
        ]);
        let mut items = vec![parse(&p, Some(t0()), &index, &[advised])];
        let mut telemetry = row("r", 1, 10);
        telemetry.cost_usd_micros = cost;
        let telemetry = refingerprint(telemetry);
        attach_page(&mut items, &sidecar(std::slice::from_ref(&telemetry)));
        let occurrence = items[0]
            .claude_usage_occurrences
            .values()
            .next()
            .unwrap()
            .clone();
        assert_eq!(occurrence.advisor.len(), 1, "cost={cost:?}");
        let moved: AccountPartition =
            Some(std::sync::Arc::new(claude_request_identity::AuthorityKey {
                login: Some("b".into()),
                org: None,
                basis: claude_request_identity::TELEMETRY_LOGIN,
                account_source: None,
            }));
        let fold = items[0].claude_money.as_deref_mut().unwrap();
        place_request_identity(
            fold,
            &occurrence,
            Some(&telemetry),
            None,
            moved.clone(),
            IdentityCaller::Request,
        );
        assert_eq!(fold.entity.certificate_failure, None, "cost={cost:?}");
        // (input, requests, cost micros, unpriced) under one account and side.
        let side = |partition: &AccountPartition, advisor: bool| {
            fold.entity
                .grains
                .iter()
                .filter(|((key, _, at), _)| at == partition && (key.1 == ADVISOR) == advisor)
                .fold((0, 0, 0, 0), |(i, r, c, u), (_, grain)| {
                    (
                        i + grain.tokens.input,
                        r + grain.requests,
                        c + grain.cost_micros,
                        u + grain.unpriced,
                    )
                })
        };
        assert_eq!(side(&None, false), (0, 0, 0, 0), "cost={cost:?}");
        assert_eq!(side(&None, true), (0, 0, 0, 0), "cost={cost:?}");
        if cost.is_some() {
            assert_eq!(side(&moved, false), (13, 1, 7, 0));
            assert_eq!(side(&moved, true), (0, 0, 0, 0));
        } else {
            assert_eq!(side(&moved, false), (10, 1, 0, 1));
            assert_eq!(side(&moved, true), (3, 0, 0, 1));
        }
        cleanup(&[&p]);
    }
}
