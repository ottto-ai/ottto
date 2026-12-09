use super::{with_seen, Counts, Relaxed};
use crate::local_resource_diagnostics::{
    capture, pass_outcomes, source_finish, source_prepare, PassOutcomes, PASS_OUTCOMES, TEST_OUTPUT,
};
use serde_json::Value;

pub(crate) fn isolate_for_test() -> impl Drop {
    struct Restore(u8);
    impl Drop for Restore {
        fn drop(&mut self) {
            with_seen(|seen| seen.store(self.0, Relaxed));
        }
    }
    Restore(with_seen(|seen| seen.swap(0, Relaxed)))
}

pub(crate) fn observe<T>(f: impl FnOnce() -> T) -> (T, Value) {
    struct Restore(Option<PassOutcomes>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PASS_OUTCOMES.set(self.0.take());
        }
    }
    let _restore = Restore(PASS_OUTCOMES.replace(Some(PassOutcomes::default())));
    let result = f();
    let counts = PASS_OUTCOMES.take().unwrap().stored_proof;
    (result, serde_json::to_value(counts).unwrap())
}

#[test]
fn populated_finish_ends_with_ordered_saturating_counts() {
    let _flags = isolate_for_test();
    capture(|| {
        source_prepare("claude_code", || (), |_| false);
        source_finish("claude_code", false, || {
            pass_outcomes(|pass| {
                pass.stored_proof = Some(Counts {
                    holds: u64::MAX - 1,
                    ..Counts::default()
                });
            });
            super::placement();
            super::scope_roots(2);
            super::census(6, 7);
            // Only the census sets coverage and the holds bit here.
            assert_eq!(with_seen(|seen| seen.load(Relaxed)), 7);
            Ok(())
        })
        .unwrap();
        TEST_OUTPUT.with_borrow(|lines| {
            assert!(lines.as_ref().unwrap().last().unwrap().ends_with(
                r#","stored_proof":{"placements":1,"scope_roots":2,"holds":18446744073709551615,"witness_families":7}}}}"#
            ));
        });
    });
}
