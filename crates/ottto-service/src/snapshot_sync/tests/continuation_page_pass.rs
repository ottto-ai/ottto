// The state-v2 row of a continuation page: only a page the worker accepts
// reports its pass. Runs on a scoped thread with captured diagnostics; nothing
// here reads a transcript or opens a socket.

use super::*;

/// [behaviour] The worker's own classification decides the page's state-v2
/// row: an accepted page (no snapshots before EOF) prints one
/// `continuation_page` row; a page that produced snapshots ends as
/// `Unexpected` and its pass is dropped unreported.
#[test]
fn only_accepted_pages_report_their_state_v2_pass() {
    let codex = CONTINUATION_SOURCE;
    for (snapshots, accepted) in [(0, true), (1, false)] {
        // A fresh worker thread, as `on_worker` runs the page.
        let (end, rows) = std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    crate::local_resource_diagnostics::capture(|| {
                        let _route = crate::local_resource_diagnostics::stage_memory::route(codex);
                        let state_v2 = crate::snapshots::StateV2Pass::own(codex);
                        crate::snapshots::state_v2_pass_start();
                        accepted_page(Ok(ContinuationScan::Uncommitted {
                            ticket: None,
                            snapshots,
                            state_v2,
                        }))
                    })
                })
                .join()
                .unwrap()
        });
        assert_eq!(matches!(end, Ok(None)), accepted, "{snapshots}");
        assert_eq!(
            matches!(end, Err(WorkerEnd::Unexpected)),
            !accepted,
            "{snapshots}"
        );
        let completions = rows
            .iter()
            .filter(|row| {
                row["stage"] == "state_v2"
                    && row["source"] == "codex"
                    && row["counts"]["pass_end"] == "continuation_page"
            })
            .count();
        assert_eq!(completions, usize::from(accepted), "{rows:?}");
    }
}
