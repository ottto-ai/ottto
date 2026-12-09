//! Resource replay of the Codex fresh-data probe's settled answers: a settled
//! Codex corpus, zero-read passes and one hint pass with one append, run with
//! the memo active and bypassed.

use super::*;
use crate::snapshots::discovery::traversal::fresh_probe::{
    take_page_counts_for_test, without_memo_for_test,
};

/// Zero-read passes after the seed.
const ZERO_READ_PASSES: usize = 6;
const CODEX_FILES: usize = 3_400;

/// Answers the memo holds and its charged bytes, equal to its allocated heap
/// (`memo_charge_is_its_heap_and_stays_flat_across_passes`).
fn memo_size(driver: &Driver<'_>) -> (usize, usize) {
    driver
        .fixture
        .cache
        .with_cursor(|cursor| {
            let memo = &cursor.headers.fresh_probes;
            (
                memo.len_for_test(),
                memo.charged_bytes().unwrap_or(usize::MAX),
            )
        })
        .unwrap_or_default()
}

fn energy_nj() -> Option<u64> {
    crate::local_resource_diagnostics::DiskBytes::now().and_then(|disk| disk.energy_nj_for_test())
}

/// [measure] Prints one JSON row per pass and mode (select, step, hydrate
/// and finish wall and CPU, head reads, pages, energy where the platform
/// reports it). The memo selects the same pages as the live probe. It fills
/// by the second zero-read pass, and from the pass after its first fill its
/// selection runs at most a fifth of the live probe's head reads.
#[test]
#[ignore = "resource-regression advisory workflow only"]
fn resource_codex_settled_probe_memo() {
    let mut selected: [Vec<Vec<BTreeSet<String>>>; 2] = Default::default();
    let mut select_reads: [Vec<u64>; 2] = Default::default();
    let mut fills: [Vec<usize>; 2] = Default::default();
    // Warm restart: (select head reads, settled fills) per pass.
    let mut restart = Vec::new();
    // Memo arm: (answers, charged bytes) after each pass.
    let mut sizes = Vec::new();
    for (arm, (mode, memo)) in [("memo", true), ("bypass", false)].into_iter().enumerate() {
        // Same seed, same content: only the temporary root differs.
        let corpus = Corpus::generate([4, CODEX_FILES, 2]);
        let base = corpus._temp.to_string_lossy().into_owned();
        let mut driver = seed(&corpus, 1);
        for pass in 1..=ZERO_READ_PASSES + 1 {
            let hint = pass > ZERO_READ_PASSES;
            if hint {
                corpus.append(1, 2);
                driver.pending_hints.push(corpus.files[1][0].clone());
            }
            let seconds = 60_000 + 30 * pass as u64;
            let before = energy_nj();
            take_page_counts_for_test();
            let ((), costs) = observe_phases(|| {
                if memo {
                    driver.page(seconds);
                } else {
                    without_memo_for_test(|| driver.page(seconds));
                }
            });
            let energy = before
                .zip(energy_nj())
                .map(|(before, after)| after.saturating_sub(before));
            let phase = |name: &str| costs.phases.get(name).copied().unwrap_or_default();
            let [live_pages, settled, unsettled] = take_page_counts_for_test();
            let (memo_answers, memo_bytes) = memo_size(&driver);
            let row = json!({
                "mode": mode,
                "pass": pass,
                "kind": if hint { "hint" } else { "zero_read" },
                "pages": costs.selected.len(),
                "select_wall_us": phase("select")[0],
                "select_cpu_us": phase("select")[1],
                "step_wall_us": phase("step")[0],
                "step_cpu_us": phase("step")[1],
                "hydrate_wall_us": phase("hydrate")[0],
                "hydrate_cpu_us": phase("hydrate")[1],
                "finish_wall_us": phase("finish")[0],
                "finish_cpu_us": phase("finish")[1],
                "select_load_head_calls": phase("select")[2],
                "load_head_calls": costs.phases.values().map(|row| row[2]).sum::<u64>(),
                "energy_nj": energy,
                "live_pages": live_pages,
                "settled_misses": settled,
                "unsettled_misses": unsettled,
                "memo_answers": memo_answers,
                "memo_bytes": memo_bytes,
            });
            println!("resource_codex_probe_memo {row}");
            if memo {
                sizes.push((memo_answers, memo_bytes));
            }
            select_reads[arm].push(phase("select")[2]);
            fills[arm].push(settled);
            selected[arm].push(
                costs
                    .selected
                    .iter()
                    .map(|keys| {
                        keys.iter()
                            .map(|key| key.strip_prefix(base.as_str()).unwrap_or(key).to_owned())
                            .collect()
                    })
                    .collect(),
            );
        }
        if memo {
            // A new process: the persisted heads stay, the memo starts empty.
            driver.fixture.cache = Arc::default();
            driver.fixture.on_committed_route(driver.session.path());
            for pass in 1..=2u64 {
                take_page_counts_for_test();
                let ((), costs) = observe_phases(|| {
                    driver.page(70_000 + 30 * pass);
                });
                let [live_pages, settled, unsettled] = take_page_counts_for_test();
                let select = costs.phases.get("select").copied().unwrap_or_default();
                let row = json!({
                    "mode": mode,
                    "pass": pass,
                    "kind": "restart",
                    "select_wall_us": select[0],
                    "select_cpu_us": select[1],
                    "select_load_head_calls": select[2],
                    "live_pages": live_pages,
                    "settled_misses": settled,
                    "unsettled_misses": unsettled,
                });
                println!("resource_codex_probe_memo {row}");
                restart.push((select[2], settled));
            }
        }
    }
    assert_eq!(selected[0], selected[1], "the memo selects the same pages");
    // Pass 1 fills every answer. Its commit then writes each head for the
    // first time, which drops those answers, so a cold start hits from pass
    // 3. The warm restart below writes no new heads and hits on pass 2.
    assert!(fills[0][0] > 0, "the memo fills on pass 1: {:?}", fills[0]);
    let passes = select_reads[0].iter().zip(&select_reads[1]).enumerate();
    for (pass, (memo, live)) in passes.take(ZERO_READ_PASSES).skip(2) {
        assert!(
            memo * 5 <= *live,
            "pass {}: {memo} memo vs {live} live head reads",
            pass + 1
        );
    }
    let settled = sizes[1].1;
    for (pass, &(answers, bytes)) in sizes.iter().enumerate() {
        assert!(
            bytes <= 260 * answers.max(1) && (pass == 0 || bytes <= settled),
            "pass {}: {answers} answers in {bytes} bytes",
            pass + 1
        );
    }
    let [(first_reads, first_fills), (second_reads, _)] = restart[..] else {
        panic!("two restart passes: {restart:?}");
    };
    assert!(
        first_fills > 0 && second_reads * 5 <= first_reads,
        "warm restart fills on its first pass: {restart:?}"
    );
}
