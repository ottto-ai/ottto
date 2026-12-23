use super::*;

#[cfg(target_os = "linux")]
fn reference() -> tiktoken_rs::CoreBPE {
    tiktoken_rs::o200k_base().expect("o200k_base builds")
}

#[cfg(target_os = "linux")]
fn ours(text: &str) -> u64 {
    count_for_test(text).expect("the meter counts")
}

#[cfg(target_os = "linux")]
/// Texts that exercise every pattern branch, contractions, digits, newline
/// runs, trailing spaces, punctuation runs, multibyte letters and emoji.
fn corpus() -> Vec<String> {
    let mut texts: Vec<String> = [
        "",
        " ",
        "a",
        "Hello, world!",
        "You're right; it's what we'd've done.",
        "I'LL GO. They'RE here. WE'VE won.",
        "12345 678901 3.14159 1e10 0x1F",
        "line one\nline two\r\n\r\n\n  indented\n\t\ttabs\n",
        "trailing spaces   \n   leading",
        "    four spaces then text",
        "punctuation!!! ??? ... --- /// \\\\ ### $$$",
        "{\"key\": [1, 2, 3], \"nested\": {\"a\": null, \"b\": true}}",
        "fn main() { println!(\"{}\", x + 1); } // comment",
        "Ünïcödé façade naïve coöperate Straße ĲSSELMEER",
        "Привет, мир! Как дела?",
        "こんにちは世界。今日はいい天気ですね。",
        "你好，世界！这是一个测试。",
        "مرحبا بالعالم",
        "שלום עולם",
        "emoji 🙂🚀👩‍👩‍👧‍👦 flags 🇮🇱🇯🇵 and ZWJ",
        "मानक हिन्दी देवनागरी",
        "mixedCASEWordsAndCamelCaseIdentifiers_with_snake_case",
        "https://example.com/path?query=1&b=2#frag",
        "<|endoftext|> is ordinary text here",
        "\u{feff}\u{200b}zero width\u{00a0}nbsp",
        // The restored lookahead: a run gives back its last character, and
        // matching resumes at it.
        "\t\tx",
        "   .",
        " 1",
        "  \n  a",
        "ends in spaces   ",
        "\u{3000}\u{3000}\u{3000}word",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    texts.push("word ".repeat(2000));
    texts.push("x".repeat(5000));
    texts.push(" \n".repeat(3000));
    texts.push("ab".repeat(4096) + "\n" + &"日本".repeat(1024));
    texts
}

/// Python tiktoken's counts (`o200k_base`, `encode_ordinary`) on the
/// committed corpus: the wire method's reference.
#[cfg(target_os = "linux")]
#[test]
fn counts_equal_python_tiktoken_on_the_parity_corpus() {
    let corpus: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/start_token_meter/o200k_parity_corpus.json"
    ))
    .unwrap();
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/start_token_meter/o200k_parity_counts.json"
    ))
    .unwrap();
    let items = corpus["items"].as_array().unwrap();
    let counts = golden["counts"].as_array().unwrap();
    assert_eq!(items.len(), counts.len());
    for (index, (item, count)) in items.iter().zip(counts).enumerate() {
        let text = match item.get("text") {
            Some(text) => text.as_str().unwrap().to_string(),
            None => {
                item["repeat"]
                    .as_str()
                    .unwrap()
                    .repeat(item["times"].as_u64().unwrap() as usize)
                    + item.get("suffix").and_then(|s| s.as_str()).unwrap_or("")
            }
        };
        assert_eq!(Some(ours(&text)), count.as_u64(), "item {index}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn counts_equal_tiktoken_on_the_corpus() {
    let bpe = reference();
    for text in corpus() {
        assert_eq!(
            ours(&text),
            bpe.encode_ordinary(&text).len() as u64,
            "text of {} bytes",
            text.len()
        );
    }
}

/// Each span gets the tokens whose bytes lie wholly inside it, from the same
/// pass as the total: tiktoken's own token boundaries on every line of the
/// corpus, CRLF and empty lines included.
#[cfg(target_os = "linux")]
#[test]
fn span_tokens_follow_tiktokens_token_boundaries() {
    let bpe = reference();
    let mut texts = corpus();
    texts.push(DEFERRED_BLOCK.to_string());
    for text in texts {
        let spans: Vec<Range<usize>> = text
            .lines()
            .map(|line| {
                let start = line.as_ptr() as usize - text.as_ptr() as usize;
                start..start + line.len()
            })
            .collect();
        let mut expected = vec![0; spans.len()];
        let mut at = 0;
        for token in bpe.encode_ordinary(&text) {
            let end = at + bpe.decode_bytes(&[token]).unwrap().len();
            if let Some(slot) = spans
                .iter()
                .position(|span| span.start <= at && end <= span.end)
            {
                expected[slot] += 1;
            }
            at = end;
        }
        let mut meter = Meter::build().unwrap();
        let mut within = vec![0; spans.len()];
        assert_eq!(
            meter.count(&text, &spans, &mut within),
            Ok(ours(&text)),
            "text of {} bytes",
            text.len()
        );
        assert_eq!(within, expected, "text of {} bytes", text.len());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn every_ascii_character_counts_like_tiktoken() {
    let bpe = reference();
    for byte in 0u8..128 {
        let text = (byte as char).to_string();
        assert_eq!(
            ours(&text),
            bpe.encode_ordinary(&text).len() as u64,
            "byte {byte}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_table_holds_every_ordinary_rank() {
    let bpe = reference();
    let table = Table::open(TABLE).expect("the linked table is valid");
    let ranks = le_u32(TABLE, 12).unwrap();
    for rank in 0..ranks {
        let bytes = bpe.decode_bytes(&[rank]).expect("an ordinary rank decodes");
        assert_eq!(table.rank(&bytes), Some(rank), "rank {rank}");
    }
    assert!(
        bpe.decode_bytes(&[ranks]).is_err(),
        "no ordinary rank after the count"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_max_rank_token_is_one_token() {
    let bpe = reference();
    let ranks = le_u32(TABLE, 12).unwrap();
    let bytes = bpe.decode_bytes(&[ranks - 1]).unwrap();
    if let Ok(text) = std::str::from_utf8(&bytes) {
        assert_eq!(ours(text), bpe.encode_ordinary(text).len() as u64);
    }
}

#[test]
fn a_damaged_table_is_refused_without_a_panic() {
    let mut bytes = TABLE.to_vec();
    bytes[0] ^= 1;
    let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
    assert!(Table::open(leaked).is_none());
    let short: &'static [u8] = &TABLE[..TABLE.len() - 1];
    assert!(Table::open(short).is_none());
}

/// The embedded table holds no raw copy of its own vocabulary: no stored
/// byte equals its raw byte, and no token of six bytes or more (long enough
/// that a chance match inside the packed integers is negligible), decoded
/// independently by tiktoken-rs, appears anywhere in the linked bytes,
/// across entry boundaries included, while each one is still found through
/// the stored transform.
#[test]
fn the_table_holds_no_raw_vocabulary() {
    const PREFIX: usize = 6;
    let bpe = tiktoken_rs::o200k_base().expect("o200k_base builds");
    let table = Table::open(TABLE).expect("the linked table is valid");
    let ranks = le_u32(TABLE, 12).unwrap();
    let all: Vec<(u32, Vec<u8>)> = (0..ranks)
        .map(|rank| {
            (
                rank,
                bpe.decode_bytes(&[rank]).expect("an ordinary rank decodes"),
            )
        })
        .collect();
    // No stored byte equals its raw byte, so no entry is stored as itself.
    for (rank, bytes) in &all {
        let (_, stored) = table.stored_token(*rank).expect("every rank is stored");
        assert_eq!(stored.len(), bytes.len(), "rank {rank}");
        assert!(
            stored.iter().zip(bytes).all(|(s, b)| s != b),
            "rank {rank} keeps a raw byte"
        );
    }
    let long: Vec<&(u32, Vec<u8>)> = all
        .iter()
        .filter(|(_, bytes)| bytes.len() >= PREFIX)
        .collect();
    assert!(long.len() >= 1_000, "{} long tokens", long.len());
    let mut by_prefix: std::collections::HashMap<&[u8], Vec<&[u8]>> =
        std::collections::HashMap::new();
    for (rank, bytes) in &long {
        assert_eq!(table.rank(bytes), Some(*rank), "rank {rank}");
        by_prefix.entry(&bytes[..PREFIX]).or_default().push(bytes);
    }
    let raw = TABLE
        .windows(PREFIX)
        .enumerate()
        .filter(|(at, window)| {
            by_prefix
                .get(window)
                .is_some_and(|tokens| tokens.iter().any(|token| TABLE[*at..].starts_with(token)))
        })
        .count();
    assert_eq!(raw, 0, "tokens appear raw in the linked table");
}

/// Text shaped like tool output (code, logs, JSON, paths, numbers, mixed
/// scripts, whitespace runs), from a fixed seed: the same texts every run.
fn tool_output_like_corpus() -> Vec<String> {
    #[rustfmt::skip]
    const FRAGMENTS: &[&str] = &[
        "fn ", "let ", "const ", "impl ", "pub(crate) ", "return ", "self.", "->", "=>", "::",
        "{", "}", "(", ")", "[", "]", ";", ",", ".", "!", "?", "&&", "||", "+=", "//", "/*", "*/",
        "\"", "'", "`", "#", "$", "%", "@", "~", "^", "|", "<", ">", "=", "-", "_", "/", "\\",
        "src/snapshots/session_start.rs", "crates/ottto-service/Cargo.toml", "https://x.test/a?b=1",
        "Compiling", "warning: unused", "error[E0308]: mismatched types", "PASS", "FAIL", "ok",
        "HashMap<Box<[u8]>, u32>", "Option<Vec<String>>", "camelCaseIdentifier",
        "snake_case_identifier", "SCREAMING_CASE", "XMLHttpRequest", "iPhone", "don't", "WE'LL",
        "they're", "it's", "I'd", "you've", "I'm", "0x1F", "3.14159", "1e10", "2026-12-21",
        "12:34:56", "1234567", "000", " ", "  ", "    ", "\t", "\t\t", "\n", "\r\n", "\n\n",
        "  \n", " \n ", "\u{a0}", "\u{3000}", "café", "naïve", "Straße", "Ж", "Привет", "日本語",
        "こんにちは", "שלום", "مرحبا", "🙂", "👩‍👩‍👧", "🇮🇱", "\u{200b}", "\u{301}", "ǅ", "ʰ",
    ];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    (0..240)
        .map(|_| {
            let mut text = String::new();
            let pieces = 200 + (next() % 600) as usize;
            for _ in 0..pieces {
                match next() % 10 {
                    // A random lower/upper/digit run makes pieces the
                    // vocabulary lacks, so they need a merge.
                    0 => {
                        for _ in 0..1 + next() % 14 {
                            let c =
                                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                                    [(next() % 62) as usize];
                            text.push(c as char);
                        }
                    }
                    _ => text.push_str(FRAGMENTS[(next() as usize) % FRAGMENTS.len()]),
                }
            }
            text
        })
        .collect()
}

/// The anchored search finds exactly the pieces the unanchored `find_at`
/// found, on the corpus and on tool-output-like text.
#[test]
fn the_anchored_search_finds_the_same_pieces() {
    let old = regex::Regex::new(O200K_PATTERN_LINEAR).unwrap();
    let meter = Meter::build().unwrap();
    let mut texts = tool_output_like_corpus();
    texts.extend(
        [
            "",
            " ",
            "\t\tx",
            "   .",
            "  \n  a",
            "ends in spaces   ",
            "a\u{301}b",
            "\r\r\n\n",
            "\u{85}\u{2028}x",
            "'s 're",
            "1234567890",
        ]
        .map(str::to_string),
    );
    for text in &texts {
        let mut at = 0;
        loop {
            let want = old.find_at(text, at).map(|m| m.range());
            let got = meter.find_at(text, at).map(|m| m.range());
            assert_eq!(got, want, "text of {} bytes at {at}", text.len());
            let Some(range) = want else { break };
            assert_eq!(range.start, at, "a match starts at every position");
            at = lookahead_piece(text, range.start, range.end).end;
        }
    }
}

/// One meter counting many texts (its merged-piece memory warm) gives the
/// same counts as the uncached merge, as a fresh meter and as tiktoken.
#[cfg(target_os = "linux")]
#[test]
fn a_warm_meter_counts_like_a_fresh_one_and_tiktoken() {
    let bpe = reference();
    let mut warm = Meter::build().unwrap();
    let mut texts = tool_output_like_corpus();
    texts.extend(corpus());
    for round in 0..2 {
        for text in &texts {
            let counted = warm.count(text, &[], &mut []).unwrap();
            let mut fresh = Meter::build().unwrap();
            assert_eq!(counted, fresh.count(text, &[], &mut []).unwrap());
            assert_eq!(
                counted,
                bpe.encode_ordinary(text).len() as u64,
                "round {round}, text of {} bytes",
                text.len()
            );
        }
    }
    assert!(!warm.merged.is_empty(), "merged pieces were remembered");
    assert!(warm.merged.len() <= MAX_CACHED_PIECES);
    for (piece, tokens) in &warm.merged {
        assert!(piece.len() <= MAX_CACHED_PIECE_BYTES);
        assert_eq!(Some(u64::from(*tokens)), warm.table.piece_tokens(piece));
    }
}

/// The allocation-free merge gives the heap merge's count for every piece
/// length it takes, on pieces from tool-output-like text and on fixed-seed
/// bytes (ASCII-heavy, so many pairs are tokens, and arbitrary).
#[test]
fn the_small_merge_counts_like_the_heap_merge() {
    let meter = Meter::build().unwrap();
    let check = |piece: &[u8]| -> bool {
        let small = (2..=SMALL_PIECE_BYTES).contains(&piece.len());
        if small {
            assert_eq!(
                meter.table.merge_small(piece),
                meter.table.merge(piece).unwrap().0,
                "piece of {} bytes",
                piece.len()
            );
        }
        small
    };
    let mut checked = 0;
    for text in tool_output_like_corpus()
        .iter()
        .chain(corpus_for_all_hosts().iter())
    {
        let mut at = 0;
        while let Some(found) = meter.find_at(text, at) {
            let piece = lookahead_piece(text, found.start(), found.end());
            checked += usize::from(check(&text.as_bytes()[piece.clone()]));
            at = piece.end;
        }
    }
    assert!(checked > 1_000, "{checked} pieces compared");
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for case in 0..20_000 {
        let n = 2 + (next() as usize) % (SMALL_PIECE_BYTES - 1);
        let piece: Vec<u8> = (0..n)
            .map(|_| match case % 3 {
                0 => b"etaoin shrdlu"[(next() % 13) as usize],
                1 => b"abcdefghijklmnopqrstuvwxyz_0123456789"[(next() % 37) as usize],
                _ => next() as u8,
            })
            .collect();
        assert!(check(&piece));
    }
}

/// A short corpus for the checks that run on every host.
fn corpus_for_all_hosts() -> Vec<String> {
    [
        "Hello, world!",
        "You're right; it's what we'd've done.",
        "mixedCASEWordsAndCamelCaseIdentifiers_with_snake_case",
        "{\"key\": [1, 2, 3], \"nested\": {\"a\": null}}",
        "Ünïcödé façade naïve Straße 日本語 🙂",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "  \n\t\tx   .",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// A full memory stops remembering: counts stay exact and it never grows.
#[test]
fn a_full_piece_memory_stays_full_and_exact() {
    let mut meter = Meter::build().unwrap();
    // Keys end in two NUL bytes, which no corpus text holds.
    for i in 0..MAX_CACHED_PIECES as u32 {
        meter
            .merged
            .insert(i.to_le_bytes().to_vec().into_boxed_slice(), 0);
    }
    let text = tool_output_like_corpus().concat();
    let before = Meter::build().unwrap().count(&text, &[], &mut []).unwrap();
    assert_eq!(meter.count(&text, &[], &mut []).unwrap(), before);
    assert_eq!(meter.merged.len(), MAX_CACHED_PIECES);
}

#[test]
fn the_pattern_is_tiktokens() {
    assert_eq!(O200K_PATTERN, tiktoken_rs::O200K_BASE_PAT_STR);
}

#[test]
fn a_lend_builds_once_and_drops_at_close() {
    let before = crate::local_resource_diagnostics::start_token_meter_counts_for_test();
    let slot = {
        let lend = Lend::open(MeterSlot::default());
        assert_eq!(count("hello world"), Some(2));
        assert_eq!(count("again"), Some(1));
        assert!(lent_for_test());
        lend.close()
    };
    assert!(!slot.is_empty(), "a built meter returns to the page owner");
    // The next step of the same page reuses it.
    let lend = Lend::open(slot);
    assert_eq!(count("hello"), Some(1));
    drop(lend);
    assert!(
        !lent_for_test(),
        "an unclosed lend ends and drops its meter"
    );
    let after = crate::local_resource_diagnostics::start_token_meter_counts_for_test();
    assert_eq!(after[0] - before[0], 1, "one build for the page");
    assert_eq!(after[2] - before[2], 1, "one drop");
}

#[test]
fn a_composition_pass_builds_one_meter_for_all_its_reads() {
    let before = crate::local_resource_diagnostics::start_token_meter_counts_for_test();
    let pass = PassMeter::open();
    for _ in 0..3 {
        let read = Lend::for_composition().expect("no lend is open");
        assert_eq!(count("hello world"), Some(2));
        drop(read);
        assert!(!lent_for_test(), "nothing is lent between reads");
        assert_no_meter("between reads");
    }
    drop(pass);
    assert_no_meter("pass end");
    let after = crate::local_resource_diagnostics::start_token_meter_counts_for_test();
    assert_eq!(after[0] - before[0], 1, "one build for the pass");
    assert_eq!(after[2] - before[2], 1, "dropped once, at the pass end");
    assert_eq!(&after[8..10], &before[8..10], "no boundary event");
    assert_eq!(with_built(|built| built[0].load(Relaxed)), 0);
}

#[test]
fn a_failed_read_does_not_disable_later_reads_of_the_pass() {
    let pass = PassMeter::open();
    let read = Lend::for_composition().expect("no lend is open");
    LENT.with(|lent| {
        let mut lent = lent.borrow_mut();
        let slot = lent.as_mut().expect("the pass slot is lent");
        slot.state = SlotState::Failed;
        slot.rebuilds = MAX_REBUILDS;
    });
    assert_eq!(count("hello world"), None);
    drop(read);
    let read = Lend::for_composition().expect("no lend is open");
    LENT.with(|lent| assert_eq!(lent.borrow().as_ref().map(|slot| slot.rebuilds), Some(0)));
    assert_eq!(
        count("hello world"),
        Some(2),
        "the next read counts as fresh"
    );
    drop(read);
    drop(pass);
    assert_eq!(with_built(|built| built[0].load(Relaxed)), 0);
}

const DEFERRED_BLOCK: &str =
    "<tools>\nDeferred tool namespaces:\n- mcp__docs: Read docs.\n- mcp__mail\n</tools>";

/// A span holds the tokens wholly inside it, and a token that crosses a
/// span's edge (the docs line's `.\n`) is in the total and in no span. The
/// total is the plain count's.
#[test]
fn a_token_across_a_span_edge_is_in_no_span() {
    let text = DEFERRED_BLOCK;
    let span = |line: &str| {
        let start = text.find(line).unwrap();
        start..start + line.len()
    };
    let docs = span("- mcp__docs: Read docs.");
    let mail = span("- mcp__mail");
    with_test_lend(|| {
        assert_eq!(count(text), Some(25));
        assert_eq!(
            count_within(text, &[docs.clone(), mail.clone()]),
            Some((25, vec![8, 5]))
        );
        // Adjacent spans: the token across their shared edge is in neither.
        assert_eq!(
            count_within(text, &[docs.clone(), docs.end..mail.end]),
            Some((25, vec![8, 5]))
        );
        // With its line break, the docs line holds `.\n` too.
        let with_break = docs.start..docs.end + 1;
        assert_eq!(
            count_within(text, std::slice::from_ref(&with_break)),
            Some((25, vec![9]))
        );
        // The `.` alone is no whole token.
        let stop = docs.end - 1..docs.end;
        assert_eq!(
            count_within(text, std::slice::from_ref(&stop)),
            Some((25, vec![0]))
        );
        assert_eq!(count_within(text, &[]), Some((25, vec![])));
    });
}

#[test]
fn counting_without_a_lend_is_unavailable() {
    let before = crate::local_resource_diagnostics::start_token_meter_counts_for_test();
    assert_eq!(count("hello"), None);
    let after = crate::local_resource_diagnostics::start_token_meter_counts_for_test();
    assert_eq!(after[7] - before[7], 1);
    assert!(!lent_for_test());
}

/// A piece over the 1 MiB merge bound is not counted, and gets no merge
/// scratch; a piece at the bound counts, the bound applies after the
/// lookahead is restored, and text of many short pieces is unaffected. Each
/// count reports its longest piece, a counted one included. The refusal has
/// its own counter: `count_failed` stays for overflow alone.
#[test]
fn a_piece_over_the_merge_bound_is_not_counted() {
    use crate::local_resource_diagnostics::{
        start_token_meter_counts_for_test, start_token_meter_longest_piece_for_test,
    };
    assert_eq!(MAX_PIECE_BYTES, 1024 * 1024);
    let before = start_token_meter_counts_for_test();
    with_test_lend(|| {
        assert!(count(&"word ".repeat(MAX_PIECE_BYTES / 4)).is_some());
        assert_eq!(start_token_meter_longest_piece_for_test(), 5);
        assert!(count(&"q".repeat(MAX_PIECE_BYTES)).is_some());
        assert_eq!(
            start_token_meter_longest_piece_for_test(),
            MAX_PIECE_BYTES as u64,
            "a counted piece reports its length"
        );
        // The raw whitespace match is 1 MiB + 1 byte; the lookahead gives its
        // last space to the letter, so the piece is exactly at the bound.
        assert!(count(&(" ".repeat(MAX_PIECE_BYTES + 1) + "a")).is_some());
        let counted = start_token_meter_counts_for_test();
        assert_eq!(counted[5] - before[5], 0, "no count failed");
        assert_eq!(counted[10] - before[10], 0, "no piece over the bound");
        assert_eq!(count(&"z".repeat(MAX_PIECE_BYTES + 1)), None);
    });
    let after = start_token_meter_counts_for_test();
    assert_eq!(
        after[5] - before[5],
        0,
        "over the bound is not count_failed"
    );
    assert_eq!(after[10] - before[10], 1, "one piece over the bound");
    assert_eq!(after[11] - before[11], 0, "no scratch was refused");
    assert_eq!(
        start_token_meter_longest_piece_for_test(),
        (MAX_PIECE_BYTES + 1) as u64
    );
}

/// Compile-time: `Meter` and `MeterSlot` are not `Clone` (the call below is
/// ambiguous, so it fails to compile, if either ever implements it).
#[test]
fn a_meter_has_no_second_copy() {
    trait AmbiguousIfClone<A> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}
    <Meter as AmbiguousIfClone<_>>::probe();
    <MeterSlot as AmbiguousIfClone<_>>::probe();
}

/// Compile-time: `Meter` and `MeterSlot` have no heap-bound impl, so no
/// heap-bound field list can hold one (the call below is ambiguous if
/// either ever implements it).
#[test]
fn a_meter_is_in_no_heap_bound_list() {
    trait AmbiguousIfBound<A> {
        fn probe() {}
    }
    impl<T: ?Sized> AmbiguousIfBound<()> for T {}
    impl<T: crate::heap_layout_bound::HeapLayoutBound> AmbiguousIfBound<u8> for T {}
    <Meter as AmbiguousIfBound<_>>::probe();
    <MeterSlot as AmbiguousIfBound<_>>::probe();
}

/// The worst-case inputs' counts are exact: tiktoken-rs on the inputs it
/// handles at full size, and on shorter runs of the same letters (its merge
/// is quadratic on one long piece; the 256 KiB runs are parity corpus items).
#[cfg(target_os = "linux")]
#[test]
fn worst_case_inputs_count_like_tiktoken() {
    const MIB: usize = 1024 * 1024;
    let bpe = reference();
    let base64: String = (0..MIB)
        .map(|i| {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(i * 7919) % 64]
                as char
        })
        .collect();
    let json = "{\"a\":[1,2,3],\"bb\":\"cc\",\"d\":{\"e\":null}}".repeat(MIB / 40);
    let typical =
        "Implement the change described below, then run the tests.\n".repeat(50 * 1024 / 60);
    for (name, text) in [
        ("F2/F3 letter run", "q".repeat(4096)),
        ("F3 letter run", "z".repeat(4096)),
        ("F1 letter run", "a".repeat(4096)),
        ("F5 minified JSON", json),
        ("F6 base64", base64),
        ("F8 typical request", typical),
    ] {
        assert_eq!(
            ours(&text),
            bpe.encode_ordinary(&text).len() as u64,
            "{name}"
        );
    }
}

/// Worst-case inputs for the resource budget: thread CPU per count, with a
/// ceiling of 2 s per input in an optimized build. The 1 MiB run is the
/// largest piece counted; longer runs read as unavailable without a merge.
/// Test builds leave this crate unoptimized, so there the ceiling is four
/// times higher; the release ceiling is judged on the installed build.
#[cfg(target_os = "linux")]
#[test]
fn worst_case_inputs_stay_within_the_cpu_ceiling() {
    fn thread_cpu() -> std::time::Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes the timespec it is given.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        std::time::Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }
    const MIB: usize = 1024 * 1024;
    let base64: String = (0..MIB)
        .map(|i| {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(i * 7919) % 64]
                as char
        })
        .collect();
    let json = "{\"a\":[1,2,3],\"bb\":\"cc\",\"d\":{\"e\":null}}".repeat(MIB / 40);
    let cjk = "汉字测试文本数据".repeat(256 * 1024 / 24);
    let typical =
        "Implement the change described below, then run the tests.\n".repeat(50 * 1024 / 60);
    let inputs: Vec<(&str, String, u64)> = vec![
        ("F1 256 KiB letter run", "a".repeat(256 * 1024), 2),
        ("F2 1 MiB lowercase run", "q".repeat(MIB), 2),
        (
            "F3 8 MiB lowercase run (over the bound)",
            "z".repeat(8 * MIB),
            2,
        ),
        (
            "F3 1 MiB + 1 byte lowercase run (over the bound)",
            "z".repeat(MIB + 1),
            2,
        ),
        (
            "F4 1 MiB whitespace then a letter",
            " ".repeat(MIB) + "a",
            2,
        ),
        ("F5 1 MiB minified JSON", json, 2),
        ("F6 1 MiB base64", base64, 2),
        ("F7 256 KiB unpunctuated CJK", cjk, 2),
        ("F8 50 KB typical request", typical, 2),
    ];
    let mut meter = Meter::build().expect("the meter builds");
    for (name, text, ceiling) in inputs {
        let started = thread_cpu();
        let counted = meter.count(&text, &[], &mut []).ok();
        let took = thread_cpu() - started;
        eprintln!(
            "start_token_meter {name}: {} bytes, {:?} tokens, {:?} cpu",
            text.len(),
            counted,
            took
        );
        if name.contains("over the bound") {
            assert_eq!(counted, None, "{name} must read as unavailable");
        } else {
            assert!(counted.is_some(), "{name} must count exactly");
        }
        if name.starts_with("F4") {
            // The parity corpus's item 29: a backtracking engine fails here.
            assert_eq!(counted, Some(8194), "{name}");
        }
        let ceiling = if cfg!(debug_assertions) {
            ceiling * 4
        } else {
            ceiling
        };
        assert!(
            took <= std::time::Duration::from_secs(ceiling),
            "{name} took {took:?}"
        );
    }
}

/// [format] The shared FNV-1a keeps every stored hash value: the loops it
/// replaced, including the published vectors for "", "a" and "foobar".
#[test]
fn the_shared_fnv1a_keeps_every_stored_hash_byte_identical() {
    let pinned: [(&[u8], u64); 7] = [
        (b"", 0xcbf2_9ce4_8422_2325),
        (b"\0", 0xaf63_bd4c_8601_b7df),
        (b"a", 0xaf63_dc4c_8601_ec8c),
        ("é".as_bytes(), 0x0ac2_1707_b718_1e01),
        (b"\xff\x00\x80", 0xf920_891b_e415_651e),
        (b"foobar", 0x8594_4171_f739_67e8),
        (b"019a-session", 0x9558_5134_05c3_35a9),
    ];
    for (bytes, want) in pinned {
        assert_eq!(fnv1a(bytes), want, "{bytes:?}");
        assert_eq!(fnv1a_extend(FNV1A_BASIS, bytes.iter().copied()), want);
    }
    assert_eq!(
        crate::snapshots::session_start::codex_turn_hash("019a-session"),
        0x9558_5134_05c3_35a9
    );
    // Continuing from a state equals hashing the joined bytes.
    let ab = fnv1a(b"ab");
    assert_eq!(ab, 0x089c_4407_b545_986a);
    assert_eq!(fnv1a_extend(ab, *b"cd"), 0xfc17_9f83_ee07_24dd);
    assert_eq!(fnv1a(b"abcd"), 0xfc17_9f83_ee07_24dd);
}

/// Scratch the allocator refuses is a `None` (the count fails closed as
/// `alloc_failed`), never an abort.
#[test]
fn refused_scratch_is_none_not_an_abort() {
    assert!(super::try_vec::<u64>(usize::MAX).is_none());
    let reserved = super::try_vec::<u32>(8).expect("a small reserve succeeds");
    assert!(reserved.is_empty() && reserved.capacity() >= 8);
}
