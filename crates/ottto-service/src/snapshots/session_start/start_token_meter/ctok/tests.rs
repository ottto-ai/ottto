use super::*;
use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counters;
use crate::start_token_meter::{
    count, count_claude, take_high_water, with_test_lend, Lend, MeterSlot, PassMeter,
    MAX_TEXT_BYTES,
};

/// [behaviour] ctok 1.4.0 v4.8 content counts, without the six-token frame.
/// Separate examples cover character classes, case, borders, contractions,
/// namespace handling, byte fallback, buffer wrap and the newline ladder.
#[test]
fn matches_python_content_counts() {
    with_test_lend(|| {
        for (i, row) in include_str!("tests/fixtures.jsonl").lines().enumerate() {
            let (unit, repeats, expected): (String, usize, u64) =
                serde_json::from_str(row).unwrap();
            let actual = count_claude(&unit.repeat(repeats));
            assert_eq!(actual, Some(expected), "case {}", i + 1);
        }
    });
}

/// Every fixture text, alone and joined, so words meet each neighbour.
fn texts() -> Vec<String> {
    let mut texts: Vec<String> = include_str!("tests/fixtures.jsonl")
        .lines()
        .map(|row| {
            let (unit, repeats, _): (String, usize, u64) = serde_json::from_str(row).unwrap();
            unit.repeat(repeats)
        })
        .collect();
    texts.extend(["", " ", "\n", "'"].map(|by| texts.join(by)));
    texts
}

/// [behaviour] Remembered words change no count: a cold memory, a warm one and
/// one with no free slot agree with the counter that has none.
#[test]
fn remembered_words_count_like_plain_ones() {
    let mut words = Words::new().unwrap();
    let mut full = Words::new().unwrap();
    full.slots.fill(entry(b"\xff", GAP));
    full.sections.fill((0, 1, 0));
    let texts = texts();
    for _ in 0..2 {
        for text in &texts {
            let plain = count_plain(text);
            assert_eq!(super::count(text, &mut words), plain);
            assert_eq!(super::count(text, &mut full), plain);
        }
    }
    assert!(words.slots.iter().any(|slot| slot[KEY_BYTES] != 0));
    assert!(full.slots.iter().all(|slot| *slot == entry(b"\xff", GAP)));
    assert!(full.sections.iter().all(|section| *section == (0, 1, 0)));
    assert_eq!(size_of_val(&words.slots[..]), 1024 * 1024);
    assert_eq!(size_of_val(&words.sections[..]), 128 * 1024);

    // A word met before is looked up, not counted again.
    let mut words = Words::new().unwrap();
    let word = entry(b"word", 0);
    assert_eq!(super::count("word", &mut words), 1);
    let mut known = words.slots.iter_mut();
    let known = known.find(|slot| slot[..=KEY_BYTES] == word[..=KEY_BYTES]);
    known.unwrap()[31] = 9;
    assert_eq!(super::count("word", &mut words), 9);
}

/// [behaviour] Cutting a text into sections changes no count, whatever stands
/// before the cut, and a section met before is looked up, not counted again.
#[test]
fn sections_count_like_the_whole_text() {
    let before = [
        "", " ", "'", ".", "a", "A ", " \u{301}", "\u{200d}", "\n", "7\t", "x  ",
    ];
    let after = ["s", "The end", "ll.", "Zed\n", "a'", "b\n\n c"];
    for (start, end) in before.iter().flat_map(|b| after.map(|a| (b, a))) {
        let text = format!("{start}\n{end}");
        assert_eq!(section_end(&text), start.len() + 1, "{text:?}");
        let mut words = Words::new().unwrap();
        assert_eq!(
            super::count(&text, &mut words),
            count_plain(&text),
            "{text:?}"
        );
    }
    for text in ["", "a", "\n1a", "\n b", "\n\u{e9}", "a\n"] {
        assert_eq!(section_end(text), text.len(), "{text:?}");
    }

    let mut words = Words::new().unwrap();
    let line = format!("{}\n", "word ".repeat(20));
    let text = format!("{line}{line}end");
    let count = super::count(&text, &mut words);
    assert_eq!(count, count_plain(&text));
    let mut known = words.sections.iter_mut().filter(|section| section.1 != 0);
    let section = known.next().unwrap();
    assert!(known.next().is_none(), "one long section, met twice");
    section.2 += 1;
    assert_eq!(super::count(&text, &mut words), count + 2);

    // Only a section of 64 bytes or more is kept.
    for (letters, kept) in [(62, 0), (63, 1)] {
        let mut words = Words::new().unwrap();
        super::count(&format!("{}\nend", "a".repeat(letters)), &mut words);
        assert_eq!(words.sections.iter().filter(|s| s.1 != 0).count(), kept);
    }
}

/// [behaviour] Copying plain stretches cleans a text as normalizing all of it
/// does: a mark joins the letter before it, and a dropped control character
/// does not part two characters that fuse.
#[test]
fn plain_stretches_are_copied_and_marks_still_join() {
    for (text, clean) in [
        ("plain e\u{301} plain", "plain \u{e9} plain"),
        ("e\u{301}e\u{301}", "\u{e9}\u{e9}"),
        ("\u{301}ab", "\u{301}ab"),
        ("ab\u{301}\u{327}", "ab\u{327}\u{301}"),
        ("a\u{1b}b\0\u{e9}", "ab \u{e9}"),
        ("\u{e4d}\u{e32}", "\u{e33}"),
        ("\u{e4d}\r\u{e32}", "\u{e33}"),
        ("\u{e4d}\r\r\r\u{e32}", "\u{e33}"),
        ("\u{e4d}a\u{e32}", "\u{e4d}a\u{e32}"),
        ("\u{e4d}abc\u{e32}", "\u{e4d}abc\u{e32}"),
        ("\u{e4d}a\r\u{e32}", "\u{e4d}a\u{e32}"),
    ] {
        assert_eq!(normalize::prepare(text), clean, "{text:?}");
    }
}

/// [behaviour] Why a word can be counted alone: in every piece an end marker
/// is last, and a start marker is first or right after a shift marker. A new
/// vocabulary must keep this. The trie is read from a piece's last character.
#[test]
fn no_piece_crosses_a_word_edge() {
    let nodes = TRIE.as_chunks::<8>().0;
    let children = |node: &[u8; 8]| {
        let first = u16::from_le_bytes([node[4], node[5]]) as usize;
        let len = (u16::from_le_bytes([node[6], node[7]]) & 0x7fff) as usize;
        &nodes[first..first + len]
    };
    let key = |node: &[u8; 8]| u32::from_le_bytes([node[0], node[1], node[2], node[3]]);
    let mut starts = 0;
    for (i, node) in nodes.iter().enumerate() {
        for next in children(node) {
            assert!(i == 0 || key(next) != EOW as u32);
        }
        if i > 0 && key(node) == SHIFT as u32 {
            assert!(children(node).is_empty());
        }
        if i > 0 && key(node) == BOW as u32 {
            starts += 1;
            for next in children(node) {
                assert_eq!(key(next), SHIFT as u32);
            }
        }
    }
    assert!(starts > 1);
}

/// [behaviour] A slot holds one counter: each product's count drops the
/// other's first.
#[test]
fn a_claude_count_drops_the_built_meter_first() {
    take_high_water();
    let before = counters();
    assert_eq!(count_claude("word"), None, "no lend");
    let lend = Lend::open(MeterSlot::default());
    assert_eq!(count("hello world"), Some(2));
    assert_eq!(count_claude(" Word"), Some(3));
    let lend = Lend::open(lend.close());
    assert_eq!(count("hello"), Some(1));
    drop(lend);
    assert_eq!(take_high_water(), 1);
    let after = counters();
    let change = |i: usize| after[i] - before[i];
    assert_eq!((change(0), change(2), change(7)), (3, 3, 1));
}

/// [behaviour] A refused word memory is reported once per read. The counts stay
/// right, and the next read of the pass asks again.
#[test]
fn a_refused_word_memory_is_reported_once_and_asked_for_again() {
    let before = counters();
    let pass = PassMeter::open();
    for refused in [true, false] {
        REFUSE.set(refused);
        let _lend = Lend::for_composition();
        for _ in 0..2 {
            assert_eq!(count_claude("word"), Some(1));
        }
    }
    drop(pass);
    let after = counters();
    let change = |i: usize| after[i] - before[i];
    // Built, dropped, build failed.
    assert_eq!((change(0), change(2), change(4)), (1, 1, 1));
}

/// [behaviour] The bound is on the whole text, checked before counting.
#[test]
fn a_text_over_the_bound_is_not_counted_and_is_reported() {
    let before = counters();
    let mut text = "é".repeat(MAX_TEXT_BYTES / 2);
    with_test_lend(|| {
        assert!(count_claude(&text).is_some());
        text.push('!');
        assert_eq!(count_claude(&text), None);
    });
    assert_eq!(counters()[12] - before[12], 1);
}
