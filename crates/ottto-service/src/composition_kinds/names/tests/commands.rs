//! One name for each command line.
use super::*;

fn check(cases: &[(&str, &str)]) {
    for (line, expected) in cases {
        assert_eq!(&*command_name(line), *expected, "{line}");
    }
}

#[test]
fn the_first_program_of_a_pipe_names_it() {
    check(&[
        ("git show HEAD | sed -n '1,5p'", "git show"),
        ("cat f | grep x", "cat"),
        ("cargo test 2>&1 | tail -50", "cargo"),
        ("cat f | bash -c 'ls'", "cat"),
        // The program behind xargs prints, not what feeds it.
        ("find . -name x | xargs grep y", "grep"),
        ("find . | xargs -I{} rm {}", "find"),
        // What the line only passes on does not print.
        ("echo '{}' | jq .", "jq"),
        ("printf x | python3 -", "python3"),
        ("cat <<EOF | python3 -\nprint(1)\nEOF", "python3"),
        ("cat <<< '{}' | jq .", "jq"),
        ("xargs cat <<< \"$files\"", "cat"),
    ]);
}

#[test]
fn a_filter_behind_a_group_or_a_line_end_never_names() {
    check(&[
        ("(cargo test; cargo build) | tail -40", "cargo"),
        ("{ cat f; } | head -5", "cat"),
        ("for f in *; do cat $f; done | head -50", "cat"),
        ("if true; then ls; fi | sort", "ls"),
        ("cat f |\n  grep x", "cat"),
        ("cat f |\n  grep x\nls", "cat + ls"),
        ("(cat f) |\n  grep x", "cat"),
        ("cat f |\n\n  # why\n  grep x", "cat"),
    ]);
}

#[test]
fn what_shows_nothing_or_one_line_gives_way() {
    check(&[
        ("cd x && export A=1 && cargo test", "cargo"),
        ("pwd; date; git rev-parse HEAD; git log", "git log"),
        ("git add -A && git commit -m x", "git commit"),
        ("git merge-base a b; rg x", "rg"),
        ("cat f > g; ls", "ls"),
        ("bash -c 'cat f; ls' > log; rg x", "rg"),
        ("cat f | head -1; ls", "ls"),
        ("cat f | wc -l; ls", "ls"),
        ("cat f | sed -n '1p'; ls", "ls"),
        ("cat <<EOF\nx\nEOF", "other"),
        // Nothing else is left: the first of them, or no known name.
        ("pwd; date", "pwd"),
        ("git add -A; pwd", "pwd"),
        ("git add -A", "other"),
        ("cargo test | wc -l", "cargo"),
        ("cargo build > log; echo $?", "other"),
        ("echo done", "other"),
        ("mkdir x", "other"),
        ("", "other"),
    ]);
}

#[test]
fn wrappers_name_the_program_inside() {
    check(&[
        ("sudo env A=1 timeout 5 nohup nice cargo test", "cargo"),
        ("npx vitest run", "vitest"),
        ("uv run pytest -q", "pytest"),
        ("poetry run ruff check", "ruff"),
        ("bash -lc 'cd x && cargo test | tail -5'", "cargo"),
        ("bash run.sh", "bash"),
        ("python -m pytest -q", "pytest"),
        (".venv/bin/python3 -m mypy src", "mypy"),
        ("uv run python -m ruff check", "ruff"),
        // A module off the closed list never leaves the Mac.
        ("python -m private_module", "python3"),
        ("python -c 'print(1)'", "python"),
    ]);
}

#[test]
fn a_fixed_pair_keeps_both_names_in_either_order() {
    check(&[
        ("sed -n '1,5p' f; grep x f", "grep + sed"),
        ("grep x f; sed -n '1,5p' f", "grep + sed"),
        ("git show a; git grep x", "git grep + git show"),
        ("cat a; cat b; ls", "cat + ls"),
    ]);
    let mut sorted: Vec<_> = PAIRS.split('|').collect();
    assert_eq!(sorted.len(), 11);
    sorted.dedup();
    assert_eq!(sorted.len(), 11);
    for pair in sorted {
        let (first, second) = pair.split_once(" + ").unwrap();
        assert!(first < second, "{pair}");
        check(&[(&format!("{second}; {first}"), pair)]);
    }
    for name in ONE_LINE {
        assert_eq!(fixed_command(name, None), name);
    }
}

#[test]
fn the_largest_line_limit_names_the_rest() {
    check(&[
        ("ls; git log | head -50", "git log + other"),
        ("git log | head -50; ls", "git log + other"),
        ("git log | head -5; ls", "ls + other"),
        // Without a limit both rank the same: the first one names.
        ("cargo test; ls", "cargo + other"),
        ("ls; cargo test", "ls + other"),
        ("cat a; ls; rg x", "cat + other"),
        // The mark sorts like a name.
        ("rg x; cargo test", "other + rg"),
        // An unknown program causes the mark and never names.
        ("private; ls", "ls + other"),
        ("private; secret", "other"),
    ]);
}

#[test]
fn a_line_limit_is_read_from_its_own_forms_only() {
    // Beside `ls`, which ranks as 20 lines.
    for (part, names) in [
        ("tail -n 30 f", true),
        ("tail -n30 f", true),
        ("tail -30 f", true),
        ("tail --lines=30 f", true),
        ("sed -n '1,30p' f", true),
        ("head f", false),
        ("tail -n 5 f", false),
        ("tail -q -5 f", false),
        // No limit of the whole output, so no more than `ls`.
        ("tail -n +30 f", false),
        ("head -n -30 f", false),
        ("head -c 3000 f", false),
        ("head -30 a b", false),
        ("head -30 *.md", false),
        ("tail -n $N f", false),
    ] {
        let line = format!("ls; cargo test; {part}");
        let program = part.split(' ').next().unwrap();
        let expected = if names { program } else { "ls" };
        let expected = combined(sorted([fixed_command(expected, None), "other"]), "too many");
        assert_eq!(command_name(&line), expected, "{line}");
    }
    check(&[
        ("sed -n '7p' f; ls", "ls"),
        ("sed -n '1,5p;9p' f; cargo test; ls", "other + sed"),
        ("head -1 f; ls", "ls"),
        ("tail -f f; ls", "other + tail"),
        // The limit holds for one run of many.
        ("find . | xargs head -1; ls", "head + other"),
        ("for f in a b; do head -1 $f; done; ls", "head + other"),
        (
            "for f in a b; do bash -c \"head -1 $f\"; done; ls",
            "head + other",
        ),
        ("find . | xargs -I{} sh -c 'head -1 {}'; ls", "head + other"),
        (
            "for d in a b; do git -C $d rev-parse HEAD; done; ls",
            "git rev-parse + other",
        ),
        ("while read f; do ls; done; cat f | head -1", "ls"),
        ("rg -m1 x; ls; cargo test", "other + rg"),
        // A limit behind a group is not read: `cat` alone would give way.
        ("cat f | head -1; ls; cargo test", "ls + other"),
        ("(cat f) | head -1; ls; cargo test", "cat + other"),
    ]);
}
