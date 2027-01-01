//! One name for each command line.
use super::*;

fn check(cases: &[(&str, &str)]) {
    for (line, expected) in cases {
        assert_eq!(&*command_name(line), *expected, "{line}");
    }
}

#[test]
fn the_program_that_decides_what_a_pipe_shows_names_it() {
    check(&[
        ("cat f | grep x", "grep"),
        ("git show HEAD | grep x | awk '{print $1}'", "awk"),
        ("curl -s u | jq .a | head -5", "jq"),
        ("git diff | python3 -c 'print(1)' | sort", "python3"),
        ("cat f | bash -c 'ls'", "ls"),
        // What only passes on or cuts never names.
        ("git show HEAD | sed -n '1,5p'", "git show"),
        ("cargo test 2>&1 | tail -50", "cargo"),
        ("ls | sort -u | uniq -c | cut -c1-9 | tr a b | nl", "ls"),
        // A second search trims the first one.
        ("grep -rn x src | grep -v y", "grep"),
        ("git grep x | rg -v y | head", "git grep"),
        ("git log | rg x | grep -v y", "rg"),
        // An unknown program never takes the place of a known one.
        ("cat f | private", "cat"),
        ("private | grep x", "grep"),
        // The program behind xargs prints, not what feeds it.
        ("find . -name x | xargs grep y", "grep"),
        ("rg -l x | xargs cat | head", "cat"),
        ("grep -l x f | xargs sed -n '1,5p'", "sed"),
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
fn a_filter_behind_a_group_never_names_and_a_line_end_ends_no_pipe() {
    check(&[
        ("(cargo test; cargo build) | tail -40", "cargo"),
        ("{ cat f; } | head -5", "cat"),
        ("for f in *; do cat $f; done | head -50", "cat"),
        ("if true; then ls; fi | sort", "ls"),
        ("(cat f) |\n  grep x", "cat"),
        ("cat f |\n  grep x", "grep"),
        ("cat f |\n\n  # why\n  head -50\nls", "cat"),
        ("ls\ncat f |\n  grep x |\n  head -50", "grep"),
        ("ls; rg x | \\\n  head -100", "rg"),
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
        ("git log | grep -c x; ls", "ls"),
        ("grep -c x a; ls", "ls"),
        ("sha256sum f; ls", "ls"),
        ("echo a; ls", "ls"),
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

/// The names on the rows of a line, the row of its call first.
fn rows(line: &str) -> Vec<String> {
    let shares = crate::composition_kinds::v2::shell_shares(&shell::shell_output(line, None));
    let mut names: Vec<String> = Vec::new();
    for share in shares {
        let name = format!("{} {}", share.part.as_str(), share.command.unwrap());
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// [behaviour] Where the limits tell how much each program printed, each has
/// its own row. In a loop, a group or beside a `$( )` they do not: one row a
/// kind of work, named by its programs.
#[test]
fn each_program_has_a_row_unless_the_amounts_are_not_known() {
    for (line, expected) in [
        (
            "sed -n '1,50p' f; rg x; git log | head -90",
            &["git git log", "shell_read sed", "search rg"][..],
        ),
        (
            "grep -n x f; sed -n '1,5p' f",
            &["search grep", "shell_read sed"],
        ),
        (
            "cat a; tail b; cat c",
            &["shell_read cat", "shell_read tail"],
        ),
        ("pwd; ls", &["search ls"]),
        ("pwd; for f in a b; do cat $f; done", &["shell_read cat"]),
        (
            "for f in a b; do pwd; cat $f; done",
            &["other_commands pwd", "shell_read cat"],
        ),
        ("pwd; if true; then cat f; fi", &["shell_read cat"]),
        ("pwd; cat $(ls)", &["shell_read cat"]),
        (
            "{ pwd; cat f; }; date",
            &["shell_read cat", "other_commands pwd"],
        ),
        (
            "(pwd; cat f); date",
            &["shell_read cat", "other_commands pwd"],
        ),
        ("wc -l f; ls", &["search ls"]),
        // One line of a named file keeps its row.
        ("head -1 f; ls", &["search ls", "shell_read head"]),
        (
            "for f in a b; do sed -n '1,5p' $f; grep x $f; cat $f; done",
            &["shell_read cat + sed", "search grep"],
        ),
        (
            "(cat a; tail b; head c); ls",
            &["shell_read cat + other", "search ls"],
        ),
        (
            "cat $(git ls-files); head -90 b",
            &["shell_read head + other"],
        ),
        (
            "cat a; echo $((1 + 2)); head -90 b",
            &["shell_read head", "shell_read cat"],
        ),
        // The call counts beside the skill its main program read.
        (
            "cat a.md; cat skills/x/SKILL.md; ls",
            &["skill_file cat", "shell_read cat", "search ls"],
        ),
    ] {
        assert_eq!(rows(line), expected, "{line}");
    }
}

#[test]
fn a_fixed_pair_keeps_both_names_in_either_order() {
    let mut sorted: Vec<_> = PAIRS.split('|').collect();
    assert_eq!(sorted.len(), 11);
    sorted.dedup();
    assert_eq!(sorted.len(), 11);
    let shown = |name| Shown {
        name: Some(name),
        lines: None,
    };
    for pair in sorted {
        let (first, second) = pair.split_once(" + ").unwrap();
        assert!(first < second, "{pair}");
        assert_eq!(&*one_command(&[shown(second), shown(first)]), pair);
    }
    assert_eq!(
        &*one_command(&[shown("cat"), shown("other")]),
        "cat + other"
    );
    for name in ONE_LINE {
        assert_eq!(fixed_command(name, None), name);
    }
}

#[test]
fn the_largest_line_limit_has_the_call() {
    check(&[
        ("ls; git log | head -50", "git log"),
        ("git log | head -50; ls", "git log"),
        ("git log | head -5; ls", "ls"),
        // Without a limit both rank the same: the first one has it.
        ("cargo test; ls", "cargo"),
        ("ls; cargo test", "ls"),
        // An unknown program gives way to a known one of the same rank.
        ("private; ls", "ls"),
        ("private | head -50; ls", "other"),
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
        assert_eq!(&*command_name(&line), expected, "{line}");
    }
    // The limit holds for one run of many, or for none of the parts.
    for (line, limits) in [
        ("sed -n '7p' f; ls", &[Some(1), None][..]),
        ("sed -n '1,5p;9p' f; head -1 f", &[None, Some(1)]),
        ("tail -f f; cat f | head -5", &[None, Some(5)]),
        ("find . | xargs head -1; rg -m1 x", &[None, None]),
        ("find . | xargs -I{} sh -c 'head -1 {}'", &[None]),
        (
            "for f in a b; do head -1 $f; done; head -1 f",
            &[None, Some(1)],
        ),
        ("for f in a b; do bash -c \"head -1 $f\"; done", &[None]),
        ("for d in a b; do git -C $d rev-parse HEAD; done", &[None]),
        (
            "cat f | head -5 | grep x; cat f | head -5 | python3 -",
            &[Some(5), None],
        ),
        ("echo a; echo 'a\nb'", &[Some(1), Some(2)]),
        (
            "grep -c x f; grep -c x a b; rg -c x; ls | rg -c x",
            &[Some(1), None, None, Some(1)],
        ),
        ("md5 a; md5 a b; md5 *.md", &[Some(1), None, None]),
    ] {
        let parts = shell::shell_output(line, None).segments;
        let found: Vec<_> = parts.iter().map(|part| part.shown.lines).collect();
        assert_eq!(found, limits, "{line}");
    }
}
