use super::*;

#[test]
fn command_rows_carry_names_only() {
    for (input, expected) in [
        ("cd dir && rtk /bin/cat f | head", "cat + head"),
        ("echo x > f; git -C dir show HEAD", "echo + git show"),
        ("bash -lc 'rtk git diff'", "git diff"),
        ("gh pr list", "gh pr"),
        ("git private", "git other"),
        ("gh private", "gh other"),
        ("/bin/private --flag", "other"),
        ("cd dir", "other"),
        ("rg 'ls && cat' | sort | sort", "rg + sort"),
        ("cat a; rg b; ls; git diff", "cat + git diff + ls + rg"),
        (
            "cat a; rg b; ls; git diff; head c; sed d; tail e | wc -l",
            "cat + git diff + head + ls + rg + sed + tail + wc",
        ),
        ("timeout 1 private --arg | head", "head + other"),
    ] {
        assert_eq!(&*command_name(input), expected, "{input}");
    }
    assert_eq!(
        shell::classify_shell("rtk cat f", None)[0].class,
        shell::ShellClass::Other
    );
}

#[test]
fn commands_join_every_program_and_parts_keep_three_kinds() {
    assert_eq!(
        &*every_command(["wc", "cat", "head", "ls", "cat"]),
        "cat + head + ls + wc"
    );
    assert_eq!(&*every_command(std::iter::empty()), "other");
    assert_eq!(
        &*combined(["web", "git", "search"], "several kinds"),
        "git + search + web"
    );
    assert_eq!(
        &*combined(["web", "git", "search", "addon"], "several kinds"),
        "several kinds"
    );
}

#[test]
fn labels_are_checked_before_joining() {
    assert_eq!(tool_name("Read").as_deref(), Some("Read"));
    assert_eq!(tool_name("mcp__demo__read").as_deref(), Some("demo/read"));
    assert_eq!(tool_name("mcp__demo__authorization:bad"), None);
    assert_eq!(tool_name("otdev_bad/read"), None);
    assert_eq!(tool_name("mcp__demo__read/path"), None);
    assert_eq!(tool_name(&format!("s/{}", "x".repeat(63))), None);
    let id = "12345678-abcd-1234-5678-123456789abc";
    assert_eq!(tool_name(&format!("mcp__prefix_{id}__read")), None);
    assert_eq!(&*connector_name(id, "read"), "other connector/read");
    assert_eq!(&*connector_name(id, id), "other connector");
    assert_eq!(&*connector_name("slACK_send", "send"), "Slack/send");
    assert_eq!(
        &*connector_name("google_drive", "list"),
        "Google Drive/list"
    );
}

#[test]
fn command_names_use_the_same_bounded_cell_and_shell_arguments() {
    let cell = format!("{}tools.exec_command({{cmd:'cat'}})", " ".repeat(65536));
    assert_eq!(codex_command("exec", &cell), None);
    assert_eq!(
        codex_command("exec_command", r#"{"other":"cat"}"#).as_deref(),
        Some("other")
    );
    assert_eq!(
        codex_command("shell", r#"{"command":["bash","-lc","rtk cat f"]}"#).as_deref(),
        Some("cat")
    );
}

/// A refused name is counted once per use, a server part with a double
/// underscore apart from the rest. A name that passes is not counted, and
/// neither is a skill held back because labels are off.
#[test]
fn refused_names_are_counted() {
    take_refused();
    for name in ["Bash", "mcp__github__search", "codex_apps__github"] {
        assert!(tool_name(name).is_some(), "{name}");
    }
    assert_eq!(
        skill_name("pack:one", true).as_deref(),
        Some("Skill/pack:one")
    );
    assert_eq!(skill_name("pack:one", false), None);
    assert_eq!(take_refused(), (0, 0));
    let long = "n".repeat(65);
    for name in [
        "a/b/c",
        "bell\u{7}name",
        "mcp__codex_apps__github/search",
        long.as_str(),
        "otel_collector",
    ] {
        assert_eq!(tool_name(name), None, "{name}");
    }
    assert_eq!(skill_name("apps/web:deploy", true), None);
    assert_eq!(take_refused(), (1, 5));
    assert_eq!(take_refused(), (0, 0));
}
