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

/// [behaviour] A claude.ai connector takes only the name the app wrote for
/// its own id, at the head of its own block, in the form a terminal session
/// gives that server.
#[test]
fn a_connector_takes_only_the_name_the_app_wrote_for_its_id() {
    let id = "12345678-abcd-1234-5678-123456789abc";
    let other = "87654321-abcd-1234-5678-123456789abc";
    let named = |name: &str| format!("This connector is named \"{name}\"");
    let own = ", whatever its own instructions below say.\nUse it well.";
    let block = |id: &str, rest: &str| format!("## {id}\n{rest}");
    let server = |block: &str, own: Option<&str>| connector_server(id, block, own);
    let slack = format!("{}.", named("Slack"));
    assert_eq!(
        server(&block(id, &slack), None).as_deref(),
        Some("claude_ai_Slack")
    );
    assert_eq!(
        server(&block(id, &slack), Some(slack.as_str())).as_deref(),
        Some("claude_ai_Slack")
    );
    let calendar = format!("{}{own}", named("Google Calendar"));
    assert_eq!(
        server(&block(id, &calendar), Some(calendar.as_str())).as_deref(),
        Some("claude_ai_Google_Calendar")
    );
    // Spelled as a terminal session spells it: one `_` for each run of other
    // characters and none at the end, so `__` still only separates the tool.
    for (name, spelled) in [
        ("A.b c-d_e", "claude_ai_A_b_c-d_e"),
        ("Docs  (new) ", "claude_ai_Docs_new"),
        ("_a__b_", "claude_ai_a_b"),
    ] {
        let odd = format!("{}.", named(name));
        assert_eq!(server(&block(id, &odd), None).as_deref(), Some(spelled));
    }
    for (why, block, own) in [
        ("another id's heading", block(other, &slack), None),
        ("no heading", slack.clone(), None),
        (
            "the sentence is not first",
            block(id, &format!("Read this.\n{slack}")),
            None,
        ),
        ("a blank line first", block(id, &format!("\n{slack}")), None),
        (
            "the sentence does not end as the app ends it",
            block(id, &format!("{} and more.", named("Slack"))),
            None,
        ),
        (
            "the line's other field names it differently",
            block(id, &slack),
            Some(format!("{}.", named("Mail"))),
        ),
        (
            "the line's other field has no sentence",
            block(id, &slack),
            Some("Use it well.".to_string()),
        ),
        ("a slash", block(id, &format!("{}.", named("a/b"))), None),
        (
            "too long",
            block(id, &format!("{}.", named(&"n".repeat(65)))),
            None,
        ),
        (
            "too long with its prefix",
            block(id, &format!("{}.", named(&"n".repeat(60)))),
            None,
        ),
        (
            "an id as the name",
            block(id, &format!("{}.", named(other))),
            None,
        ),
        (
            "a name over two lines",
            block(id, &format!("{}.", named("Sla\nck"))),
            None,
        ),
        ("an empty name", block(id, &format!("{}.", named(""))), None),
        (
            "a name of marks only",
            block(id, &format!("{}.", named("(._.)"))),
            None,
        ),
    ] {
        assert_eq!(server(&block, own.as_deref()), None, "{why}");
    }
    // Not an id: a server with a name of its own needs no sentence.
    assert_eq!(connector_server("demo", &block("demo", &slack), None), None);
}
