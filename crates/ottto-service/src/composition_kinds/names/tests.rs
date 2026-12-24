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
    // The line's other field holds the block without its heading.
    let server = |rest: &str| connector_server(id, &block(id, rest), rest);
    let slack = format!("{}.", named("Slack"));
    assert_eq!(server(&slack).as_deref(), Some("claude_ai_Slack"));
    let calendar = format!("{}{own}", named("Google Calendar"));
    assert_eq!(
        server(&calendar).as_deref(),
        Some("claude_ai_Google_Calendar")
    );
    // Spelled as a terminal session spells it: one `_` for each run of other
    // characters and none at the end, so `__` still only separates the tool.
    let longest = "n".repeat(54);
    let longest_spelled = format!("claude_ai_{longest}");
    for (name, spelled) in [
        ("A.b c-d_e", "claude_ai_A_b_c-d_e"),
        ("Docs  (new) ", "claude_ai_Docs_new"),
        ("_a__b_", "claude_ai_a_b"),
        (longest.as_str(), longest_spelled.as_str()),
    ] {
        let odd = format!("{}.", named(name));
        assert_eq!(server(&odd).as_deref(), Some(spelled));
    }
    // An upper-case id is the same id as the file wrote it.
    let upper = id.to_uppercase();
    assert_eq!(
        connector_server(&upper, &block(&upper, &slack), &slack).as_deref(),
        Some("claude_ai_Slack")
    );
    for (why, rest) in [
        ("the sentence is not first", format!("Read this.\n{slack}")),
        ("a blank line first", format!("\n{slack}")),
        (
            "the sentence does not end as the app ends it",
            format!("{} and more.", named("Slack")),
        ),
        (
            "the long form runs on in its line",
            format!("{}{}", named("Slack"), own.replace('\n', " ")),
        ),
        (
            "the long form ends the block",
            format!("{}{}", named("Slack"), own.split('\n').next().unwrap()),
        ),
        ("a quote in the name", format!("{}.", named("Sla\"ck"))),
        ("a slash", format!("{}.", named("a/b"))),
        ("too long", format!("{}.", named(&"n".repeat(65)))),
        (
            "too long with its prefix",
            format!("{}.", named(&"n".repeat(55))),
        ),
        ("an id as the name", format!("{}.", named(other))),
        ("a name over two lines", format!("{}.", named("Sla\nck"))),
        ("an empty name", format!("{}.", named(""))),
        ("a name of marks only", format!("{}.", named("(._.)"))),
    ] {
        assert_eq!(server(&rest), None, "{why}");
    }
    // The heading and the line's other field must both be this id's own.
    for (why, block, own) in [
        ("another id's heading", block(other, &slack), slack.clone()),
        ("no heading", slack.clone(), slack.clone()),
        (
            "the line's other field names it differently",
            block(id, &slack),
            format!("{}.", named("Mail")),
        ),
        (
            "the line's other field only starts alike",
            block(id, &slack),
            format!("{slack} And more."),
        ),
        (
            "the line's other field is empty",
            block(id, &slack),
            String::new(),
        ),
    ] {
        assert_eq!(connector_server(id, &block, &own), None, "{why}");
    }
    // Not an id: a server with a name of its own needs no sentence.
    assert_eq!(
        connector_server("demo", &block("demo", &slack), &slack),
        None
    );
}

/// [behaviour] Only a client that writes the naming sentence can name a
/// connector: before it the same words are the connector's own instructions.
#[test]
fn only_a_client_that_writes_the_sentence_names_a_connector() {
    for version in ["2.1.341", "2.1.342", "2.2.0", "3.0.0", "2.10.1"] {
        assert!(names_connectors(version), "{version}");
    }
    for version in [
        "2.1.340",
        "2.1.99",
        "2.0.999",
        "1.9.999",
        "",
        "2.1",
        "2.1.341.1",
        "2.1.x",
        "2.1.341-beta",
        "v2.1.341",
        " 2.1.341",
        "2.1.-1",
        "2.1.+341",
        "+2.1.341",
        "2..341",
        "2.1.341.",
    ] {
        assert!(!names_connectors(version), "{version}");
    }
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
