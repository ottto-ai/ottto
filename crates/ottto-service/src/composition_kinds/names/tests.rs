use super::*;

mod commands;

#[test]
fn command_rows_carry_names_only() {
    for (input, expected) in [
        ("cd dir && rtk /bin/cat f | head", "cat"),
        ("echo x > f; git -C dir show HEAD", "git show"),
        ("bash -lc 'rtk git diff'", "git diff"),
        ("gh pr list", "gh pr"),
        ("git private", "git other"),
        ("gh private", "gh other"),
        ("/bin/private --flag", "other"),
        ("cd dir", "other"),
        ("rg 'ls && cat' | sort | sort", "rg"),
        ("cat a; rg b; ls; git diff", "cat + other"),
        (
            "cat a; rg b; ls; git diff; head c; sed d; tail e | wc -l",
            "cat + other",
        ),
        ("timeout 1 private --arg | head", "other"),
    ] {
        assert_eq!(&*command_name(input), expected, "{input}");
    }
    assert_eq!(
        shell::classify_shell("rtk cat f", None)[0].class,
        shell::ShellClass::Other
    );
}

#[test]
fn parts_keep_three_kinds() {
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
    // An id is one with `-`, `_` or no separators; a word is not.
    for id in [id.replace('-', "_"), id.replace('-', "")] {
        assert_eq!(tool_name(&format!("mcp__{id}__read")), None);
    }
    let words = ["cafe"; 8].join("_");
    assert!(tool_name(&words).is_some() && tool_name(&"a".repeat(33)).is_some());
    let compact = id.replace('-', "");
    for id in [
        id,
        &id.replace('-', "_"),
        &compact,
        &compact[..16],
        &format!("claude_ai_{id}"),
        &format!("CLAUDE_AI_{compact}"),
        &format!("plugin_x_{}", &compact[..16]),
        &format!("{}_read", &compact[..16]),
        &format!("{id}_read"),
        &format!("remote{compact}"),
    ] {
        for form in [
            "#/read",
            "mcp__#__read",
            "mcp__#",
            "#",
            "demo/#__read",
            "mcp__demo__#__read",
            "mcp__demo__#",
        ] {
            assert_eq!(
                without_ids(&form.replace('#', id), "x"),
                Some(form.replace('#', "x"))
            );
        }
    }
    for name in [
        "feedface/read",
        "mcp__claude_ai_Slack__a___b_search",
        "Read",
    ] {
        assert_eq!(without_ids(name, "x"), None);
    }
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
    let server = |rest: &str| connector_server(id, &block(id, rest));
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
        connector_server(&upper, &block(&upper, &slack)).as_deref(),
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
    // The heading must be this id's own.
    for block in [block(other, &slack), slack.clone()] {
        assert_eq!(connector_server(id, &block), None, "{block}");
    }
    // Not an id: a server with a name of its own needs no sentence.
    assert_eq!(connector_server("demo", &block("demo", &slack)), None);
}

/// [privacy] The rule holds for each part of a name, with labels on.
#[test]
fn an_ordinary_open_telemetry_name_is_a_name() {
    for (raw, sent) in [
        ("hotel_booking", "hotel_booking"),
        ("mcp__hotel_booking__find", "hotel_booking/find"),
        ("OTEL_Exporter", "OTEL_Exporter"),
    ] {
        assert_eq!(tool_name(raw).as_deref(), Some(sent));
        assert_eq!(&*visible(raw, true), sent);
        assert_eq!(&*visible(raw, false), "other", "{raw}");
    }
    assert_eq!(
        skill_name("hotel_booking", true).as_deref(),
        Some("Skill/hotel_booking")
    );
    assert_eq!(skill_name("hotel_booking", false), None);
    let key = format!("otel_{}", "a1b2".repeat(4));
    for hidden in ["otel_4318", "hotel_", "otel_feed", &key] {
        for raw in [hidden.to_string(), hidden.to_uppercase()] {
            assert_eq!(skill_name(&raw, true), None, "{raw}");
            for raw in [format!("{raw}/find"), format!("demo/{raw}"), raw] {
                assert_eq!(tool_name(&raw), None, "{raw}");
                assert_eq!(&*visible(&raw, true), "other", "{raw}");
            }
        }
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
        "otel_4318",
    ] {
        assert_eq!(tool_name(name), None, "{name}");
    }
    assert_eq!(skill_name("apps/web:deploy", true), None);
    assert_eq!(take_refused(), (1, 5));
    assert_eq!(take_refused(), (0, 0));
}
