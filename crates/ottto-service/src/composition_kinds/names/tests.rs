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
        ("cat a; rg b; ls; git diff", "several commands"),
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
