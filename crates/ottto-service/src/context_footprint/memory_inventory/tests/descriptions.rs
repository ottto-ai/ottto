//! Names and descriptions a person wrote, as they are sent.
use super::*;

/// [privacy] A name or description a person wrote keeps its links, paths and
/// addresses, shows the home folder as `~`, and is dropped whole when it holds
/// a key, a password or another home folder.
#[test]
fn written_text_keeps_links_paths_and_addresses_but_no_secret() {
    let home = Path::new("/Users/example");
    let sent = |text: &str| written_text(text, 200, home);
    for text in [
        "Ask support@example.com when an import fails",
        "Dana (dana@example.com) owns the invoices report",
        "API reference: https://docs.example.com/orders",
        "Every morning: read https://status.example.com/?page=2#today and write a summary",
        "Deploy steps for the shop are in /srv/shop/deploy.md",
        "Run the check with ~/bin/check-prices before every release",
        "Notes are in ~/projects/shop/release-2026-12-07-final.md",
        "Read https://docs.example.com/order%20list and https://example.com/%D7%90",
        "Clone git@git.example.com:shop/orders.git first",
        "pin lodash@1.2.3 for now",
        "Prefer small commits and run the tests first",
    ] {
        assert_eq!(sent(text).as_deref(), Some(text));
    }
    for (text, short) in [
        (
            "Output goes to /Users/example/work/shop/dist",
            "Output goes to ~/work/shop/dist",
        ),
        (
            "DIR=/Users/example/a, then (/Users/example/b)",
            "DIR=~/a, then (~/b)",
        ),
    ] {
        assert_eq!(sent(text).as_deref(), Some(short));
    }
    let sentence = format!("Everything is under {}.", home.display());
    assert_eq!(sent(&sentence).as_deref(), Some("Everything is under ~."));
    for text in [
        // Keys and passwords, alone and in links.
        "Use api_key=7f3k9d2m5q8w1x4z for the test shop",
        "Staging token is ghp_0123456789abcdefghijABCDEFGHIJ0123",
        "Order 5b2c9e14-7d3a-4f60-9c1e-2a8b6d0f4e35 is the test order",
        "Database: postgres://dana:secret@db.example.com/shop",
        "Database: postgres://dana:se=cr,et@db.example.com/shop",
        "Database: dana:secret@db.example.com/shop",
        "Post to https://hooks.example.com/services/x7Kp2mQ9vL4nR8sT1wY6zB3d",
        "Post to https://hooks.example.com/x7Kp2mQ9vL4nR8sT1wY6zB3d/send",
        "Open https://share.example.com/doc#x7Kp2mQ9vL4nR8sT1wY6zB3d",
        "Open https://share.example.com/doc#key=ab12",
        "Open https://share.example.com/ya29.abcdefghijklmno",
        "Report: https://example.com/report?token=ab12cd34",
        "Report: https://example.com/report?page=2&SIG=ab12cd34",
        "Call https://meet.example.com/j/123?pwd=ab12",
        "Call //meet.example.com/j/123?PWD=ab12",
        "Sign in with password=fictional",
        // The same behind other signs or an encoding.
        "Open https://share.example.com/\u{201c}a1b2c3d4e5f6g7h8i9j0k1l2\u{201d}",
        "Open https://dana:secret\u{FF20}db.example.com",
        "Open https://example.com/report?to%6Ben=ab12",
        "Open https://dana:secret%40db.example.com",
        "Output goes to %2FUsers%2Fexample%2Fshop",
        // Another home folder, or this one inside a longer path or name.
        "Old copy is in /Users/someone/shop",
        "Old copy is in /Volumes/disk/Users/example/shop",
        "Old copy is in /home/sam/shop",
        r"Old copy is in C:\Users\me",
        "Open file:///Users/example/shop/index.html",
        "/Users/example/a and /Users/someone/b",
        // Claude Code's folder names spell the home folder.
        "see ~/.claude/projects/-Users-example-shop/memory",
        "see \u{201c}-Users-example-shop\u{201d}",
    ] {
        assert_eq!(sent(text), None, "{text}");
    }
    // A folder beside the home folder whose name starts the same.
    for longer in ["2", ".old", "-old"] {
        let text = format!("Old copy is in {}{longer}/shop", home.display());
        assert_eq!(sent(&text), None, "{text}");
    }
}

/// [privacy] The limit counts the text that is sent, after the home folder is
/// shortened, and a key the cut would leave bare still drops the text.
#[test]
fn written_text_is_cut_after_the_home_folder_is_shortened() {
    let home = Path::new("/Users/example");
    let end = "/Users/example/shop";
    let text = format!("{} {end}", "d".repeat(200 - "~/shop".len() - 1));
    assert!(text.chars().count() > 200);
    let sent = written_text(&text, 200, home).unwrap();
    assert_eq!(sent.chars().count(), 200);
    assert!(sent.ends_with(" ~/shop"));

    let key = "a1b2c3d4-e5f6g7h8-i9j0k1l2";
    let text = format!("{} {key}", "d".repeat(220));
    assert_eq!(written_text(&text, 200, home), None, "a key after the cut");
    let text = format!("~ {} {key}-word", "d".repeat(200 - key.len() - 3));
    assert_eq!(written_text(&text, 200, home), None);
    let text = text.replacen('~', "/Users/example", 1);
    assert_eq!(written_text(&text, 200, home), None);
}
