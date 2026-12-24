//! A recount never replaces a stored day that has names by one without.

use super::receiver::Turn;
use super::*;

const NAME: &str = "garden";

// One Claude Code file whose first day the receiver holds with a tool name.
fn named_case(name: &str) -> (Case, String) {
    let first = (base_now().unix_timestamp() / 86_400) as i32 + 5;
    let mut c = Case::import_at(name, SOURCE, first, 2, Some(1), |lines| {
        lines[1]["message"]["content"][0]["name"] = json!(NAME);
    });
    c.reset_selection();
    c.server.day += 3;
    let day = midnight(first).date().to_string();
    assert!(named(&c.server.served[&day]));
    (c, day)
}

fn named(unit: &Value) -> bool {
    unit["rows"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row[1] == NAME)
}

#[test]
fn unread_settings_or_labels_off_choose_nothing_and_leave_the_request_open() {
    let (mut c, day) = named_case("recount-labels-off");
    let stored = c.server.served.clone();

    // The settings request of this step went unanswered.
    c.server.no_answer = true;
    assert!(c.server.step(&c.env, SOURCE, None, &mut None).is_none());
    assert!(!c.journal.exists());
    c.server.no_answer = false;

    // A fresh answer says labels are off. The rule number is not taken.
    c.server.labels_off = true;
    let line = c.step();
    assert!(line.contains("todo=0 done=0 "), "{line}");
    assert!(line.contains("reads=0 posts=0"), "{line}");
    assert!(line.contains(r#""labels_off": 1"#), "{line}");
    assert!(!c.journal.exists());
    assert!(c.server.posts.is_empty() && c.server.marked.is_empty());
    assert_eq!(c.server.served, stored);
    assert!(named(&c.server.served[&day]));
    assert_eq!(c.generation(), c.live);
    c.env.cleanup();
}

#[test]
fn labels_turned_off_after_the_choice_stop_before_the_next_file() {
    let mut c = Case::fresh(1);
    c.server.seconds = 300;
    assert!(c.step().contains("todo=1 "));
    c.server.seconds = 600;
    c.server.labels_off = true;
    let line = c.step();
    assert!(line.contains("todo=1 done=0 "), "{line}");
    assert!(line.contains("reads=0 posts=0"), "{line}");
    assert!(line.contains(r#""labels_off": 1"#), "{line}");
    assert_eq!(c.entry()["tries"], 0);
    assert!(c.server.marked.is_empty());
    assert_eq!(c.generation(), c.live);
    c.env.cleanup();
}

// [regress] A file whose saved names were hidden was replaced without names,
// which removed the names of the days the receiver already held.
#[test]
fn a_file_with_hidden_names_keeps_its_stored_days() {
    // Labels turned off, an unreadable clock, a count begun before this Mac
    // had confirmed labels.
    for shape in [(true, false), (true, true), (false, true)] {
        let (mut c, day) = named_case("recount-hidden");
        let stored = c.server.served.clone();
        c.edit_checkpoint(&c.key, |cp| {
            window_upload::tests::recount::hide_names(&mut cp.parse.counts[0], true, shape);
        });
        let line = c.step();
        assert!(line.contains("reads=0 posts=0"), "{shape:?} {line}");
        assert!(
            line.contains(r#"left={"names_held": 1}"#),
            "{shape:?} {line}"
        );
        assert_eq!(c.entry()["ended"], "names_held");
        assert_eq!(c.entry()["tries"], 0);
        assert!(c.server.posts.is_empty() && c.server.marked.is_empty());
        assert_eq!(c.server.served, stored);
        assert!(named(&c.server.served[&day]));
        assert_eq!(c.generation(), c.live);
        c.env.cleanup();
    }
}

// The receiver's answer to a replacement it does not store, as while labels
// are off for the account: the old count stays, and no second read follows.
#[test]
fn a_replacement_the_receiver_holds_back_keeps_the_old_count() {
    let mut c = Case::fresh(2);
    c.server.next = Some(Turn::Words(vec!["not_applied", "not_applied"]));
    let line = c.step();
    assert!(line.contains("todo=1 done=0 "), "{line}");
    assert!(line.contains("reads=1 posts=1"), "{line}");
    assert_eq!(c.entry()["tries"], 1);
    assert_eq!(c.generation(), c.live);
    c.server.labels_off = true;
    let line = c.step();
    assert!(line.contains("todo=1 done=0 "), "{line}");
    assert!(line.contains("reads=0 posts=0"), "{line}");
    assert_eq!(c.entry()["tries"], 1);
    assert_eq!(c.generation(), c.live);
    c.env.cleanup();
}

// Labels off and on again, through ordinary passes: the saved names stay
// hidden for the life of the count, so the file is never replaced.
#[test]
fn labels_off_and_on_again_never_replace_a_named_day() {
    let (mut c, day) = named_case("recount-labels-back");
    let stored = c.server.served.clone();
    c.server.labels_off = true;
    c.normal();
    assert_eq!(json!(c.checkpoint().parse.counts[0])["withheld"], true);
    assert!(c.step().contains(r#""labels_off": 1"#));
    c.server.labels_off = false;
    c.normal();
    let line = c.step();
    assert!(line.contains("reads=0 posts=0"), "{line}");
    assert_eq!(c.saved()["left"]["names_held"], 1, "{line}");
    assert!(c.server.marked.is_empty());
    assert_eq!(c.server.served, stored);
    assert!(named(&c.server.served[&day]));
    c.env.cleanup();
}
