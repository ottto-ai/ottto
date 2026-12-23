//! Interrupt each durable boundary and reopen the same state on the next pass.

use super::receiver::Turn;
use super::*;
use window_upload::tests::recount::CRASH_AT;
use window_upload::Refusal;

fn owed(c: &Case, key: &str) -> bool {
    let index = read_index(&c.env.state, SOURCE);
    let id = index.files[key].scope.as_ref().unwrap();
    index.owed_windows.contains(id) && index.owed_shards[id].contains(&scope::shard_id(key))
}

#[test]
fn a_stop_at_each_post_write_keeps_the_old_or_the_published_count() {
    for point in [
        "index", "active", "read", "reserved", "marked", "answer", "shard", "manifest", "closed",
        "sent",
    ] {
        let mut c = Case::fresh(1);
        let marker = scope_path(&c.env.state, SOURCE, &c.env.scope(SOURCE).scope_id)
            .with_extension("committed");
        let wire = || checkpoint::read_json::<u64>(&marker).unwrap().unwrap();
        let prior = wire();
        CRASH_AT.set(Some(point));
        let line = c.step();
        assert!(line.contains("recount_stopped"));
        assert_eq!(CRASH_AT.get(), None);
        let reserved = !matches!(point, "index" | "active" | "read");
        let landed = reserved && !matches!(point, "reserved" | "marked");
        let published = matches!(point, "manifest" | "closed" | "sent");
        let closed = matches!(point, "closed" | "sent");
        assert_eq!(wire() > prior, reserved);
        assert_eq!(c.server.marked.len(), usize::from(landed));
        assert_eq!(c.server.generation > c.live, landed);
        assert_eq!(c.generation() > c.live, published);
        assert_eq!(c.saved()["done"], u64::from(closed));
        if !closed {
            assert_eq!(c.entry()["tries"], u64::from(point != "index"));
            assert_eq!(
                c.entry()["posted_day"].is_number(),
                landed || point == "marked"
            );
        }
        assert!(owed(&c, &c.key));
        let first = c.server.generation;
        c.normal();
        let next = c.step();
        assert!(next.contains("done=1 repaired=0"));
        assert_eq!(next.contains("reads=0 posts=0"), published);
        assert_eq!(c.server.generation > first, !published);
        assert_eq!(c.generation(), c.server.generation);
        assert_eq!(c.saved()["files"], json!({}));
        assert!(!owed(&c, &c.key));
        assert_eq!(c.server.posts.len(), 1);
        c.env.cleanup();
    }
}

#[test]
fn every_answer_lost_reads_each_file_three_times() {
    for applied in [true, false] {
        let mut c = Case::fresh(1);
        let mut bytes = checkpoint::TRANSCRIPT_BYTES.get();
        let mut one_read = None;
        for attempt in 1..=3 {
            c.server.next = Some(if applied {
                Turn::LoseAfter
            } else {
                Turn::LoseBefore
            });
            let line = c.step();
            let after = checkpoint::TRANSCRIPT_BYTES.get();
            assert!(after > bytes);
            assert_eq!(*one_read.get_or_insert(after - bytes), after - bytes);
            bytes = after;
            assert!(line.contains("reads=1 posts=1"));
            assert_eq!(line.contains("gave_up"), attempt == 3);
            assert_eq!(line.contains("watched=1"), attempt == 3);
            assert_eq!(c.entry()["tries"], attempt);
            assert_eq!(c.entry()["live"], c.live);
            assert_eq!(c.entry()["posted_day"], c.first);
            assert_eq!(c.entry()["posted_until"], c.first + 14);
            assert_eq!(c.generation(), c.live);
            assert_eq!(c.server.generation > c.live, applied);
        }
        assert!(c.step().contains("reads=0 posts=0"));
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), bytes);
        assert_eq!(c.server.marked.len(), 3);
        c.grow(c.first + 1, 2);
        assert_eq!(c.entry()["behind"].is_number(), applied);
        let line = c.step();
        assert_eq!(line.contains("repaired=1"), applied);
        assert_eq!(line.contains("reads=1 posts=0"), applied);
        assert_eq!(c.server.served.len(), 2);
        c.env.cleanup();
    }
}

#[test]
fn a_proven_refusal_restores_the_watch_from_before_this_post() {
    let mut c = Case::fresh(1);
    for day in 0..2 {
        c.server.day = c.first + day;
        c.server.next = Some(Turn::LoseAfter);
        c.step();
    }
    let previous = c.entry();
    c.server.day += 1;
    c.server.next = Some(Turn::Refuse(Refusal::Body));
    let line = c.step();
    assert!(line.contains("watched=1"));
    assert!(line.contains("gave_up"));
    for field in ["posted_day", "posted_until", "live"] {
        assert_eq!(c.entry()[field], previous[field]);
    }
    c.grow(c.first + 3, 2);
    c.server.days = 0;
    assert!(c.step().contains("done=1 repaired=1"));
    assert_eq!(c.saved()["left"], json!({}));
    c.env.cleanup();
}

#[test]
fn an_admission_denial_costs_only_reads_already_started() {
    for deny in [2, 3, 4] {
        let mut c = Case::fresh(1);
        c.server.checks.set(0);
        c.server.deny_at = Some(deny);
        let bytes = checkpoint::TRANSCRIPT_BYTES.get();
        let line = c.step();
        assert!(line.contains("fenced"));
        assert_eq!(c.entry()["tries"], u64::from(deny > 2));
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get() > bytes, deny > 2);
        assert_eq!(c.entry()["posted_day"].is_number(), deny == 4);
        assert_eq!(c.server.marked.len(), usize::from(deny == 4));
        assert_eq!(c.generation(), c.live);
        assert!(c.server.posts.is_empty());
        c.env.cleanup();
    }
}

#[test]
fn repair_delivery_precedes_the_second_saved_duty() {
    let mut c = Case::new("recount-order");
    c.behind();
    let other = c.sibling();
    c.change(|j, _| j["files"][window_upload::file_key(&other)] = json!({"tries":0}));
    c.server.next = Some(Turn::StopAfterSwap);
    let line = c.step();
    assert!(line.contains("done=1 repaired=1 watched=0 behind=0 reads=2 posts=1"));
    assert_eq!(c.server.posts.len(), 1);
    assert_eq!(
        c.server.marked[0]["units"][0]["file_key"],
        window_upload::file_key(&other)
    );
    assert!(owed(&c, &other));
    assert_eq!(CRASH_AT.get(), None);
    assert_eq!(c.saved()["done"], 1);
    assert!(c
        .step()
        .contains("done=2 repaired=1 watched=0 behind=0 reads=0 posts=0"));
    assert!(owed(&c, &other));
    c.env.cleanup();
}

#[test]
fn recount_line_counts_every_end_reason() {
    use harvest::recount::{local, Action};
    let env = Env::new("recount-reasons");
    let mut saved = empty();
    let reasons = [
        "damaged",
        "gave_up",
        "gone",
        "login_changed",
        "machine_changed",
        "names_held",
        "no_folder",
        "not_allowed",
        "nothing_in_range",
        "rewritten",
        "stuck",
        "too_big",
        "waited",
    ];
    for reason in reasons {
        saved["left"][reason] = json!(1);
        saved["files"][window_upload::file_key(reason)] = json!({"tries":0,"ended":reason});
    }
    saved["files"][window_upload::file_key("gave_up")] =
        json!({"tries":3,"posted_until":TODAY+1,"ended":"gave_up"});
    checkpoint::write_json(&journal(&env), &saved).unwrap();
    let expected = format!(
        r#"context_composition_v2_recount at=2026-01-14T00:00:00Z source=claude-code rule={TYPE_RULES} todo=0 done=0 repaired=0 watched=1 behind=0 reads=0 posts=0 journal_lost=0 not_chosen={{}} left={{"damaged": 1, "gave_up": 1, "gone": 1, "login_changed": 1, "machine_changed": 1, "names_held": 1, "no_folder": 1, "not_allowed": 1, "nothing_in_range": 1, "rewritten": 1, "stuck": 1, "too_big": 1, "waited": 1}} tries=0 start_unclear=0 counts={{}}"#
    );
    for days in [14, 0] {
        assert_eq!(
            local(&env.state, SOURCE, midnight(TODAY), days, Some(TODAY)),
            Action::Line(expected.clone())
        );
    }
    assert_eq!(
        saved["left"]
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_u64().unwrap())
            .sum::<u64>(),
        reasons.len() as u64
    );
    env.cleanup();
}

#[test]
fn a_transport_stop_keeps_the_watch_whether_or_not_the_body_landed() {
    for applied in [false, true] {
        let mut c = Case::fresh(1);
        c.server.next = Some(if applied {
            Turn::LoseAfter
        } else {
            Turn::LoseBefore
        });
        CRASH_AT.set(Some("answer"));
        assert!(c.step().contains("recount_stopped"));
        assert_eq!(c.entry()["posted_day"], c.first);
        assert_eq!(c.server.generation > c.live, applied);
        assert_eq!(c.generation(), c.live);
        let prior = c.server.generation;
        c.normal();
        assert!(c.step().contains("done=1 repaired=0"));
        assert!(c.generation() > prior);
        assert_eq!(c.server.generation, c.generation());
        assert_eq!(c.server.served.len(), 1);
        c.env.cleanup();
    }
}

#[test]
fn a_lost_post_and_a_vanished_file_keep_the_last_whole_day() {
    let mut c = Case::fresh(1);
    c.server.next = Some(Turn::LoseAfter);
    c.step();
    let shown = c.server.served.clone();
    fs::remove_file(&c.path).unwrap();
    let line = c.step();
    assert!(line.contains("watched=1 behind=0 reads=0 posts=0"));
    assert!(line.contains(r#"left={"gone": 1}"#));
    assert_eq!(c.server.served, shown);
    c.env.cleanup();
}

#[test]
fn three_interrupted_reads_leave_no_fourth_attempt() {
    let mut c = Case::fresh(1);
    for tries in 1..=3 {
        file::CUT_AFTER_LINES.set(Some(1));
        CRASH_AT.set(Some("read"));
        assert!(c.step().contains("recount_stopped"));
        assert_eq!(c.entry()["tries"], tries);
        assert_eq!(c.saved()["active"], window_upload::file_key(&c.key));
        assert_eq!(file::CUT_AFTER_LINES.get(), None);
    }
    let line = c.step();
    assert!(line.contains("reads=0 posts=0"));
    assert!(line.contains(r#"left={"gave_up": 1}"#));
    assert!(c.server.marked.is_empty());
    assert_eq!(c.generation(), c.live);
    c.env.cleanup();
}
