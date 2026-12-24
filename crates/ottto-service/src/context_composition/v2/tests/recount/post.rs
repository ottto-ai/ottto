//! Marked uploads use the same projections and account boundary as delivery.

use super::receiver::Turn;
use super::*;
use window_upload::Refusal;

impl Case {
    pub(super) fn fresh(days: i32) -> Self {
        let mut c = Self::import("recount-post", SOURCE, days);
        c.reset_selection();
        c
    }

    pub(super) fn reset_selection(&mut self) {
        self.server.generation = self.live;
        for unit in self.server.served.values_mut() {
            unit["generation"] = json!(self.live);
        }
        fs::remove_file(&self.journal).unwrap();
    }

    pub(super) fn entry(&self) -> Value {
        self.saved()["files"][window_upload::file_key(&self.key)].clone()
    }

    pub(super) fn edit_checkpoint(&self, key: &str, edit: impl FnOnce(&mut Checkpoint)) {
        let mut scope = self.env.scope(self.source);
        let path = scope_path(&self.env.state, self.source, &scope.scope_id);
        let mut cp = scope.files[&self.key].clone();
        edit(&mut cp);
        let shard = scope::shard_id(key);
        scope.files.retain(|k, _| scope::shard_id(k) == shard);
        scope.files.insert(key.into(), cp);
        let generation = scope.replacement_generation(&path, &mut None).unwrap();
        scope
            .save_shard(&path, shard, generation, |_, _| {})
            .unwrap();
        scope
            .publish_replacements(&path, self.source, generation, &mut 0)
            .unwrap();
    }

    pub(super) fn sibling(&self) -> String {
        let other = (0..1024)
            .map(|i| format!("other-{i}.jsonl"))
            .find(|key| scope::shard_id(key) != scope::shard_id(&self.key))
            .unwrap();
        self.edit_checkpoint(&other, |cp| cp.parse.counts.clear());
        let mut index = read_index(&self.env.state, self.source);
        index
            .files
            .insert(other.clone(), index.files[&self.key].clone());
        checkpoint::write_json(&harvest::index_path(&self.env.state, self.source), &index).unwrap();
        other
    }
}

fn content(mut unit: Value) -> Value {
    for field in ["generation", "revision"] {
        unit.as_object_mut().unwrap().remove(field);
    }
    unit
}

#[test]
fn marked_days_and_resends_match_a_plain_import_for_both_account_choices() {
    use crate::backfill::{apply_claim_backfill_policy, load_backfill_state};
    for full in [false, true] {
        let mut c = Case::fresh(2);
        let dir = &c.env.state;
        let saved = format!("{}T12:00:00Z", midnight(c.first).date());
        apply_claim_backfill_policy(dir, Some("from"), Some(&saved), "a").unwrap();
        let user = if full {
            apply_claim_backfill_policy(dir, Some("full"), None, "b").unwrap();
            "b"
        } else {
            "a"
        };
        let start = harvest::saved_start(&load_backfill_state(dir), Some(user));
        let before = c.env.scope(SOURCE);
        let old = &before.files[&c.key];
        let plain = c.server.served.clone();
        let line = c.server.step(&c.env, SOURCE, start, &mut None).unwrap();
        assert!(line.contains("todo=0 done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
        assert!(line.contains(r#""reservations": 2"#));
        assert_eq!(c.server.marked.len(), 1);
        let body = &c.server.marked[0];
        assert_eq!(
            body["replaces_from"],
            midnight(c.server.day - 13).date().to_string()
        );
        let units = body["units"].as_array().unwrap();
        let first = c.first + i32::from(!full);
        assert_eq!(units.len(), 1 + usize::from(full));
        assert_eq!(units.len(), c.server.posts.len());
        for (i, (unit, resend)) in units.iter().zip(&c.server.posts).enumerate() {
            let day = midnight(first + i as i32).date().to_string();
            assert_eq!(unit["day"], day);
            assert_eq!(unit["start_offset"], 0);
            assert!(unit["generation"].as_u64().unwrap() > c.live);
            assert_eq!(resend["generation"], unit["generation"]);
            assert!(resend["revision"].as_u64() > unit["revision"].as_u64());
            assert_eq!(content(unit.clone()), content(plain[&day].clone()));
            assert_eq!(content(resend.clone()), content(unit.clone()));
        }
        let after = c.env.scope(SOURCE);
        let cp = &after.files[&c.key];
        assert_eq!(before.agg, after.agg);
        assert_eq!(json!(old.contribution), json!(cp.contribution));
        assert_eq!(
            (old.offset, old.head, old.tail),
            (cp.offset, cp.head, cp.tail)
        );
        assert_eq!(json!(cp.parse.counts.last().unwrap())["floor"], 0);
        assert_eq!(c.saved()["files"], json!({}));
        assert_eq!(c.saved()["done"], 1);
        assert_eq!(c.server.served.len(), units.len());
        c.env.cleanup();
    }
}

#[test]
fn each_answer_only_swaps_an_applied_file() {
    for (words, applied, expired, unknown) in [
        (vec!["stored", "expired"], true, false, false),
        (vec!["duplicate", "replaced"], true, false, false),
        (vec!["expired", "expired"], false, true, false),
        (vec!["invalid", "not_applied"], false, false, false),
        (vec!["stale", "stale"], false, false, false),
        (vec!["unknown", "stored"], false, false, true),
        (vec!["stored"], false, false, true),
    ] {
        let mut c = Case::fresh(2);
        c.server.next = Some(Turn::Words(words.clone()));
        let line = c.step();
        assert!(line.contains("reads=1 posts=1"));
        assert_eq!(line.contains("done=1 "), applied);
        assert_eq!(line.contains("todo=0 "), applied || expired);
        assert_eq!(line.contains("nothing_in_range"), expired);
        assert_eq!(line.contains("recount_stopped"), unknown);
        assert_eq!(c.entry()["posted_day"].is_number(), unknown);
        assert_eq!(c.entry()["behind"], Value::Null);
        assert_eq!(c.saved()["done"], u64::from(applied));
        assert_eq!(c.generation() > c.live, applied);
        assert_eq!(c.server.generation > c.live, applied);
        if !unknown {
            for word in words {
                assert!(line.contains(&format!(r#""{word}": "#)));
            }
        } else {
            assert!(!line.contains("unknown"));
        }
        c.env.cleanup();
    }
}

#[test]
fn whole_body_refusals_and_missing_answers_preserve_the_old_count() {
    for (turn, watched, too_big) in [
        (Turn::Refuse(Refusal::Body), false, false),
        (Turn::Refuse(Refusal::TooLarge), false, true),
        (Turn::Refuse(Refusal::Login), true, false),
        (Turn::LoseBefore, true, false),
    ] {
        let mut c = Case::fresh(1);
        c.server.next = Some(turn);
        let line = c.step();
        assert!(line.contains("reads=1 posts=1"));
        assert_eq!(line.contains("todo=0 "), too_big);
        assert_eq!(line.contains("recount_stopped"), watched);
        assert_eq!(line.contains("too_big"), too_big);
        assert_eq!(c.entry()["posted_until"].is_number(), watched);
        assert_eq!(c.entry()["live"].is_number(), watched);
        assert_eq!(c.entry()["tries"], 1);
        assert_eq!(c.generation(), c.live);
        assert!(c.server.posts.is_empty());
        assert_eq!(c.server.marked.len(), 1);
        c.env.cleanup();
    }
}

#[test]
fn two_files_share_a_first_post_and_retry_alone_even_without_a_prior_record() {
    for turn in [
        Turn::Refuse(Refusal::Body),
        Turn::Refuse(Refusal::TooLarge),
        Turn::LoseBefore,
    ] {
        let mut c = Case::fresh(1);
        c.sibling();
        c.server.next = Some(turn);
        assert!(c.step().contains("reads=2 posts=1"));
        assert_eq!(c.server.marked[0]["units"].as_array().unwrap().len(), 2);
        assert!(c
            .step()
            .contains("done=2 repaired=0 watched=0 behind=0 reads=2 posts=2"));
        assert_eq!(c.server.marked.len(), 3);
        for body in &c.server.marked[1..] {
            assert_eq!(body["units"].as_array().unwrap().len(), 1);
        }
        assert_eq!(c.saved()["files"], json!({}));
        c.env.cleanup();
    }
}

#[test]
fn a_bad_day_refuses_only_its_file() {
    let mut c = Case::fresh(2);
    c.sibling();
    c.server.next = Some(Turn::Words(vec!["invalid", "stored", "stored", "stored"]));
    let line = c.step();
    assert!(line.contains("todo=1 done=1"));
    assert!(line.contains(r#""not_applied": 1"#));
    let refused = &c.server.marked[0]["units"][0]["file_key"];
    assert_eq!(c.saved()["files"][refused.as_str().unwrap()]["tries"], 1);
    assert!(c.step().contains("todo=0 done=2"));
    c.env.cleanup();
}

#[test]
fn malformed_input_or_inherited_withholding_keeps_the_old_count() {
    for damaged in [true, false] {
        let mut c = Case::fresh(1);
        if damaged {
            let mut file = fs::OpenOptions::new().append(true).open(&c.path).unwrap();
            std::io::Write::write_all(&mut file, b"{\n").unwrap();
            append_records(&c.path, &turn(&c.env.cwd(), c.first, 2));
            assert_eq!(c.normal().lines.bad_lines, 1);
            c.server.posts.clear();
        } else {
            let file = upload::ack_path(&c.env.state, SOURCE, &c.env.scope(SOURCE).scope_id);
            let mut ack = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
            for receipt in ack["windows"].as_object_mut().unwrap().values_mut() {
                receipt["withheld"] = json!(true);
            }
            checkpoint::write_json(&file, &ack).unwrap();
        }
        let line = c.step();
        let reason = if damaged { "damaged" } else { "names_held" };
        assert_eq!(c.entry()["ended"], reason);
        assert_eq!(c.entry()["tries"], u64::from(damaged));
        assert!(line.contains(&format!(r#"left={{"{reason}": 1}}"#)));
        assert!(c.server.marked.is_empty() && c.server.posts.is_empty());
        assert_eq!(c.generation(), c.live);
        c.env.cleanup();
    }
}

#[test]
fn read_that_ends_in_a_wait_uses_a_try() {
    let mut c = Case::fresh(1);
    let mut open = turn(&c.env.cwd(), c.first, 2);
    open[1]["message"]["stop_reason"] = Value::Null;
    append_records(&c.path, &open[..2]);
    c.normal();
    assert!(c.step().contains("reads=0 posts=0"));
    assert_eq!(c.entry()["tries"], 0);
    c.edit_checkpoint(&c.key, |cp| cp.parse.counts.clear());
    assert!(c.step().contains("reads=1 posts=0"));
    assert_eq!(c.entry()["tries"], 1);
    assert_eq!(c.entry()["wait_until"], c.first + 2);
    c.server.day += 1;
    assert!(c.step().contains("reads=0 posts=0"));
    c.server.day += 2;
    assert!(c.step().contains("done=1 repaired=0"));
    c.env.cleanup();
}

#[test]
fn only_a_proven_http_refusal_cancels_the_watch() {
    for status in [400, 403, 413, 500, 200] {
        let mut c = Case::fresh(1);
        c.server.next = Some(Turn::Http(status));
        let line = c.step();
        let uncertain = !matches!(status, 400 | 413);
        assert_eq!(c.generation(), c.live);
        assert_eq!(c.entry()["posted_day"].is_number(), uncertain);
        assert_eq!(line.contains("recount_stopped"), uncertain);
        assert_eq!(line.contains(r#""refused": 1"#), status != 500);
        assert_eq!(line.contains("too_big"), status == 413);
        assert!(line.contains("reads=1 posts=1"));
        c.env.cleanup();
    }
}

#[test]
fn a_file_over_the_local_byte_limit_never_reaches_transport() {
    let mut c = Case::fresh(1);
    let path = scope_path(&c.env.state, SOURCE, &c.env.scope(SOURCE).scope_id);
    // Inflate only the envelope. The line reader still sees the same small file.
    let mut manifest = checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    manifest["info"]["workspace_hash"] = json!("a".repeat(512_000));
    checkpoint::write_json(&path, &manifest).unwrap();
    let line = c.step();
    assert!(line.contains("reads=1 posts=0"));
    assert!(line.contains(r#"left={"too_big": 1}"#));
    assert_eq!(c.entry()["posted_day"], Value::Null);
    assert_eq!(c.generation(), c.live);
    assert!(c.server.marked.is_empty());
    c.env.cleanup();
}

#[test]
fn codex_replacement_keeps_the_divided_start_from_import() {
    let mut c = Case::import("recount-start-post", Source::Codex, 2);
    c.reset_selection();
    c.server.day += 3;
    let first = midnight(c.first).date().to_string();
    let plain = c.server.served[&first].clone();
    assert!(!plain["start_parts"].as_array().unwrap().is_empty());
    let line = c.step();
    assert!(line.contains("done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
    assert_eq!(
        content(c.server.marked[0]["units"][0].clone()),
        content(plain)
    );
    c.env.cleanup();
}
