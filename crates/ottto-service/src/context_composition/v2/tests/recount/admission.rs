//! A saved selection cannot authorize a new read or post.

use super::*;

#[test]
fn a_receipt_that_remembers_a_lost_start_holds_both_repair_and_recount() {
    for repair in [false, true] {
        let mut c = Case::new("recount-lost-start");
        if repair {
            c.behind();
        } else {
            c.reset_selection();
        }
        let path = upload::ack_path(&c.env.state, SOURCE, &c.env.scope(SOURCE).scope_id);
        let mut ack = checkpoint::read_json::<upload::UploadAck>(&path)
            .unwrap()
            .unwrap();
        ack.destination = format!(
            "device|machine|api|from {}",
            day_of(midnight(c.first).date())
        );
        ack.save(&path).unwrap();

        let before = checkpoint::TRANSCRIPT_BYTES.get();
        let line = c.step();
        assert!(line.contains("reads=0 posts=0"));
        assert!(line.contains("start_unclear=1"));
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), before);
        assert_eq!(c.entry()["tries"], 0);
        assert_eq!(c.generation(), c.live);
        assert!(c.server.marked.is_empty() && c.server.posts.is_empty());

        let start = Some(day_of(midnight(c.first).date()));
        let line = c.server.step(&c.env, SOURCE, start, &mut None).unwrap();
        assert!(line.contains("done=1 "));
        assert_eq!(c.server.marked.len(), usize::from(!repair));
        assert_eq!(c.server.posts.len(), 1);
        c.env.cleanup();
    }
}

#[test]
fn a_pause_spends_only_a_read_already_started_and_never_marks_a_post() {
    for pause in [2, 3] {
        let mut c = Case::fresh(1);
        let marker = scope_path(&c.env.state, SOURCE, &c.env.scope(SOURCE).scope_id)
            .with_extension("committed");
        let before = fs::read(&marker).unwrap();
        let bytes = checkpoint::TRANSCRIPT_BYTES.get();
        c.server.checks.set(0);
        c.server.pause_at = Some(pause);
        let line = c.step();
        assert!(line.contains("recount_stopped"));
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get() > bytes, pause == 3);
        assert_eq!(c.entry()["tries"], pause - 2);
        assert_eq!(c.entry()["posted_day"], Value::Null);
        assert_eq!(fs::read(&marker).unwrap(), before);
        assert!(c.server.marked.is_empty() && c.server.posts.is_empty());
        assert_eq!(c.generation(), c.live);
        c.server.pause_at = None;
        assert!(c.step().contains("done=1 "));
        assert_eq!(c.server.marked.len(), 1);
        c.env.cleanup();
    }
}
