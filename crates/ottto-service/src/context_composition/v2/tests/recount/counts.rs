//! Compare the complete units the receiver sees on both paths.

use super::post::content;
use super::*;

fn check_recount(env: &Env, server: &mut Server) {
    let normalize = |units: &[Value]| units.iter().cloned().map(content).collect::<Vec<_>>();
    let served = |s: &Server| s.served.values().cloned().map(content).collect::<Vec<_>>();
    let plain = served(server);
    server.posts.clear();
    let line = server.step(env, SOURCE, None, &mut None).unwrap();
    assert!(line.contains("done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
    assert_eq!(server.marked.len(), 1);
    let units = server.marked[0]["units"].as_array().unwrap();
    assert_eq!(normalize(units), plain);
    assert_eq!(normalize(&server.posts), plain);
    assert_eq!(served(server), plain);
}

#[test]
fn recount_matches_live_ownership_for_a_held_file_and_first_import_for_a_new_one() {
    let early = base_now() + time::Duration::days(8);
    let mut c = Case::import_with("recount-birth", SOURCE, 2, |lines| {
        for line in &mut lines[..3] {
            line["timestamp"] = json!(ts(early.date(), 1));
        }
    });
    let birth = checkpoint::born_secs(&fs::metadata(&c.path).unwrap()).unwrap();
    assert!(early.unix_timestamp() + 60 < birth);
    assert_eq!(c.checkpoint().created, birth);
    assert_eq!(c.server.served.len(), 1);
    c.reset_selection();
    c.edit_checkpoint(&c.key, |cp| cp.parse.counts.clear());
    check_recount(&c.env, &mut c.server);

    // The same bytes in a reader that first saw the file before the early reply.
    let mut live = Env {
        clock: Default::default(),
        root: c.env.root.with_file_name("empty"),
        state: harvest::state_dir(&c.env.root.with_file_name("live")),
        workspace: c.env.workspace.clone(),
    };
    let mut server = Server::new(c.server.day, true, 14);
    live.run(SOURCE, early, Some(&mut server));
    let file = install_path(&live.state, SOURCE.label());
    let mut install = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    install["gate"]["since_nanos"] = json!(1);
    checkpoint::write_json(&file, &install).unwrap();
    live.root = c.env.root.clone();
    record_opening_verdict(&live, SOURCE, &c.path, early, false);
    assert_eq!(live.run(SOURCE, early, Some(&mut server)).files_read, 1);
    let held = live.scope(SOURCE);
    assert_eq!(held.files[&c.key].created, early.unix_timestamp());
    assert_eq!(server.served.len(), 2);
    assert_eq!(server.served[&early.date().to_string()]["requests"], 1);
    fs::remove_file(journal(&live)).unwrap();
    check_recount(&live, &mut server);
    c.env.cleanup();
}

fn tokens(unit: &Value) -> [u64; 5] {
    let mut totals = [0; 5];
    for row in unit["rows"].as_array().unwrap() {
        assert_eq!(row.as_array().unwrap().len(), 22);
        for (i, total) in totals.iter_mut().enumerate() {
            *total += row[17 + i].as_u64().unwrap();
        }
    }
    totals
}

#[test]
fn a_recount_settles_a_three_day_old_reply_once_in_the_same_step() {
    let mut c = Case::fresh(1);
    let day = c.first + 1;
    let mut open = turn(&c.env.cwd(), day, 2);
    open[1]["message"]["stop_reason"] = Value::Null;
    append_records(&c.path, &open[..2]);
    // A recent touch leaves settlement to the sender on both paths.
    let touched = midnight(day + 2).unix_timestamp() as u64;
    File::open(&c.path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(touched))
        .unwrap();
    c.server.day = day + 2;
    c.normal();
    assert_eq!(c.checkpoint().parse.counts[0].pending_day(), Some(day));
    let date = midnight(day).date().to_string();
    assert!(!c.server.served.contains_key(&date));
    c.server.day += 1;
    assert_eq!(c.normal().windows["stored"], 1);
    assert_eq!(tokens(&c.server.served[&date]), [0, 0, 0, 102, 4]);

    c.server.posts.clear();
    let expected = content(c.server.served[&date].clone());
    assert!(c
        .step()
        .contains("done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
    let marked = &c.server.marked[0]["units"][1];
    assert_eq!(marked["day"], date);
    assert_eq!(marked["rows"][0].as_array().unwrap().len(), 17);
    assert_eq!(c.checkpoint().parse.counts[0].pending_day(), None);
    assert_eq!(content(c.server.served[&date].clone()), expected);
    c.normal();
    let mut sent = c.server.posts.iter().filter(|unit| unit["day"] == date);
    assert_eq!(content(sent.next().unwrap().clone()), expected);
    assert!(sent.next().is_none());
    c.env.cleanup();
}
