//! The saved start as a pass reads it from disk.
use super::*;

/// [regress] A start file that is a link to nothing opens as "no file", and
/// the daily upload took that for "nothing was saved": the next account got
/// every earlier day. A pass reads the file with the reader that takes such
/// a link as a start that cannot be read, so nothing old goes, also not a
/// later day. Once the file says there is no start, one upload carries all
/// three days and both tool names.
fn a_start_behind_a_link_to_nothing_sends_nothing_old(source: Source) {
    let handover = Handover::new("link", source, None);
    let saved = crate::backfill::backfill_state_path(&handover.env.state);
    fs::remove_file(&saved).unwrap();
    std::os::unix::fs::symlink(handover.env.state.join("unmounted"), &saved).unwrap();
    for n in [1, 2] {
        let sent = handover.pass(n, "b", "device-b");
        assert!(sent.is_empty(), "day {n}: {}", sent[0].body);
    }
    append_records(&handover.path, &handover.work(12, AFTER));
    let sent = handover.pass(12, "b", "device-b");
    assert!(sent.is_empty(), "day 12: {}", sent[0].body);

    fs::remove_file(&saved).unwrap();
    save_start(&handover.env, "b", None);
    let sent = handover.pass(12, "b", "device-b");
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 0, BEFORE), (true, true));
    assert_eq!(has(&sent[0].body, 1, BEFORE), (true, true));
    assert_eq!(has(&sent[0].body, 12, AFTER), (true, true));
    handover.env.cleanup();
}

#[test]
fn claude_sends_nothing_old_when_the_start_is_a_link_to_nothing() {
    a_start_behind_a_link_to_nothing_sends_nothing_old(Source::Claude);
}

#[test]
fn codex_sends_nothing_old_when_the_start_is_a_link_to_nothing() {
    a_start_behind_a_link_to_nothing_sends_nothing_old(Source::Codex);
}
