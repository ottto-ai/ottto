//! Answers that leave a unit owed, and where the resending ends.
use super::*;

#[test]
fn not_applied_leaves_only_that_unit_owed() {
    let mut e = Example::new(days);
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["stored","not_applied","replaced"]}));
    let stats = e.run(false);
    assert_eq!(stats.windows["not_applied"], 1);
    let ack = e.ack();
    for u in e.relay.bodies[0]["units"].as_array().unwrap() {
        let day = u["day"].as_str().unwrap()[8..].parse::<i32>().unwrap() - 1;
        let a = &ack.windows[&format!("a/{}/{day}", u["generation"])];
        assert_eq!(a.answered, day != 11);
        assert!(a.invalid_build.is_none());
    }
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
    assert_eq!(e.relay.bodies[1]["units"].as_array().unwrap().len(), 1);
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
}

#[test]
fn not_applied_three_times_ends_the_resending() {
    let mut e = Example::new(days);
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["stored","not_applied","replaced"]}));
    for _ in 0..2 {
        e.relay
            .replies
            .push_back(json!({"accepted":true,"results":["not_applied"]}));
    }
    for sent in 1..=3 {
        let stats = e.run(false);
        assert_eq!(e.relay.bodies.len(), sent);
        let ended = stats.windows.get("not_applied_ended").copied();
        assert_eq!(ended, (sent == 3).then_some(1));
    }
    let ack = e.ack();
    let ended: Vec<_> = ack
        .windows
        .values()
        .filter(|a| a.invalid_build.is_some())
        .collect();
    assert_eq!(ended.len(), 1);
    assert!(!ended[0].answered);
    assert_eq!(ended[0].not_applied, Some(3));
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 3);
}
