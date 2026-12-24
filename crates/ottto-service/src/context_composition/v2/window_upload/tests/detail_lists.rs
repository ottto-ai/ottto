//! When the detail lists of the daily upload stop and when they resume.
use super::*;

#[test]
fn detail_lists_stop_after_first_confirmed_v2() {
    for word in ["stored", "replaced", "duplicate"] {
        let mut example = Example::new(|_| {});
        example
            .relay
            .replies
            .push_back(json!({"accepted":true, "results":[word]}));
        assert!(example.pass(true));
        assert!(!example.pass(true));
        assert!(!example.pass(true));
        let uploads = &example.relay.compositions;
        assert_eq!(uploads.len(), 2);
        assert!(uploads[0].get("sessions_7d").is_some());
        assert!(uploads[1].get("sessions_7d").is_none());
        assert_eq!(example.relay.bodies.len(), 1);
    }
}

#[test]
fn detail_lists_resume_when_sending_off() {
    for erase in [false, true] {
        let mut example = Example::new(|_| {});
        assert!(example.pass(true));
        assert!(!example.pass(true));
        if erase {
            logout(&example.dir);
        } else {
            example.relay.live = Some(Hint::default());
        }
        hold_clock_above_passes(&example.dir);
        let (stats, details) = example.execute(false, Some(true));
        assert!(details);
        if !erase {
            // Opting out updates the install gate and ordinary composition
            // saves the old receipts again when its detail lists resume.
            let install = fs::metadata(install_path(&example.dir, SOURCE.label()))
                .unwrap()
                .len();
            let ack = example.ack();
            assert!(!ack.windows.is_empty());
            assert!(ack.windows.values().all(|r| r.frozen.is_empty()));
            let receipts = serde_json::to_vec(&ack.windows).unwrap().len() as u64;
            let total = install + receipts;
            assert!(stats.session_days(SOURCE).starts_with(&format!(
                "session_days source=Claude feature_bytes={total} counts_shared_uncompressed=0 session_shards=0 frozen_uncompressed=0 receipts_uncompressed={receipts} install={install} clock=0 "
            )));
        }
        let uploads = &example.relay.compositions;
        assert_eq!(uploads.len(), 3);
        assert!(uploads[2].get("sessions_7d").is_some());
        example.relay.live = Some(hint("a", 12));
        assert!(example.pass(true));
        assert_eq!(example.relay.bodies.len(), 1);
    }
}

#[test]
fn detail_lists_stay_on_until_confirmed() {
    for response in [
        json!({"accepted":false, "reason":"receiver_disabled"}),
        json!({"accepted":true, "results":["invalid"]}),
        json!({"accepted":true, "results":["expired"]}),
        json!({"accepted":true, "results":["stale"]}),
        json!({"accepted":true, "results":["stored", "invalid"]}),
        json!({"accepted":true, "results":["unknown"]}),
    ] {
        let mut example = Example::new(|_| {});
        example.relay.replies.push_back(response);
        assert!(example.pass(true));
        assert!(example.pass(true));
    }
    let mut example = Example::new(|_| {});
    example.relay.status = 500;
    assert!(example.pass(true));
    assert!(example.pass(true));
    assert!(!example.pass(false));
}

#[test]
fn detail_lists_resume_only_on_whole_refusal_after_confirmation() {
    for status in [400, 403, 413, 500, 200] {
        let mut example = Example::new(days);
        assert!(example.pass(true));
        example.relay.status = status;
        example.relay.live = Some(hint("a", 13));
        example
            .relay
            .replies
            .push_back(json!({"accepted":true, "results":["invalid"]}));
        assert!(!example.pass(true));
        assert_eq!(example.relay.bodies.len(), 2);
        assert_eq!(example.pass(true), matches!(status, 400 | 403 | 413));
    }
}

#[test]
fn detail_lists_resume_on_changed_settings_or_older_day() {
    for next in [
        hint("b", 12),
        Hint {
            labels_on_since: None,
            ..hint("a", 12)
        },
        Hint {
            labels_on_since: Some(1),
            ..hint("a", 12)
        },
        hint("a", 11),
    ] {
        let mut example = Example::new(|_| {});
        assert!(example.pass(true));
        assert!(!example.pass(true));
        example.relay.live = Some(next);
        assert!(example.pass(true));
        example.relay.live = Some(hint("a", 12));
        assert!(example.pass(true));
    }
}
