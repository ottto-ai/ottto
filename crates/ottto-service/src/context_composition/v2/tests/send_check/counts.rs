//! What the pass line says about a daily upload under a start date.
use super::*;

/// The fields of one pass by "b" on day `n`, and each one's value.
fn fields(handover: &Handover, n: i64) -> (String, BTreeMap<String, String>) {
    fields_from(handover, n, "device-b")
}

/// The same from another connection of "b".
fn fields_from(handover: &Handover, n: i64, device: &str) -> (String, BTreeMap<String, String>) {
    let mut pass = pass_for("b", &handover.signed_in);
    let stats = run_pass(&handover.env, handover.source, n, device, &mut pass);
    let line = stats.send_fields();
    let values = line
        .split(' ')
        .filter_map(|field| field.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    (line, values)
}

/// [behaviour] The pass line tells "sent from day X" from "nothing sent, the
/// start is unclear": folders sent, folders left out for having no day since
/// the start, and the start day. Counts and that one date only.
#[test]
fn the_pass_line_tells_a_start_date_from_an_unclear_one() {
    for source in [Source::Claude, Source::Codex] {
        // "b" signed in at noon of day 1: its first day is day 2.
        let handover = Handover::new(&format!("counts-{}", source.label()), source, Some(1));
        let first = crate::context_composition::measure::date_ymd(day(2).date());
        let count = |values: &BTreeMap<String, String>, name: &str| -> u64 {
            values[name].parse().unwrap()
        };

        // The day of the sign-in itself: the first day has not come, no folder
        // is looked at, and the line shows the day that is still ahead.
        let (line, _) = fields(&handover, 1);
        assert_eq!(
            line,
            format!("upload_sent=0 upload_left_no_day=0 upload_start_unclear=0 upload_start_day={first}")
        );

        // Nothing since the start: the folder is left out, and counted.
        let (line, values) = fields(&handover, 2);
        assert_eq!(count(&values, "upload_sent"), 0, "{line}");
        assert!(count(&values, "upload_left_no_day") >= 1, "{line}");
        assert_eq!(values["upload_start_unclear"], "0", "{line}");
        assert_eq!(values["upload_start_day"], first, "{line}");
        let order = "upload_sent=0 upload_left_no_day=";
        assert!(line.starts_with(order) && line.ends_with(&first), "{line}");

        // Used on its first day: sent.
        append_records(&handover.path, &handover.work(2, AFTER));
        let (line, values) = fields(&handover, 2);
        assert!(count(&values, "upload_sent") >= 1, "{line}");
        assert_eq!(count(&values, "upload_left_no_day"), 0, "{line}");
        assert_eq!(values["upload_start_day"], first, "{line}");

        // The start can no longer be read: nothing goes, and no day is shown.
        lose_start(&handover.env);
        append_records(&handover.path, &handover.work(3, AFTER));
        let (line, _) = fields(&handover, 3);
        assert_eq!(
            line,
            "upload_sent=0 upload_left_no_day=0 upload_start_unclear=1"
        );

        // The start is gone on the connection that uploaded under it: the
        // folder waits, and the line shows neither an upload nor a start.
        save_start(&handover.env, "b", None);
        let (line, _) = fields(&handover, 3);
        assert_eq!(
            line,
            "upload_sent=0 upload_left_no_day=0 upload_start_unclear=0"
        );

        // No start date at all, on a connection of its own: sent, and nothing
        // about a start.
        let (line, values) = fields_from(&handover, 3, "device-c");
        assert!(count(&values, "upload_sent") >= 1, "{line}");
        assert_eq!(values["upload_left_no_day"], "0", "{line}");
        assert_eq!(values["upload_start_unclear"], "0", "{line}");
        assert!(!values.contains_key("upload_start_day"), "{line}");
        handover.env.cleanup();
    }
}
