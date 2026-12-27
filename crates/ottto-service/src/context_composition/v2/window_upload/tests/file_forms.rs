//! The run log says in which form the days of a pass sent their files.
use super::*;
use crate::context_counter::files::{Name, Place};

#[test]
fn each_send_counts_its_days_by_the_form_of_their_file_list() {
    let read = |mut day: DaySums| {
        let parent = Some((None, "file_tool".into(), Some("Read".into()), None));
        let name = Name(Some(Place::Agent), None, Some("rs".into()));
        let costs = day.file_costs.as_mut().unwrap();
        costs.add(name, parent, [1, 400, 0, 0, 0, 9]);
        day
    };
    let mut e = Example::new(|record| {
        record.window = None;
        // Too large to keep, so its text is made again for the request.
        let costs = read(rows(5000, 330));
        let mut reads = read(rows(1, 1));
        reads.mask_files();
        let mut none = rows(1, 1);
        none.file_costs = None;
        // Its table has no row, so it has neither form.
        let empty = rows(1, 1);
        record.units.clear();
        for (day, sums) in (9..).zip([costs, reads, none, empty]) {
            record.units.insert(day, (7, DaySums { day, ..sums }));
        }
    });
    e.relay.live = Some(Hint {
        token_types: true,
        file_reads: true,
        file_costs: true,
        instruction_paths: true,
        ..hint("a", 12)
    });
    // The large day is refused for its size and goes again at the next pass.
    e.relay.statuses.push_back(413);
    let forms = |stats: &SourceStats| {
        ["units", "days_file_costs", "days_file_reads"].map(|name| stats.windows[name])
    };
    assert_eq!(forms(&e.run(false)), [4, 1, 1]);
    assert_eq!(forms(&e.run(false)), [1, 1, 0]);
    let widths = |body: &Value| -> Vec<usize> {
        let units = body["units"].as_array().unwrap().iter();
        units
            .map(|unit| unit["file_reads"].as_array().map_or(0, Vec::len))
            .collect()
    };
    let sent: Vec<_> = e.relay.bodies.iter().map(widths).collect();
    assert_eq!(sent, [vec![17], vec![5, 0, 1], vec![17]]);
    assert!(e.relay.bodies[0].to_string().len() > POST_BYTES);
}
