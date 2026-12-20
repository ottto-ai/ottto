//! Receiver and label policy for skill names.
use super::*;

#[test]
fn skill_names_go_only_to_a_receiver_that_takes_them() {
    let mut sums = DaySums::default();
    for (tool, command) in [
        ("Skill", "private-skill-a"),
        ("Skill", "private-skill-b"),
        ("Skill", "code-review"),
        ("Bash", "gh pr"),
    ] {
        let mut cells = [0; 11];
        cells[0] = 1;
        let key = Key(
            "skill_file".into(),
            Some(tool.into()),
            Some(command.into()),
            None,
        );
        sums.windows.push((123, vec![(key, None, cells)]));
    }
    let rows = |withheld, skills_ok| {
        let projected = Receipt {
            withheld,
            skills_ok,
            ..Default::default()
        }
        .project(&sums)
        .0;
        let mut rows: Vec<(Value, u64)> = json!(projected.wire_rows())
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (row[2].clone(), row[5].as_u64().unwrap()))
            .collect();
        rows.sort_by_key(|(command, _)| command.to_string());
        rows
    };
    let named = |names: &[(&str, u64)]| -> Vec<(Value, u64)> {
        let mut rows: Vec<(Value, u64)> = names.iter().map(|(n, c)| (json!(n), *c)).collect();
        rows.push((json!("gh pr"), 1));
        rows.sort_by_key(|(command, _)| command.to_string());
        rows
    };
    // The receiver takes names, labels on: every name as counted.
    assert_eq!(
        rows(false, true),
        named(&[
            ("code-review", 1),
            ("private-skill-a", 1),
            ("private-skill-b", 1)
        ])
    );
    // Labels off: bundled skills stay, custom names add into one `other`.
    assert_eq!(rows(true, true), named(&[("code-review", 1), ("other", 2)]));
    // No receiver support, labels on or off: no skill name at all; rows add.
    let mut stripped = vec![(Value::Null, 3), (json!("gh pr"), 1)];
    stripped.sort_by_key(|(command, _)| command.to_string());
    assert_eq!(rows(false, false), stripped);
    assert_eq!(rows(true, false), stripped);
}

#[test]
fn withheld_open_window_keeps_only_bundled_skill_names() {
    let row = |name: &str| json!({"k": ["skill_file", "Skill", name, null], "n": [1, 0, 0, 0]});
    let mut window: Window =
        serde_json::from_value(json!({"rows": [row("private-skill"), row("loop")]})).unwrap();
    mask_window(&mut window).unwrap();
    let masked = serde_json::to_value(&window).unwrap();
    let names: Vec<&Value> = masked["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["k"][2])
        .collect();
    assert_eq!(names, [&json!("other"), &json!("loop")]);
}

#[test]
fn only_live_boolean_lets_skill_names_out() {
    let mut gate = Gate::default();
    for (flag, enabled) in [
        (Value::Null, false),
        (json!(true), true),
        (json!(false), false),
        (json!("true"), false),
    ] {
        let fresh = roll::fetch_with("", Value::Null, Value::Null, flag);
        assert_eq!(fresh.skills_ok, enabled);
        gate.update(fresh, ClockSample::Known(1), 1);
        assert_eq!(gate.skills_ok, enabled);
        let saved = serde_json::to_value(&gate).unwrap();
        assert!(!saved.to_string().contains("skills_ok"));
    }
}
