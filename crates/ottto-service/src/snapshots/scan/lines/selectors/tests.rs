use super::*;

fn read(material: &str) -> (Vec<String>, bool) {
    let mut names = Vec::new();
    let named_all = for_each_skill_md_reference(material, |name| names.push(name));
    (names, named_all)
}

#[test]
fn a_list_in_braces_names_every_skill() {
    for (material, expected) in [
        (
            "cat .agents/skills/{paper-lantern,quiet-harbor}/SKILL.md",
            vec!["paper-lantern", "quiet-harbor"],
        ),
        (
            "cd .agents/skills && cat {amber.field,stone_bridge,a:b}/SKILL.md",
            vec!["amber.field", "stone_bridge", "a:b"],
        ),
        (
            r#"{"cmd":"cat /u/skills/{one,two}/SKILL.md; cat s/{three,four}/SKILL.md s/five/SKILL.md"}"#,
            vec!["one", "two", "three", "four", "five"],
        ),
    ] {
        assert_eq!(
            read(material),
            (expected.iter().map(|s| s.to_string()).collect(), true),
            "{material}"
        );
    }
}

#[test]
fn braces_that_are_no_plain_list_name_nothing() {
    for material in [
        "cat s/{one}/SKILL.md",
        "cat s/{one,}/SKILL.md",
        "cat s/{one,..}/SKILL.md",
        "cat s/{a..c}/SKILL.md",
        "cat s/{one, two}/SKILL.md",
        "cat s/{one,$NAME}/SKILL.md",
        "cat s/{one,'two'}/SKILL.md",
        "cat s/{one,t*}/SKILL.md",
        "cat s/{one,{two,three}}/SKILL.md",
        "cat s/{one/two,three}/SKILL.md",
        "cat s/my-{one,two}/SKILL.md",
        "cat s/${one,two}/SKILL.md",
        "cat s/{one,two}-x/SKILL.md",
        "cat s/one,two}/SKILL.md",
        "cat }/SKILL.md",
    ] {
        assert_eq!(read(material), (vec![], false), "{material}");
    }
    let long = "x".repeat(97);
    assert_eq!(
        read(&format!("cat s/{{one,{long}}}/SKILL.md")),
        (vec![], false)
    );
    // Another file in the same folders is no skill.
    assert_eq!(read("cat s/{one,two}/SKILL.md.backup"), (vec![], true));
}

#[test]
fn names_from_braces_stop_at_the_limit_and_an_earlier_unnamed_reference_stays() {
    let read = |acc: &mut SnapshotAccumulator, command: &str| {
        acc.claude_skill_call(
            &serde_json::json!({"id":"read","input":{"command":command}}),
            "Bash",
        );
        acc.claude_skill_line(
            &serde_json::json!({"type":"user","message":{"role":"user","content":[
                {"type":"tool_result","tool_use_id":"read","content":"Instructions"}
            ]}}),
        );
    };
    let list: Vec<_> = (0..40).map(|i| format!("skill-{i:02}")).collect();
    let mut acc = SnapshotAccumulator::new(SnapshotSource::Codex);
    read(
        &mut acc,
        &format!("cat skills/{{{}}}/SKILL.md", list.join(",")),
    );
    assert_eq!(acc.activity_skills.len(), MAX_ACTIVITY_SKILLS);
    assert_eq!(
        acc.activity_summary().unwrap().skills.len(),
        MAX_ACTIVITY_SKILLS
    );
    // The names over the limit are dropped, and the list says so.
    assert!(acc.skill_detector_incomplete);

    // One bad name at the end of a long list: nothing of it is kept.
    let mut acc = SnapshotAccumulator::new(SnapshotSource::Codex);
    read(
        &mut acc,
        &format!("cat skills/{{{}..}}/SKILL.md", "one,".repeat(9_999)),
    );
    assert!(acc.activity_skills.is_empty() && acc.skill_detector_incomplete);

    let mut acc = SnapshotAccumulator::new(SnapshotSource::Codex);
    acc.skill_detector_incomplete = true; // saved before these lines
    read(&mut acc, "cat skills/{one,two}/SKILL.md");
    assert_eq!(
        acc.activity_skills.iter().collect::<Vec<_>>(),
        ["one", "two"]
    );
    assert!(acc.skill_detector_incomplete);
}
