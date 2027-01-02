use super::*;
use crate::durable_tail_codec::{Dec, Durable, Enc};
use crate::snapshots::{apply_claude_code_line, apply_codex_line, apply_pi_line, SnapshotSource};
use serde_json::json;
use SnapshotSource::{ClaudeCode, Codex, Pi};

const APPS: [SnapshotSource; 3] = [ClaudeCode, Codex, Pi];
const NAME: &str = "paper-lantern";
const TOP: &str = "---\nname: paper-lantern\ndescription: Fold paper\n---\n";
const BODY: &str = "---\nname: paper-lantern\ndescription: Fold paper\n---\nStart with a square.";
const CAT: &str = "cat skills/paper-lantern/SKILL.md";

fn start(source: SnapshotSource) -> SnapshotAccumulator {
    let mut acc = SnapshotAccumulator::new(source);
    if source == Codex {
        apply_codex_line(
            &json!({"type":"session_meta","payload":{"id":"sample"}}),
            &mut acc,
        );
    }
    acc
}

fn call(acc: &mut SnapshotAccumulator, id: &str, command: &str) {
    match acc.source {
        ClaudeCode => apply_claude_code_line(
            &json!({"type":"assistant","message":{"role":"assistant","content":[
                {"type":"tool_use","name":"Bash","id":id,"input":{"command":command}}
            ]}}),
            acc,
        ),
        Pi => apply_pi_line(
            &json!({"type":"message","message":{"role":"assistant","content":[
                {"type":"toolCall","name":"bash","id":id,"arguments":{"command":command}}
            ]}}),
            acc,
        ),
        Codex => apply_codex_line(
            &json!({"type":"response_item","payload":{
                "type":"function_call","name":"exec_command","call_id":id,"arguments":json!({"cmd":command}).to_string()
            }}),
            acc,
        ),
    }
}

fn result(acc: &mut SnapshotAccumulator, id: &str, text: &str, error: bool) {
    match acc.source {
        ClaudeCode => apply_claude_code_line(
            &json!({"type":"user","message":{"role":"user","content":[
                {"type":"tool_result","tool_use_id":id,"content":[{"type":"text","text":text}],"is_error":error}
            ]}}),
            acc,
        ),
        Pi => apply_pi_line(
            &json!({"type":"message","message":{"role":"toolResult","toolCallId":id,
            "content":[{"type":"text","text":text}],"isError":error}}),
            acc,
        ),
        Codex => apply_codex_line(
            &json!({"type":"response_item","payload":{
                "type":"function_call_output","call_id":id,"output":text
            }}),
            acc,
        ),
    }
}

fn run(source: SnapshotSource, command: &str, output: &str) -> SnapshotAccumulator {
    let mut acc = start(source);
    call(&mut acc, "a", command);
    result(&mut acc, "a", output, false);
    acc
}

fn names(acc: &SnapshotAccumulator) -> Vec<String> {
    acc.activity_summary().map(|s| s.skills).unwrap_or_default()
}

#[test]
fn ordinary_reads_can_show_just_the_middle() {
    for source in APPS {
        for cmd in [
            CAT,
            "head -8 skills/paper-lantern/SKILL.md",
            "tail -5 skills/paper-lantern/SKILL.md",
            "sed -n '10,30p' skills/paper-lantern/SKILL.md",
            "awk '/^## A/,/^## B/' skills/paper-lantern/SKILL.md",
            "awk 'NR < 11' skills/paper-lantern/SKILL.md",
            "nl skills/paper-lantern/SKILL.md | head",
            "bat skills/paper-lantern/SKILL.md",
            "git show HEAD:.agents/skills/paper-lantern/SKILL.md",
            "cd .agents/skills/paper-lantern && cat SKILL.md",
            "dir=.agents/skills/paper-lantern; cat \"$dir/SKILL.md\"",
            "f=skills/paper-lantern/SKILL.md; cat \"$f\"",
            "name=paper-lantern; cat skills/$name/SKILL.md",
            "for s in paper-lantern; do cd skills/$s; cat ./SKILL.md; done",
            "bash -lc 'cat skills/paper-lantern/SKILL.md'",
            "cat ../other/.agents/skills/paper-lantern/SKILL.md",
            "cat r2/paper-lantern/SKILL.md",
            "cat paper-lantern/SKILL.md",
            "cat skills/paper-lantern/SKILL.md | cut -c 1-80",
        ] {
            let acc = run(source, cmd, "Start with a square.");
            assert!(acc.activity_skills.contains(NAME), "{source:?} {cmd}");
            assert!(!acc.skill_detector_incomplete, "{cmd}");
        }
    }
}

#[test]
fn searches_lists_writes_and_other_files_give_no_evidence() {
    for source in APPS {
        for cmd in [
            "rg name skills/paper-lantern/SKILL.md",
            "ls skills/paper-lantern/SKILL.md",
            "cat skills/paper-lantern/SKILL.md | grep -i start",
            "cat skills/paper-lantern/SKILL.md | wc -l",
            "sed -n '/title/p' skills/paper-lantern/SKILL.md",
            "awk '/name/' skills/paper-lantern/SKILL.md",
            "cp skills/paper-lantern/SKILL.md copy",
            "sed -i 's/a/b/' skills/paper-lantern/SKILL.md",
            "cat skills/paper-lantern/SKILL.md > copy",
            "echo text > skills/paper-lantern/SKILL.md",
            "diff before skills/paper-lantern/SKILL.md",
            "wc -c skills/paper-lantern/SKILL.md",
            "git diff skills/paper-lantern/SKILL.md",
            "grep title skills/*/SKILL.md",
            "find skills -name SKILL.md",
            "echo SKILL.md",
            "rg SKILL.md notes",
            "cat skills/paper-lantern/notes.md",
            "bash skills/paper-lantern/scripts/run.sh",
            "cat ../scheduled-tasks/paper-lantern/SKILL.md",
            "cat adapters/paper-lantern/SKILL.md",
            "cat skills/paper-lantern/SKILL.md.backup",
            "cat skills/paper-lantern/MY_SKILL.md",
            "python -c \"open('skills/paper-lantern/SKILL.md','w')\"",
            "cat > notes <<'END'\ncat skills/paper-lantern/SKILL.md\nEND",
        ] {
            let acc = run(source, cmd, "A matching line.");
            assert!(
                names(&acc).is_empty() && !acc.skill_detector_incomplete,
                "{source:?} {cmd}"
            );
        }
    }
}

#[test]
fn a_mentioned_path_needs_its_own_top_block_and_body() {
    for source in APPS {
        for cmd in [
            "rg title skills/paper-lantern/SKILL.md",
            "cat skills/paper-lantern/*.md",
            "cd skills/paper-lantern && cat *.md",
            "bash show.sh skills/paper-lantern",
        ] {
            for (output, used) in [
                (TOP, false),
                ("Instructions", false),
                (BODY, true),
                (
                    "---\nname: stone-bridge\ndescription: Assemble\n---\nInstructions",
                    false,
                ),
                (
                    "1→---\n2→name: 'paper-lantern'\n3→description: Fold\n4→---\n5→Start",
                    true,
                ),
                ("---\nname: paper-lantern\ndescription: Fold", false),
            ] {
                let acc = run(source, cmd, output);
                assert_eq!(
                    acc.activity_skills.contains(NAME),
                    used,
                    "{source:?} {cmd} {output}"
                );
                assert!(acc.skill_use.is_empty() && !acc.skill_detector_incomplete);
            }
        }
    }
}

#[test]
fn the_top_block_alone_is_not_a_read() {
    for source in APPS {
        for output in [TOP, &format!("{TOP}==> next <==\n")] {
            assert!(names(&run(source, CAT, output)).is_empty());
        }
    }
}

#[test]
fn variables_loops_and_braces_can_name_multiple_reads() {
    for source in APPS {
        for cmd in [
            "head -8 skills/{paper-lantern,stone-bridge}/SKILL.md",
            "for s in paper-lantern stone-bridge; do sed -n 1,20p skills/$s/SKILL.md; done",
            "for f in skills/paper-lantern/SKILL.md skills/stone-bridge/SKILL.md; do cat $f; done",
            "cat skills/paper-lantern/SKILL.md; tail skills/stone-bridge/SKILL.md",
        ] {
            let acc = run(source, cmd, "Text");
            assert_eq!(names(&acc), [NAME, "stone-bridge"], "{source:?} {cmd}");
            assert!(acc.skill_use.is_empty() && !acc.skill_detector_incomplete);
        }
    }
}

#[test]
fn unnamed_reads_need_a_recognized_block() {
    for source in APPS {
        for cmd in [
            "cat SKILL.md",
            "cat skills/paper-*/SKILL.md",
            "head $UNKNOWN/SKILL.md",
            "find skills/paper-lantern -name SKILL.md -exec cat {} +",
            "find skills -name SKILL.md | xargs cat",
        ] {
            let acc = run(source, cmd, BODY);
            assert_eq!(names(&acc), [NAME], "{source:?} {cmd}");
            assert!(!acc.skill_detector_incomplete);
            assert!(run(source, cmd, "Text").skill_detector_incomplete);
        }
    }
}

#[test]
fn a_script_needs_the_top_block_to_confirm_a_read() {
    for source in APPS {
        for cmd in [
            "python3 -c \"print(open('skills/paper-lantern/SKILL.md').read())\"",
            "python <<'END'\nprint(open('skills/paper-lantern/SKILL.md').read())\nEND",
            "helper skills/paper-lantern/SKILL.md",
            "rg -C 5 title skills/paper-lantern/SKILL.md",
        ] {
            assert!(
                run(source, cmd, BODY).activity_skills.contains(NAME),
                "{cmd}"
            );
            assert!(
                run(source, cmd, "Text").skill_use.unsure.contains(NAME),
                "{cmd}"
            );
        }
    }
}

#[test]
fn empty_and_failed_results_follow_the_read_kind() {
    for source in APPS {
        for (cmd, text, unsure) in [
            (CAT, "", true),
            ("tail skills/paper-lantern/SKILL.md", "", true),
            (CAT, "cd: notes: No such file or directory", false),
            (CAT, "paper-lantern/SKILL.md: No such file", false),
            (CAT, "fatal: path 'x' does not exist in 'HEAD'", false),
            (CAT, "fatal: no such path\nA line.", true),
            (CAT, "<persisted-output>", true),
            (CAT, "[output truncated", true),
        ] {
            let acc = run(source, cmd, text);
            assert!(acc.activity_skills.is_empty());
            assert_eq!(
                acc.skill_use.unsure.contains(NAME),
                unsure,
                "{source:?} {text}"
            );
        }
    }
    // Codex marks a script that failed in the first line.
    let failed = "Script failed\nWall time 1.0 seconds\nOutput:\nScript error:\nstopped";
    for failed in [failed, &format!("\n{failed}")] {
        let acc = run(Codex, CAT, failed);
        assert!(acc.activity_skills.is_empty() && acc.skill_use.is_empty());
    }
    for source in [ClaudeCode, Pi] {
        let mut acc = start(source);
        for cmd in [CAT, "tail skills/paper-lantern/SKILL.md", "cat SKILL.md"] {
            call(&mut acc, "a", cmd);
            result(&mut acc, "a", "Denied", true);
            assert!(names(&acc).is_empty() && !acc.skill_detector_incomplete);
        }
    }
}

#[test]
fn a_cut_can_preserve_the_edges_of_one_command() {
    let lines = "A long line of instructions about folding the paper.\n".repeat(10);
    for source in APPS {
        for (cmd, output, direct) in [
            (
                format!("{CAT}; seq 100"),
                format!("{lines}… tokens truncated …"),
                true,
            ),
            (
                format!("seq 100; {CAT}"),
                format!("… tokens truncated …\n{lines}"),
                true,
            ),
            (
                format!("seq 100; {CAT}; seq 100"),
                format!("{lines}… tokens truncated …\n{lines}"),
                false,
            ),
            (
                format!("{CAT}; seq 100"),
                format!("… tokens truncated …\n{lines}"),
                false,
            ),
            (CAT.into(), format!("{BODY}\n… tokens truncated …"), true),
        ] {
            let acc = run(source, &cmd, &output);
            assert_eq!(
                acc.activity_skills.contains(NAME),
                direct,
                "{source:?} {cmd}"
            );
            assert_eq!(acc.skill_use.unsure.contains(NAME), !direct);
        }
    }
}

#[test]
fn a_printed_transcript_stays_closed() {
    let transcript =
        json!({"type":"response_item","payload":{"type":"function_call_output","output":BODY}})
            .to_string();
    for source in APPS {
        let cmd = "grep skills/paper-lantern/SKILL.md notes";
        for text in [
            json!({"output":transcript}).to_string(),
            transcript.clone(),
            format!("{transcript}\n{transcript}"),
            format!("+{}", BODY.replace('\n', "\n+")),
        ] {
            assert!(names(&run(source, cmd, &text)).is_empty());
        }
    }
}

#[test]
fn a_result_only_settles_its_own_call_and_evidence_only_grows() {
    for source in APPS {
        let mut acc = start(source);
        call(&mut acc, "a", CAT);
        call(&mut acc, "b", "rg title skills/stone-bridge/SKILL.md");
        assert_eq!(names(&acc), [NAME]);
        assert!(acc.skill_use.unsure.is_empty());
        result(&mut acc, "unrelated", BODY, false);
        result(&mut acc, "b", BODY, false);
        assert!(acc.activity_skills.is_empty());
        result(&mut acc, "a", "tokens truncated", false);
        assert!(acc.skill_use.unsure.contains(NAME));
        for text in [BODY, "tokens truncated", "No such file or directory"] {
            call(&mut acc, "read", CAT);
            result(&mut acc, "read", text, false);
            assert!(acc.activity_skills.contains(NAME) && acc.skill_use.is_empty());
        }
    }
}

#[test]
fn the_oldest_waiting_call_gives_way_and_its_skill_stays() {
    for source in APPS {
        // The last two answers prove "not used", but nobody waits for them.
        for (answer, error) in [
            (BODY, false),
            (TOP, false),
            ("No such file or directory", true),
        ] {
            let mut acc = start(source);
            call(&mut acc, "first", CAT);
            for i in 1..33 {
                let read = format!("cat skills/stone-bridge-{i}/SKILL.md");
                call(&mut acc, &format!("call-{i}"), &read);
            }
            assert_eq!(acc.skill_use.open.len(), 32);
            assert!(acc.skill_use.valid());
            for i in 1..33 {
                result(&mut acc, &format!("call-{i}"), "Instructions", false);
            }
            result(&mut acc, "first", answer, error);
            assert!(acc.skill_use.open.is_empty() && !acc.skill_detector_incomplete);
            assert!(acc.skill_use.unsure.iter().eq([NAME]));
            assert_eq!(acc.activity_skills.len(), 32);
            // A later read that shows the skill still counts.
            call(&mut acc, "again", CAT);
            result(&mut acc, "again", BODY, false);
            assert!(acc.skill_use.is_empty() && acc.activity_skills.contains(NAME));
        }
    }
}

#[test]
fn a_search_gives_way_before_a_read_of_the_same_call() {
    let files: Vec<_> = (0..40).map(|i| format!("skills/s{i}/SKILL.md")).collect();
    for source in APPS {
        let mut acc = start(source);
        call(
            &mut acc,
            "a",
            &format!("{CAT}; rg word {}", files.join(" ")),
        );
        assert_eq!(acc.skill_use.unsure.len(), 9);
        result(&mut acc, "a", BODY, false);
        assert!(acc.activity_skills.iter().eq([NAME]));
        assert_eq!(acc.skill_use.unsure.len(), 9);
        assert!(!acc.skill_detector_incomplete);
    }
}

#[test]
fn only_successful_claude_invocations_start_a_skill() {
    let mut acc = start(ClaudeCode);
    for error in [true, false] {
        apply_claude_code_line(
            &json!({"type":"assistant","attributionSkill":"stone-bridge",
            "message":{"role":"assistant","content":[{"type":"tool_use","id":"s","name":"Skill",
            "input":{"skill":"/Lights:Paper-Lantern"}}]}}),
            &mut acc,
        );
        assert!(names(&acc).is_empty());
        result(&mut acc, "s", "Done", error);
    }
    assert_eq!(names(&acc), ["lights:paper-lantern"]);
}

#[test]
fn claude_command_needs_the_following_meta_text() {
    for (next, used) in [
        (
            json!({"type":"user","isMeta":true,"message":{"role":"user","content":"Instructions"}}),
            true,
        ),
        (
            json!({"type":"user","message":{"role":"user","content":"Hello"}}),
            false,
        ),
        (
            json!({"type":"user","isMeta":true,"message":{"role":"user","content":"<local-command-stdout>"}}),
            false,
        ),
        (json!({"type":"system","subtype":"local_command"}), false),
    ] {
        let mut acc = start(ClaudeCode);
        let message = "x".repeat(600);
        apply_claude_code_line(
            &json!({"type":"user","message":{"role":"user","content":format!(
                "<command-message>{message}</command-message><command-name>/paper-lantern</command-name>"
            )}}),
            &mut acc,
        );
        assert!(names(&acc).is_empty());
        apply_claude_code_line(&next, &mut acc);
        assert_eq!(acc.provider_skills.contains(NAME), used);
    }
}

/// Claude Code logs what it sends, so a call comes again after its result.
#[test]
fn a_logged_request_is_no_new_call() {
    let bash = |id: &str, command: &str| json!({"type":"tool_use","id":id,"name":"Bash","input":{"command":command}});
    let calls = json!([
        bash("looked", "head -4 .agents/skills/paper-lantern/SKILL.md"),
        bash("read", "cat .agents/skills/stone-bridge/SKILL.md"),
        {"type":"tool_use","id":"started","name":"Skill","input":{"skill":"river-boat"}},
    ]);
    let results = json!([
        {"type":"tool_result","tool_use_id":"looked","content":TOP},
        {"type":"tool_result","tool_use_id":"read","is_error":true,
            "content":"Exit code 1\ncat: .agents/skills/stone-bridge/SKILL.md: No such file or directory"},
        {"type":"tool_result","tool_use_id":"started","content":"Launching skill: river-boat"},
    ]);
    let mut acc = start(ClaudeCode);
    for (kind, role, content) in [
        ("assistant", "assistant", &calls),
        ("user", "user", &results),
        ("api-request-blob", "assistant", &calls),
        ("api-request-blob", "user", &results),
        ("api-request-blob", "assistant", &calls),
    ] {
        apply_claude_code_line(
            &json!({"type":kind,"message":{"role":role,"content":content}}),
            &mut acc,
        );
    }
    assert!(acc.provider_skills.iter().eq(["river-boat"]));
    assert!(acc.activity_skills.is_empty());
    assert!(acc.skill_use.is_empty() && !acc.skill_detector_incomplete);
}

/// The desktop app marks the command row as meta too, and can add a skill of
/// its own this way.
#[test]
fn a_command_row_that_is_meta_starts_its_skill() {
    let mut acc = start(ClaudeCode);
    for content in [
        json!([{"type":"text","text":"[Image: source: made-up.png]"}]),
        json!("<command-message>paper-lantern</command-message>\n<command-name>paper-lantern</command-name>\n<skill-format>true</skill-format>"),
        json!([{"type":"text","text":"# Paper lantern\n\nFold a square."}]),
    ] {
        assert!(acc.provider_skills.is_empty());
        apply_claude_code_line(
            &json!({"type":"user","isMeta":true,"entrypoint":"claude-desktop","turnCompanion":true,
                "message":{"role":"user","content":content}}),
            &mut acc,
        );
    }
    assert!(acc.provider_skills.iter().eq([NAME]));
    assert!(acc.skill_use.is_empty() && !acc.skill_detector_incomplete);
}

#[test]
fn native_skill_text_starts_a_skill_and_a_list_does_not() {
    for source in APPS {
        let mut acc = start(source);
        for text in [
            "/paper-lantern",
            "Try /paper-lantern",
            "- paper-lantern: skills/paper-lantern/SKILL.md",
        ] {
            match source {
                ClaudeCode => apply_claude_code_line(
                    &json!({"type":"user","message":{"role":"user","content":text}}),
                    &mut acc,
                ),
                Pi => apply_pi_line(
                    &json!({"type":"message","message":{"role":"user","content":text}}),
                    &mut acc,
                ),
                Codex => apply_codex_line(
                    &json!({"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":text}]}}),
                    &mut acc,
                ),
            }
        }
        assert!(names(&acc).is_empty());
        for i in 0..12 {
            let name = format!("paper-lantern-{i:02}");
            match source {
                ClaudeCode => apply_claude_code_line(
                    &json!({"type":"user","isMeta":true,"message":{"role":"user",
                    "content":[{"type":"text","text":format!("Base directory for this skill: skills/{name}\nInstructions")}]}}),
                    &mut acc,
                ),
                Pi => apply_pi_line(
                    &json!({"type":"message","message":{"role":"user",
                    "content":format!("<skill name=\"{name}\" location=\"skills/{name}\">")}}),
                    &mut acc,
                ),
                Codex => apply_codex_line(
                    &json!({"type":"response_item","payload":{"type":"message","role":"user",
                    "content":[{"type":"input_text","text":format!("<skill>\n<name>{name}</name>\n<path>skills/{name}</path>")}]}}),
                    &mut acc,
                ),
            }
        }
        assert_eq!(acc.provider_skills.len(), 12);
        assert_eq!(names(&acc).len(), 12);
    }
}

#[test]
fn joined_members_keep_the_strongest_spelling() {
    let mut a = run(Codex, CAT, "tokens truncated");
    let mut b = run(Codex, "cat skills/Paper-Lantern/SKILL.md", "Text");
    call(&mut b, "later", "cat skills/stone-bridge/SKILL.md");
    a.merge_session_features(&mut b).unwrap();
    assert!(a.skill_use.unsure.contains("stone-bridge"));
    assert_eq!(names(&a), ["Paper-Lantern", "stone-bridge"]);
    a.note_provider_skill(Some("PAPER-LANTERN".into()));
    assert_eq!(names(&a), [NAME, "stone-bridge"]);
}

#[test]
fn one_pipeline_cannot_supply_anothers_missing_folder() {
    for source in APPS {
        let acc = run(
            source,
            "cat skills/stone-bridge/SKILL.md; cat $UNKNOWN/SKILL.md",
            BODY,
        );
        assert_eq!(names(&acc), [NAME, "stone-bridge"]);
        assert!(!acc.skill_detector_incomplete);
        let acc = run(
            source,
            "cat skills/stone-bridge/SKILL.md; cat $UNKNOWN/SKILL.md",
            "Text",
        );
        assert!(acc.skill_detector_incomplete);
    }
}

#[test]
fn a_cut_codex_cell_has_an_edge_only_with_one_command() {
    let mut acc = start(Codex);
    for (input, expected, opened) in [
        ("const dir='skills/paper-lantern'; await tools.exec_command({cmd:`cat ${dir}/SKILL.md`})", vec![NAME], true),
        ("await tools.exec_command({cmd:'cat skills/paper-lantern/SKILL.md'}); await tools.exec_command({cmd:'head skills/stone-bridge/SKILL.md'})", vec![NAME, "stone-bridge"], false),
    ] {
        acc.codex_skill_item(&json!({"type":"custom_tool_call","name":"exec","call_id":"call","input":input}));
        let output = format!("{}tokens truncated", "A long enough line of instructions for a fold.\n".repeat(10));
        acc.codex_skill_item(&json!({"type":"custom_tool_call_output","call_id":"call","output":[
            {"type":"text","text":"Script completed\nOutput:"},
            {"type":"text","text":json!([{"stdout":output}]).to_string()}
        ]}));
        assert_eq!(names(&acc), expected);
        assert_eq!(acc.activity_skills.contains(NAME), opened);
        acc = start(Codex);
    }
}

#[test]
fn native_file_reads_distinguish_offsets_and_searches() {
    for (tool, offset, text, opened, unsure) in [
        ("Read", 1, "", false, true),
        ("Read", 5, "", false, true),
        ("Read", 5, "Start", true, false),
        ("Grep", 1, "Start", false, false),
        ("Grep", 1, BODY, true, false),
    ] {
        let mut acc = start(ClaudeCode);
        let path = "skills/paper-lantern/SKILL.md";
        let input = if tool == "Read" {
            json!({"file_path":path,"offset":offset})
        } else {
            json!({"path":path,"pattern":"."})
        };
        apply_claude_code_line(
            &json!({"type":"assistant","message":{"role":"assistant","content":[
                {"type":"tool_use","name":tool,"id":"a","input":input}
            ]}}),
            &mut acc,
        );
        result(&mut acc, "a", text, false);
        assert_eq!(acc.activity_skills.contains(NAME), opened);
        assert_eq!(acc.skill_use.unsure.contains(NAME), unsure);
    }
}

#[test]
fn attached_files_and_patch_text_are_distinct() {
    let mut acc = start(ClaudeCode);
    apply_claude_code_line(
        &json!({"type":"attachment","attachment":{"type":"file",
        "filename":"/skills/paper-lantern/SKILL.md"}}),
        &mut acc,
    );
    assert_eq!(names(&acc), [NAME]);
    let mut acc = start(Codex);
    acc.codex_skill_item(
        &json!({"type":"custom_tool_call","name":"apply_patch","call_id":"edit",
        "input":"*** Update File: skills/paper-lantern/SKILL.md"}),
    );
    result(&mut acc, "edit", BODY, false);
    assert!(names(&acc).is_empty());
}

/// Every command form, each with the same results, and the evidence it gives:
/// a name was used, `?name` may have been, `?` alone is a read without a name.
#[test]
fn recorded_commands_give_their_recorded_evidence() {
    let file: Value = serde_json::from_str(include_str!("commands.json")).unwrap();
    let mut wrong = Vec::new();
    for case in file["cases"].as_array().unwrap() {
        let command = case["command"].as_str().unwrap();
        for (kind, text) in file["results"].as_object().unwrap() {
            for source in APPS {
                // Codex does not mark a failed command.
                let failed = kind == "missing" && source != Codex;
                let want = &case[kind];
                let mut acc = start(source);
                call(&mut acc, "a", command);
                let text = text.as_str().unwrap();
                let text = match source {
                    ClaudeCode if failed => format!("Exit code 1\n{text}"),
                    Pi if failed => format!("{text}\nCommand exited with code 1"),
                    _ => text.to_owned(),
                };
                result(&mut acc, "a", &text, failed);
                // A command never starts a skill.
                assert!(acc.provider_skills.is_empty(), "{command}");
                let sent = names(&acc);
                let pending = acc.skill_use.unsure.iter();
                let mut kept: Vec<_> = acc.activity_skills.iter().chain(pending).collect();
                kept.sort();
                assert_eq!(sent.iter().collect::<Vec<_>>(), kept, "{command}");
                let used = acc.activity_skills.iter();
                let mut got: Vec<String> = used.map(|name| name.to_lowercase()).collect();
                got.sort();
                got.dedup();
                let unsure = acc.skill_use.unsure.iter();
                got.extend(unsure.map(|name| format!("?{}", name.to_lowercase())));
                got.extend(acc.skill_detector_incomplete.then(|| "?".to_owned()));
                if got.join(" ") != *want {
                    wrong.push(format!(
                        "{source:?} {kind}: {got:?} not {want} for {command}"
                    ));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The line the app writes when a person names a skill of a plugin.
#[test]
fn a_skill_a_person_names_in_codex_is_started() {
    let mut acc = start(Codex);
    apply_codex_line(
        &json!({"timestamp":"2026-10-20T10:00:00Z","type":"response_item","payload":{
            "type":"message","id":"msg_1","role":"user","content":[{"type":"input_text",
                "text":"<skill>\n<name>craft:paper-lantern</name>\n<path>/home/me/plugins/craft/skills/paper-lantern/SKILL.md</path>\n---\nname: paper-lantern\n---\nStart.\n</skill>"}],
            "internal_chat_message_metadata_passthrough":{"turn_id":"turn-1",
                "content_item_kinds":["skills.selected_skill_instructions"]}}}),
        &mut acc,
    );
    assert!(acc.provider_skills.contains("craft:paper-lantern"));
    assert_eq!(names(&acc), ["craft:paper-lantern"]);
}

/// Names the upload cannot carry: the session then cannot say "not used".
#[test]
fn a_started_skill_with_other_letters_or_a_space_is_never_called_unused() {
    for (name, kept, sent) in [
        ("paper-lantern", true, true),
        ("לוח-זמן", true, false),
        ("café-notes", true, false),
        ("my notes", false, false),
    ] {
        for source in APPS {
            let mut acc = start(source);
            match source {
                ClaudeCode => {
                    apply_claude_code_line(
                        &json!({"type":"assistant","message":{"role":"assistant","content":[
                            {"type":"tool_use","name":"Skill","id":"a","input":{"skill":name}}
                        ]}}),
                        &mut acc,
                    );
                    result(&mut acc, "a", "Launching skill", false);
                }
                Codex => apply_codex_line(
                    &json!({"type":"response_item","payload":{"type":"message","role":"user","content":[
                        {"type":"input_text","text":format!("<skill>\n<name>{name}</name>\n<path>/x/SKILL.md</path>\nGo.")}
                    ]}}),
                    &mut acc,
                ),
                Pi => apply_pi_line(
                    &json!({"type":"message","message":{"role":"user","content":[
                        {"type":"text","text":format!("<skill name=\"{name}\" location=\"/x/SKILL.md\">\nGo.")}
                    ]}}),
                    &mut acc,
                ),
            }
            assert_eq!(
                acc.provider_skills.contains(name),
                kept,
                "{source:?} {name}"
            );
            assert_eq!(names(&acc).len(), usize::from(sent), "{source:?} {name}");
            if source != Pi {
                let summary = acc.activity_summary().unwrap();
                let version = summary.capability_collection_version.unwrap();
                assert_eq!(version.ends_with(":v2"), sent, "{source:?} {name}");
            }
        }
    }
}

/// One Codex cell: its command, then each result. All but the last still run.
fn cell(command: &str, results: &[&str]) -> SnapshotAccumulator {
    let mut acc = start(Codex);
    call(&mut acc, "call-0", command);
    for (i, text) in results.iter().enumerate() {
        let state = if i + 1 < results.len() {
            "running with cell ID g1:41"
        } else {
            "completed"
        };
        acc.codex_skill_item(
            &json!({"type":"function_call_output","call_id":format!("call-{i}"),"output":[
                {"type":"input_text","text":format!("Script {state}\nWall time 1.0 seconds\nOutput:\n")},
                {"type":"input_text","text":text}
            ]}),
        );
        acc.codex_skill_item(
            &json!({"type":"function_call","name":"wait","call_id":format!("call-{}", i + 1),
            "arguments":json!({"cell_id":"g1:41"}).to_string()}),
        );
    }
    acc
}

#[test]
fn a_cell_keeps_what_its_earlier_results_showed() {
    let tail = "tail -5 skills/paper-lantern/SKILL.md";
    for (command, results, opened, unsure, incomplete) in [
        (tail, vec!["Fold a square.", ""], true, false, false),
        (CAT, vec!["Fold a square.", "", ""], true, false, false),
        (CAT, vec!["", BODY], true, false, false),
        (CAT, vec!["", ""], false, true, false),
        (CAT, vec![TOP, ""], false, false, false),
        (CAT, vec![TOP, "Another line."], false, true, false),
        (CAT, vec![TOP, "Another line.", ""], false, true, false),
        ("cat SKILL.md", vec![BODY, ""], true, false, false),
        ("cat SKILL.md", vec!["A line.", ""], false, false, true),
        ("cat SKILL.md", vec![TOP, ""], false, false, false),
        // A result without text proves nothing.
        (CAT, vec![TOP, r#"{"example":1}"#], false, true, false),
        (
            CAT,
            vec![TOP, "Script completed successfully.\n"],
            false,
            true,
            false,
        ),
        // The text can go on after the block, in the next result.
        (
            "cat SKILL.md",
            vec![TOP, "Fold a square.", ""],
            false,
            false,
            true,
        ),
        (
            "cat skills/paper-lantern/*.md",
            vec![TOP, "Fold."],
            false,
            true,
            false,
        ),
    ] {
        let acc = cell(command, &results);
        let case = format!("{command} {results:?}");
        assert_eq!(acc.activity_skills.contains(NAME), opened, "{case}");
        assert_eq!(acc.skill_use.unsure.contains(NAME), unsure, "{case}");
        assert_eq!(acc.skill_detector_incomplete, incomplete, "{case}");
        assert!(acc.skill_use.open.is_empty(), "{case}");
    }
}

#[test]
fn a_wait_that_is_too_long_marks_the_list() {
    let mut acc = start(Codex);
    let input = format!("{}{}", json!({"cell_id":"g1:41"}), " ".repeat(1 << 20));
    acc.codex_skill_item(
        &json!({"type":"function_call","name":"wait","call_id":"a","arguments":input}),
    );
    assert!(acc.skill_detector_incomplete);
}

#[test]
fn only_the_first_line_of_a_result_names_a_running_cell() {
    let acc = cell(CAT, &["Running cell private-project\nFold a square."]);
    assert!(acc.activity_skills.contains(NAME) && acc.skill_use.is_empty());
}

#[test]
fn the_names_sent_are_sorted_as_the_server_hashes_them() {
    let mut acc = start(ClaudeCode);
    acc.note_provider_skill(Some("stone-bridge".into()));
    call(&mut acc, "a", CAT);
    result(&mut acc, "a", "Fold a square.", false);
    call(&mut acc, "b", "cat skills/Blue-Kite/SKILL.md");
    assert_eq!(names(&acc), ["Blue-Kite", NAME, "stone-bridge"]);
}

#[test]
fn a_quoted_name_is_kept_without_its_spaces() {
    for source in APPS {
        let text = "---\nname: \" paper-lantern \"\ndescription: Fold\n---\nStart.\n";
        let acc = run(source, "cat SKILL.md", text);
        assert_eq!(names(&acc), [NAME]);
        assert!(!acc.skill_detector_incomplete);
    }
}

#[test]
fn a_failed_command_is_no_read_and_text_about_files_is_no_failure() {
    let denied = "cat: skills/paper-lantern/SKILL.md: Permission denied\n";
    let python = "python3 -c \"print(open('skills/paper-lantern/SKILL.md').read())\"";
    let failed = |output: &str| json!({"exit_code":1,"output":output}).to_string();
    let middle = "sed -n '10,12p' skills/paper-lantern/SKILL.md";
    for (source, command, text, error, opened, unsure) in [
        (Codex, CAT, failed(denied), false, false, false),
        (Codex, CAT, failed(""), false, false, false),
        (Codex, CAT, failed("A line."), false, false, true),
        (
            ClaudeCode,
            python,
            "Permission denied".into(),
            true,
            false,
            false,
        ),
        (Pi, python, "Permission denied".into(), true, false, false),
        (ClaudeCode, middle, "x".repeat(900), true, false, false),
        (
            ClaudeCode,
            middle,
            format!("Exit code 1\n{}", "x".repeat(900)),
            true,
            true,
            false,
        ),
        (
            ClaudeCode,
            CAT,
            format!("Exit code 1\n{denied}"),
            true,
            false,
            false,
        ),
        (
            Pi,
            CAT,
            format!("{denied}\nCommand exited with code 1"),
            true,
            false,
            false,
        ),
        (
            ClaudeCode,
            middle,
            "If the file does not exist, create it.".into(),
            false,
            true,
            false,
        ),
        (
            Codex,
            middle,
            "If the file does not exist, create it.".into(),
            false,
            true,
            false,
        ),
    ] {
        let mut acc = start(source);
        call(&mut acc, "a", command);
        result(&mut acc, "a", &text, error);
        let case = format!("{source:?} {command} {}", &text[..text.len().min(60)]);
        assert_eq!(acc.activity_skills.contains(NAME), opened, "{case}");
        assert_eq!(acc.skill_use.unsure.contains(NAME), unsure, "{case}");
        assert!(!acc.skill_detector_incomplete, "{case}");
    }
}

#[test]
fn only_what_a_result_shows_of_a_skill_counts() {
    let listed = |range: std::ops::Range<usize>| {
        let names: Vec<_> = range.map(|i| format!("a{i:02}")).collect();
        names.join(",")
    };
    let denied = "cat: skills/paper-lantern/SKILL.md: Permission denied\n";
    const DEMO_TOP: &str = "---\nname: stone-bridge\ndescription: Demo\n---\n";
    let demo = "\n---\nname: stone-bridge\ndescription: Demo\n---\nExample.\n";
    let none: &[&str] = &[];
    for (command, text, opened, incomplete) in [
        // Nothing but failures, however long.
        (
            format!("cat{}", " skills/paper-lantern/SKILL.md".repeat(32)),
            format!("Exit code 1\n{}", denied.repeat(32)),
            none,
            false,
        ),
        (
            "sed -n '10p' skills/paper-lantern/SKILL.md".into(),
            "File does not exist? Create it.".into(),
            &[NAME],
            false,
        ),
        // The definition of a scheduled task is no skill. Its text can stand
        // next to one, and then the list does not tell which was read.
        (
            "cat .claude/scheduled-tasks/stone-bridge/SKILL.md".into(),
            demo.into(),
            none,
            false,
        ),
        (
            "cat skills/*/SKILL.md .claude/scheduled-tasks/stone-bridge/SKILL.md".into(),
            format!("{BODY}{demo}"),
            none,
            true,
        ),
        (
            format!("{CAT} packages/app/paper-lantern/SKILL.md"),
            BODY.into(),
            &[NAME],
            true,
        ),
        // Names and descriptions, and nothing else.
        (
            "head -4 skills/{paper-lantern,stone-bridge}/SKILL.md".into(),
            format!("==> skills/paper-lantern/SKILL.md <==\n{TOP}\n==> skills/stone-bridge/SKILL.md <==\n{DEMO_TOP}"),
            none,
            false,
        ),
        (
            "D=.claude/scheduled-tasks/demo/skills/paper-lantern; cat \"$D/SKILL.md\"".into(),
            "Fold a square.".into(),
            none,
            false,
        ),
        (
            "rg --files -g '*SKILL.md' | xargs cat".into(),
            BODY.into(),
            &[NAME],
            false,
        ),
        // A rule in the text ends nothing, whatever follows it.
        (
            CAT.into(),
            format!("{TOP}\n---\nnote: Fold a square.\n"),
            &[NAME],
            false,
        ),
        // Files that are no skills take no place from one.
        (
            format!(
                "cat packages/app/{{{}}}/SKILL.md skills/paper-lantern/SKILL.md",
                listed(0..64)
            ),
            BODY.into(),
            &[NAME],
            false,
        ),
        // A call and a result that are too long to look at.
        (
            format!("{CAT} {}", " ".repeat(1 << 20)),
            BODY.into(),
            none,
            true,
        ),
        // More words than the lexer reads.
        (
            format!("{}; {CAT}", "x ".repeat(9000)),
            BODY.into(),
            none,
            true,
        ),
        // A quote can belong to the name, which then is unknown.
        (
            "cat \"/srv/skills/it's/SKILL.md\"".into(),
            "Fold a square.".into(),
            none,
            true,
        ),
    ] {
        for source in APPS {
            let acc = run(source, &command, &text);
            let case = format!("{source:?} {command}");
            assert_eq!(names(&acc), opened, "{case}");
            assert!(acc.skill_use.is_empty(), "{case}");
            assert_eq!(acc.skill_detector_incomplete, incomplete, "{case}");
        }
    }
}

/// The saved page takes back every name that waits.
#[test]
fn a_space_that_is_no_space_cannot_spoil_the_saved_page() {
    for source in APPS {
        let mut acc = start(source);
        call(&mut acc, "a", "ls 'skills/paper-lantern\u{a0}'");
        assert_eq!(acc.skill_use.open[0].name.as_deref(), Some(NAME));
        assert!(acc.skill_use.valid());
    }
}

/// "Not used" needs a proof. What only looks like a mark, a failure or a part
/// of the block is text.
#[test]
fn a_skill_is_only_called_unused_with_a_proof() {
    type Names = &'static [&'static str];
    let used: (Names, Names) = (&[NAME], &[]);
    let unsure: (Names, Names) = (&[], &[NAME]);
    let both: (Names, Names) = (&[], &[NAME, "stone-bridge"]);
    let none: (Names, Names) = (&[], &[]);
    let two: (Names, Names) = (&[NAME, "stone-bridge"], &[]);
    let second: (Names, Names) = (&["stone-bridge"], &[NAME]);
    let open_top = TOP.strip_suffix("---\n").unwrap();
    let more: String = (0..64)
        .map(|i| format!("\n{}", BODY.replace(NAME, &format!("s{i}"))))
        .collect();
    let long = "x".repeat(31) + "\n";
    for (command, output, (names, inferred), incomplete) in [
        (
            CAT,
            format!("{TOP}[Read the steps](steps.md)\n"),
            used,
            false,
        ),
        (CAT, format!("{TOP}Chunk the input.\n"), used, false),
        (
            CAT,
            "Script error: no input\nCreate it.\n".into(),
            used,
            false,
        ),
        (CAT, "File does not exist. Create it.".into(), used, false),
        (CAT, format!("{TOP}[output truncated]\n"), unsure, false),
        (CAT, format!("Read this first {TOP}"), unsure, false),
        (CAT, format!("{open_top}\nFold now.\n"), unsure, false),
        (
            CAT,
            format!("{}\nfatal: unrelated", "é".repeat(150)),
            unsure,
            false,
        ),
        (
            CAT,
            format!(
                "{}tokens truncated\ncat: skills/paper-lantern/SKILL.md: Permission denied",
                long.repeat(10)
            ),
            unsure,
            false,
        ),
        (
            "cat skills/paper-lantern/SKILL.md skills/stone-bridge/SKILL.md",
            format!("{TOP}cat: skills/stone-bridge/SKILL.md: Permission denied\n"),
            both,
            false,
        ),
        // Text about a cut is text.
        (
            "cat skills/*/SKILL.md",
            format!(
                "{TOP}Say what 'tokens truncated' means.\n{}",
                BODY.replace(NAME, "stone-bridge")
            ),
            two,
            false,
        ),
        // A byte-order mark is no text.
        (
            "cat skills/paper-lantern/SKILL.md skills/stone-bridge/SKILL.md",
            format!("{TOP}\n\u{feff}{}", BODY.replace(NAME, "stone-bridge")),
            second,
            false,
        ),
        // Another file of the name, in other letters.
        (
            "cat skills/*/SKILL.md .claude/scheduled-tasks/café/SKILL.md",
            BODY.into(),
            none,
            true,
        ),
        (
            "cat skills/paper-lantern/SKILL.md packages/app/Paper-Lantern/SKILL.md",
            BODY.into(),
            used,
            true,
        ),
        // More blocks than are looked at.
        (CAT, format!("{BODY}{more}"), used, true),
    ] {
        for source in APPS {
            let acc = run(source, command, &output);
            let case = format!("{source:?} {command} {output:.80}");
            assert!(acc.activity_skills.iter().eq(names), "{case}");
            assert!(acc.skill_use.unsure.iter().eq(inferred), "{case}");
            assert_eq!(acc.skill_detector_incomplete, incomplete, "{case}");
        }
    }
}

#[test]
fn a_result_that_is_too_long_proves_nothing() {
    for source in APPS {
        let long = format!("{TOP}{}", " \n".repeat(1 << 19));
        for (command, unsure) in [(CAT, true), ("cat SKILL.md", false)] {
            let acc = run(source, command, &long);
            assert!(acc.activity_skills.is_empty());
            assert_eq!(acc.skill_use.unsure.contains(NAME), unsure);
            assert!(acc.skill_detector_incomplete);
        }
    }
}

#[test]
fn a_pi_fork_does_not_use_the_skills_of_its_parent() {
    let mut acc = start(Pi);
    apply_pi_line(
        &json!({"type":"session","id":"child","parentSession":"parent.jsonl",
            "timestamp":"2026-10-20T10:00:00Z"}),
        &mut acc,
    );
    for (minute, name) in [("09:59", NAME), ("10:01", "stone-bridge")] {
        apply_pi_line(
            &json!({"type":"message","timestamp":format!("2026-10-20T{minute}:00Z"),
                "message":{"role":"user","content":[{"type":"text",
                "text":format!("<skill name=\"{name}\" location=\"skills/{name}/SKILL.md\">\nFold.")}]}}),
            &mut acc,
        );
    }
    assert_eq!(names(&acc), ["stone-bridge"]);
}

/// A short text whose variables would grow without an end.
#[test]
fn variables_cannot_make_a_command_grow() {
    let doubled = format!("X=x; {} {CAT}", "X=$X$X; ".repeat(64));
    let long = format!(
        "D={}; {}",
        "d".repeat(2000),
        "cat $D/SKILL.md; ".repeat(2000)
    );
    let words = "w ".repeat(900);
    let looped = format!(
        "for s in {words}; do {} done",
        "cat skills/$s/SKILL.md; ".repeat(900)
    );
    for source in APPS {
        let acc = run(source, &doubled, "Fold a square.");
        assert_eq!(names(&acc), [NAME]);
        for command in [&long, &looped] {
            let acc = run(source, command, "Fold a square.");
            assert!(acc.skill_detector_incomplete, "{source:?}");
        }
    }
}

#[test]
fn one_call_or_result_keeps_a_bounded_number_of_names() {
    let many: Vec<_> = (0..500).map(|i| format!("s{i}")).collect();
    let blocks: String = many
        .iter()
        .map(|name| format!("---\nname: {name}\ndescription: x\n---\nGo\n"))
        .collect();
    for source in APPS {
        for command in [
            "cat SKILL.md".to_owned(),
            format!("cat skills/{{{}}}/SKILL.md", many.join(",")),
        ] {
            let acc = run(source, &command, &blocks);
            assert!(acc.activity_skills.len() <= 64 && acc.skill_detector_incomplete);
            assert!(acc.skill_use.valid());
        }
        let mut acc = start(source);
        call(&mut acc, &"i".repeat(2000), CAT);
        assert!(acc.skill_use.open.is_empty() && acc.skill_detector_incomplete);
        acc.skill_use.unsure.insert("n".repeat(129));
        assert!(!acc.skill_use.valid());
    }
}

/// A page that is too large counts as damaged, and the file is read again.
#[test]
fn the_largest_state_fits_its_saved_page() {
    let long = |i: usize| format!("{i:0>128}");
    let mut state = SkillUse {
        unsure: (0..=MAX_ACTIVITY_SKILLS).map(long).collect(),
        open: Vec::new(),
    };
    for i in 0..=MAX_OPEN {
        state.open.push(SkillOpenCall {
            waits_for: if i == 0 { Wait::NextUser } else { Wait::Cell },
            id: "i".repeat(MAX_ID),
            name: Some(long(i)),
            reads: Read::File,
            first: true,
            last: true,
            shown: Shown::Unclear,
        });
    }
    assert!(state.valid());
    let page = Enc::count_write(MAX_PAGE, |e| state.put(e)).unwrap();
    let back = SkillUse::take(&mut Dec::new(&page)).unwrap();
    assert!(back.valid());
    assert_eq!((back.unsure.len(), back.open.len()), (257, 33));
    // The place of the typed command is no place for another call.
    state.open[0].waits_for = Wait::Cell;
    assert!(!state.valid());
}

#[test]
fn a_typed_command_keeps_its_place_when_all_others_are_taken() {
    let mut acc = start(ClaudeCode);
    let files: Vec<_> = (0..40).map(|i| format!("skills/s{i}/SKILL.md")).collect();
    call(&mut acc, "a", &format!("rg word {}", files.join(" ")));
    for line in [
        json!({"type":"user","message":{"role":"user",
            "content":"<command-name>/paper-lantern</command-name>"}}),
        json!({"type":"user","isMeta":true,"message":{"role":"user","content":"Instructions"}}),
    ] {
        apply_claude_code_line(&line, &mut acc);
    }
    assert!(acc.provider_skills.contains(NAME));
}
