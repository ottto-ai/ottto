//! Measurement of content blocks, and the transcript fixtures the reader
//! tests share. Images contribute weight separately from text.

use super::image_size::{ImageRule, Images};
use super::measure::extract_blocks_text_and_images;
use serde_json::{json, Value};

pub(super) const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAMgAAADICAYAAAA=";

#[test]
fn content_block_shapes_preserve_text_order_and_image_semantics() {
    let rule = ImageRule::claude(None);
    let cases = [
        (Value::Null, "", 0),
        (json!("שלום🙂"), "שלום🙂", 0),
        (json!(17), "17", 0),
        (json!(true), "true", 0),
        (json!([]), "", 0),
        (json!({"type":"text","text":"one"}), "one", 0),
        (json!({"type":"text","text":17}), "", 0),
        (json!({"type":"image","data":"ignored"}), "", 1),
        (
            json!(["a", null, 2, {"type":"input_text","text":"b"},
            {"type":"input_image"}, {"type":"output_image"},
            {"type":"output_text","text":"c"}, {"unknown":[1,2]}]),
            "a\nnull\n2\nb\nc\n{\"unknown\": [1, 2]}",
            2,
        ),
    ];
    assert_eq!(
        extract_blocks_text_and_images(None, rule),
        (String::new(), Images::default())
    );
    for (input, text, images) in cases {
        assert_eq!(
            extract_blocks_text_and_images(Some(&input), rule),
            (
                text.into(),
                Images {
                    count: images,
                    tokens: images * 520
                }
            )
        );
    }
}

// -------------------------------------------------------------------------
// Session A: a file read, a shell command and a browser result with an
// image; no compaction.
// -------------------------------------------------------------------------
pub(super) fn sess_a() -> Vec<Value> {
    vec![
        json!({"type":"user","sessionId":"sessA","message":{"role":"user","content":"hi"}}),
        json!({"type":"assistant","sessionId":"sessA","message":{"role":"assistant","content":[
            {"type":"tool_use","id":"r1","name":"Read","input":{"file_path":"/proj/app/main.py"}}]}}),
        json!({"type":"user","sessionId":"sessA","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"r1","content":"ABCDEFGH"}]}}),
        json!({"type":"assistant","sessionId":"sessA","message":{"role":"assistant","content":[
            {"type":"tool_use","id":"b1","name":"Bash","input":{"command":"ls"}}]}}),
        json!({"type":"user","sessionId":"sessA","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"b1","content":"file1\nfile2"}]}}),
        json!({"type":"assistant","sessionId":"sessA","message":{"role":"assistant","model":"claude-opus-5-5","content":[
            {"type":"tool_use","id":"br1","name":"mcp__Claude_Browser__computer","input":{}}]}}),
        json!({"type":"user","sessionId":"sessA","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"br1","content":[
                {"type":"text","text":"shot"},
                {"type":"image","source":{"type":"base64","media_type":"image/png","data":PNG}}]}]}}),
        json!({"type":"assistant","sessionId":"sessA","message":{"role":"assistant","content":[{"type":"text","text":"done"}]}}),
    ]
}

// -------------------------------------------------------------------------
// Session B: an attachment, a memory read, a memory write, then a
// compaction (`summary` record) and a search.
// -------------------------------------------------------------------------
pub(super) fn sess_b() -> Vec<Value> {
    vec![
        json!({"type":"user","sessionId":"sessB","message":{"role":"user","content":"go"}}),
        json!({"type":"attachment","sessionId":"sessB","attachment":{"type":"task_reminder","content":"REMEMBER","itemCount":1}}),
        json!({"type":"assistant","sessionId":"sessB","message":{"role":"assistant","content":[
            {"type":"tool_use","id":"m1","name":"Read","input":{"file_path":"/Users/x/.claude/projects/-p/memory/MEMORY.md"}}]}}),
        json!({"type":"user","sessionId":"sessB","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"m1","content":"MEMDATA!"}]}}),
        json!({"type":"assistant","sessionId":"sessB","message":{"role":"assistant","content":[
            {"type":"tool_use","id":"w1","name":"Write","input":{"file_path":"/x/memory/note.md","content":"WRITTENCONTENT"}}]}}),
        json!({"type":"user","sessionId":"sessB","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"w1","content":"OK"}]}}),
        json!({"type":"summary","sessionId":"sessB","summary":"compacted"}),
        json!({"type":"assistant","sessionId":"sessB","message":{"role":"assistant","content":[
            {"type":"tool_use","id":"g1","name":"Grep","input":{"pattern":"foo"}}]}}),
        json!({"type":"user","sessionId":"sessB","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"g1","content":"match1"}]}}),
        json!({"type":"assistant","sessionId":"sessB","message":{"role":"assistant","content":[{"type":"text","text":"ok"}]}}),
    ]
}

// -------------------------------------------------------------------------
// Session C: two changed-file attachments (one under a memory folder),
// Markdown and HTML reads, and a result whose call is not in the file; no
// compaction.
// -------------------------------------------------------------------------
pub(super) fn sess_c() -> Vec<Value> {
    vec![
        json!({"type":"user","sessionId":"sessC","message":{"role":"user","content":"c"}}),
        json!({"type":"attachment","sessionId":"sessC","attachment":{"type":"edited_text_file","filename":"/x/memory/recall.md","snippet":"MEMSNIP12"}}),
        json!({"type":"attachment","sessionId":"sessC","attachment":{"type":"edited_text_file","filename":"/proj/app/code.py","snippet":"CODESNIP"}}),
        json!({"type":"assistant","sessionId":"sessC","message":{"role":"assistant","content":[
            {"type":"tool_use","id":"d1","name":"Read","input":{"file_path":"/proj/docs/readme.md"}}]}}),
        json!({"type":"user","sessionId":"sessC","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"d1","content":"DOCTEXT!"}]}}),
        json!({"type":"assistant","sessionId":"sessC","message":{"role":"assistant","content":[
            {"type":"tool_use","id":"h1","name":"Read","input":{"file_path":"/proj/efforts.html"}}]}}),
        json!({"type":"user","sessionId":"sessC","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"h1","content":"HTMLDATA"}]}}),
        json!({"type":"user","sessionId":"sessC","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"UNKNOWN","content":"ORPHAN12"}]}}),
        json!({"type":"assistant","sessionId":"sessC","message":{"role":"assistant","content":[{"type":"text","text":"fin"}]}}),
    ]
}

// -------------------------------------------------------------------------
// Codex session: a developer message, a command, a web search, then a
// compaction and another command.
// -------------------------------------------------------------------------
pub(super) fn codex_sess() -> Vec<Value> {
    vec![
        json!({"type":"session_meta","payload":{"id":"codexS"}}),
        json!({"type":"response_item","payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"DEVINSTRUCT"}]}}),
        json!({"type":"response_item","payload":{"type":"function_call","name":"exec","call_id":"c1","arguments":"{}"}}),
        json!({"type":"response_item","payload":{"type":"function_call_output","call_id":"c1","output":"SHELLOUT!"}}),
        json!({"type":"response_item","payload":{"type":"custom_tool_call","name":"web_search","call_id":"c2","input":"q"}}),
        json!({"type":"response_item","payload":{"type":"custom_tool_call_output","call_id":"c2","output":[{"type":"input_text","text":"WEBRESULT"}]}}),
        json!({"type":"response_item","payload":{"type":"context_compacted"}}),
        json!({"type":"response_item","payload":{"type":"function_call","name":"exec","call_id":"c3","arguments":"{}"}}),
        json!({"type":"response_item","payload":{"type":"function_call_output","call_id":"c3","output":"AFTER123"}}),
        json!({"type":"response_item","payload":{"type":"agent_message","content":[{"type":"output_text","text":"final"}]}}),
    ]
}
