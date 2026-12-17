//! Claude request-one tool evidence across a mid-opening Tail checkpoint.

use super::super::*;

/// The first pass ends with the image before any request or response. Only
/// the retained state or the committed head and facts can supply its proof
/// to the second pass, which starts at the request record.
#[test]
fn claude_mcp_image_session_start() {
    use super::super::super::state_v2_money_tests::{routed, second_account};
    use crate::snapshots::sampled_scan::transition_fixture::{money_oracle, Mode};

    let name = "claude_mcp_image_session_start";
    if !supported(name) {
        return;
    }
    with_e2(|| {
        let mut c = corpus(name);
        let [deferred, instructions, mut shape, system, mut request] = mcp_request_one();
        shape["shape"]["tools"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"mcp__search__run","description":"Search."}));
        let image = json!({"type":"api-request-blob", "hash":"image",
            "message":{"role":"user","content":[{"type":"image"}]}});
        let prefix = [deferred, instructions, shape, system, image]
            .into_iter()
            .map(mcp_record)
            .collect::<String>();
        let path = c.root(ROOT, &prefix);
        input_clock(&path);
        let mut disk = Disk::new(&c);
        let (scanner, prior) = warm_claude(&c, &disk);
        request["tail"] = json!(["mcp-blob", "image"]);
        append(&path, &(mcp_record(request) + &line(ROOT, "r1", AT, 10)));
        c.evidence(
            &[api("r1", 10, 100), api("side", 5, 50)],
            &[trace("side", "")],
        );
        second_account(&c, &path);
        append(&path, &line(ROOT, "gap", AT, 7));
        input_clock(&path);

        save_inputs(&c);
        let (mut pages, disk_hits) = arms(&c, &scanner, &mut disk, &prior);
        assert_eq!(pages[0].modes, (0, 1, 0), "retained Tail");
        assert_eq!(pages[2].modes, (0, 1, 0), "restored Tail");
        assert_eq!(disk_hits, 1, "request 1 continues from the stored prefix");
        finish_claude_pages(&c, &mut pages);
        let body = compare_claude_uploads(&pages);
        let [mut ram, cold, mut disk] = pages
            .each_ref()
            .map(|page| routed(page, SnapshotUploadPolicy::default()));
        ram.mode = Mode::Ram;
        disk.mode = Mode::DiskRestore;
        money_oracle::assert_equivalent(&cold, &ram);
        money_oracle::assert_equivalent(&cold, &disk);

        // The image no longer hides request 1: its split is sent with the count.
        let start = body.items[0].session_start.as_deref().unwrap();
        assert!(start.start_parts_method.is_some());
        assert!(start.start_chars_mcp_schemas.is_some());
        assert!(start.start_chars_tools.is_some());
        assert_eq!(start.start_prompt_media_blocks, Some(1));
        let wire = serde_json::to_value(start).unwrap();
        let rows = wire["start_mcp_servers"].as_array().unwrap();
        let row = |name: &str| rows.iter().find(|row| row["server"] == name).unwrap();
        assert_eq!(row("search")["full_count"], 1);
        assert!(row("search")["full_chars"].as_u64().unwrap() > 0);
        assert_eq!(row("search")["instructions_chars"], 0);
        assert_eq!(row("docs")["full_count"], 1);
        assert_eq!(row("docs")["deferred_count"], 1);
        assert!(row("docs")["instructions_chars"].as_u64().unwrap() > 0);
        receipt(name, &[body]);
    });
}
