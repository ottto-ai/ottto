//! Pass-level consent and upload receipt isolation.
use super::*;

struct Flip {
    hints: usize,
    payloads: Vec<Value>,
    session_days: Vec<Vec<u8>>,
}

impl Uploader for Flip {
    fn window_hint(&mut self) -> Option<window_upload::Hint> {
        self.hints += 1;
        let stamp = if self.hints == 1 { "before" } else { "after" };
        Some(
            serde_json::from_value(json!({
                "destination":"a", "labels":true, "at":1_700_000_000_000_000_000_i64,
                "changed":stamp, "folders":false
            }))
            .unwrap(),
        )
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        self.payloads.push(request.clone());
        Ok(UploadReceipt::default())
    }
    fn post_windows(&mut self, body: &[u8]) -> anyhow::Result<window_upload::Reply> {
        self.session_days.push(body.to_vec());
        anyhow::bail!("not answered")
    }
}

#[test]
fn labels_flip_with_paused_pass_never_sends_name() {
    let env = Env::new("counting-label-change");
    let now = base_now();
    let mut uploader = Flip {
        hints: 0,
        payloads: Vec::new(),
        session_days: Vec::new(),
    };
    let path = env.root.join("p/session.jsonl");
    let mut records = claude_turn(&env.cwd(), now.date(), 1);
    records[1]["message"]["content"][0]["name"] = json!("masked_name");
    write_records(&path, &records);
    window_upload::tests::change_at_commit();
    env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(uploader.hints, 2);
    let scope = env.scope(Source::Claude);
    let cp = &scope.files["session.jsonl"];
    assert_eq!(cp.offset, fs::metadata(path).unwrap().len());
    assert!(cp.parse.counts.is_empty());
    // Composition uploads carry names under their own policy; only session-day
    // bodies are counted under the changed stamp, and none may be sent.
    assert!(uploader.session_days.is_empty());
    assert!(!uploader.payloads.is_empty());
    window_upload::tests::check_paused_post();
    env.cleanup();
}

#[test]
fn receipts_keyed_by_destination_survive_another_accounts_upload() {
    let env = Env::new("counting-acks");
    let now = base_now();
    let source = Source::Claude;
    write_session(&env, source, "a", now.date());
    let mut capture = Capture::default();
    env.run(source, now, Some(&mut capture));
    let scope = env.scope(source);
    let path = upload::ack_path(&env.state, source, &scope.scope_id);
    let mut ack = checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    ack["destination"] = json!("another-account");
    ack["windows"] = json!({"another/1/12":{"revision":3,"answered":true,"invalid_build":null,
        "withheld":true,"folder":null}});
    checkpoint::write_json(&path, &ack).unwrap();
    env.run(source, now + time::Duration::days(1), Some(&mut capture));
    let saved = checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    assert_ne!(saved["destination"], ack["destination"]);
    assert_eq!(saved["windows"], ack["windows"]);
    env.cleanup();
}

#[test]
fn unchanged_partial_tail_never_repeats_replay_probe() {
    let env = Env::new("partial-replay");
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    let mut uploader = Flip {
        hints: 2,
        payloads: Vec::new(),
        session_days: Vec::new(),
    };
    env.run(Source::Claude, now, Some(&mut uploader));
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"{").unwrap();
    for _ in 0..2 {
        let stats = env.run(Source::Claude, now, Some(&mut uploader));
        assert_eq!(stats.files_read, 1);
        assert_eq!(stats.bytes_head, 0);
        assert_eq!(stats.bytes_new, 0);
    }
    file.write_all(b"}\n").unwrap();
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert!(stats.bytes_head > 0);
    assert_eq!(stats.bytes_new, 3);
    env.cleanup();
}
