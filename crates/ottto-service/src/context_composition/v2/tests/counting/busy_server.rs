//! A daily upload the server answers with 503, in a pass that also has
//! session days to send.
use super::*;
use std::io::Read as _;

/// The app's own upload request, answered by a server that is busy.
fn busy_reply(request: &Value) -> anyhow::Result<UploadReceipt> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let (mut request, mut chunk) = (Vec::new(), [0; 4096]);
        let whole = |request: &[u8]| {
            let text = String::from_utf8_lossy(request).to_ascii_lowercase();
            let (head, _) = text.split_once("\r\n\r\n")?;
            let length = head.split("content-length: ").nth(1)?.lines().next()?;
            Some(head.len() + 4 + length.parse::<usize>().unwrap() <= request.len())
        };
        while whole(&request) != Some(true) {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0);
            request.extend_from_slice(&chunk[..read]);
        }
        let reply = r#"{"detail":"busy"}"#;
        write!(stream, "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
        request
    });
    let answer = crate::snapshot_client::SnapshotApiClient::new(format!("http://{address}"))
        .upload_context_composition_body("synthetic-relay", &serde_json::to_vec(request)?);
    // Had the client never connected, this empty connection ends the server.
    drop(std::net::TcpStream::connect(address));
    assert!(server
        .join()
        .unwrap()
        .starts_with(b"POST /api/v1/context-composition/snapshot "));
    let error = answer.expect_err("a busy server accepts nothing");
    assert!(format!("{error:#}").contains("503"), "{error:#}");
    Err(error)
}

#[derive(Default)]
struct Relay {
    flip: Flip,
    busy: bool,
    refused: Vec<Value>,
}

impl Uploader for Relay {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        self.flip.window_hint()
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        if self.busy {
            self.refused.push(request.clone());
            return busy_reply(request);
        }
        self.flip.upload(request)
    }
    fn post_windows(&mut self, body: &[u8], attempts: u32) -> anyhow::Result<window_upload::Reply> {
        self.flip.post_windows(body, attempts)
    }
}

/// The folder's receipts: the daily upload's own part, and the session days.
fn receipts(env: &Env) -> Option<(Value, Value)> {
    let scope = env.scope(Source::Claude);
    let path = upload::ack_path(&env.state, Source::Claude, &scope.scope_id);
    let mut saved = checkpoint::read_json::<Value>(&path).unwrap()?;
    let days = saved.as_object_mut().unwrap().remove("windows");
    Some((saved, days.unwrap_or_default()))
}

/// The daily days stay owed, and the session days of the same pass go out and
/// keep their receipts, with and without an earlier daily receipt.
fn session_days_after_a_busy_daily_upload(earlier: bool) {
    let env = Env::new(&format!("daily-busy-{earlier}"));
    let first = base_now();
    let second = first + time::Duration::days(1);
    let path = env.root.join("p/session.jsonl");
    let mut relay = Relay {
        flip: Flip {
            hints: 4,
            accept: true,
            ..Default::default()
        },
        ..Default::default()
    };
    // The first pass only learns the server's settings: it sends no session
    // days, and a daily upload only when the session is already there.
    if earlier {
        write_records(&path, &claude_turn(&env.cwd(), first.date(), 1));
    }
    let stats = env.run(Source::Claude, first, Some(&mut relay));
    assert_eq!(stats.uploaded, u64::from(earlier));
    assert!(relay.flip.session_days.is_empty());
    let before = earlier.then(|| receipts(&env).unwrap().0);
    let accepted = relay.flip.payloads.len();

    let mut records = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"closed"})];
    records.extend(claude_turn(&env.cwd(), second.date(), 2));
    if earlier {
        append_records(&path, &records);
    } else {
        write_records(&path, &records);
    }
    relay.busy = true;
    let stats = env.run(Source::Claude, second, Some(&mut relay));
    assert_eq!((stats.upload_failed, stats.uploaded), (1, 0));
    assert_eq!(relay.refused.len(), 1);
    assert_eq!(relay.flip.session_days.len(), 1);
    let posted: Value = serde_json::from_slice(&relay.flip.session_days[0]).unwrap();
    let units = posted["units"].as_array().unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!(units[0]["day"], second.date().to_string());
    assert_eq!(units[0]["requests"], 1);
    let (daily, days) = receipts(&env).unwrap();
    match before {
        Some(before) => assert_eq!(daily, before),
        // Saved for the session days only: it stands for no daily upload.
        None => assert_eq!(
            (&daily["destination"], &daily["generation"]),
            (&json!(""), &json!(0))
        ),
    }
    let answered = days.as_object().unwrap();
    assert_eq!(answered.len(), 1);
    let day = second.unix_timestamp() / 86400;
    let key = format!("a/{}/{day}", units[0]["generation"]);
    assert_eq!(answered[&key]["answered"], true);

    // The next pass finds nothing new: it sends the same daily days again,
    // and no session day twice.
    relay.busy = false;
    let next = second + time::Duration::hours(1);
    let stats = env.run(Source::Claude, next, Some(&mut relay));
    assert_eq!(
        (stats.bytes_new, stats.upload_failed, stats.uploaded),
        (0, 0, 1)
    );
    assert_eq!(relay.flip.payloads.len(), accepted + 1);
    let sent = &relay.flip.payloads[accepted];
    for field in ["window_start", "window_end", "daily_aggregates"] {
        assert_eq!(sent[field], relay.refused[0][field], "{field}");
    }
    let rows = sent["daily_aggregates"].as_array().unwrap();
    assert!(!rows.is_empty());
    assert!(rows
        .iter()
        .all(|row| row["date"] == second.date().to_string()));
    assert_eq!(relay.flip.session_days.len(), 1);
    let (daily_after, days_after) = receipts(&env).unwrap();
    assert_ne!(daily_after, daily);
    assert_eq!(days_after, days);
    env.cleanup();
}

#[test]
fn a_busy_daily_upload_leaves_the_session_days_of_the_pass_going() {
    session_days_after_a_busy_daily_upload(true);
}

#[test]
fn a_busy_first_daily_upload_leaves_the_session_days_of_the_pass_going() {
    session_days_after_a_busy_daily_upload(false);
}
