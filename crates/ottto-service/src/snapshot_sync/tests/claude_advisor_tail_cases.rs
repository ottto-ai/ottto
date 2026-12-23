//! Emitted-body receipts for Claude advisor iterations: the advisor
//! model's sub-inference priced under its own model on the Tail route.

use super::super::*;

/// The fixture row: the root holds r1 and r2 and is read Full with r1's
/// row (and r2's, priced or not) published; then `advisor_pages`.
fn advisor_fixture(name: &str, priced: bool) {
    if !supported(name) {
        return;
    }
    with_e2(|| {
        let mut c = corpus(name);
        let path = c.root(
            ROOT,
            &(line(ROOT, "r1", AT, 10) + &line(ROOT, "r2", AT, 20)),
        );
        input_clock(&path);
        // r2's row carries a cost only when `priced`; r3 has no row.
        let r2 = if priced {
            api("r2", 20, 300)
        } else {
            unpriced_api("r2", 20)
        };
        c.evidence(&[api("r1", 10, 100), r2], &[]);
        let mut disk = Disk::new(&c);
        let (scanner, prior) = warm_claude(&c, &disk);
        advisor_pages(&c, &mut disk, &path, &scanner, prior, name, priced);
    });
}

#[test]
fn claude_advisor_iterations() {
    advisor_fixture(ADVISOR_PRICED, true);
}

#[test]
fn claude_advisor_unpriced() {
    advisor_fixture(ADVISOR_UNPRICED, false);
}

/// `claude_advisor_iterations` / `claude_advisor_unpriced`: r1 and r2 are
/// read Full; the Tail then reads r3, whose response carries an advisor
/// iteration, and a repeat of r2 that adds its advisor iteration late. r2's
/// telemetry row is priced in the first fixture only.
const ADVISOR_PRICED: &str = "claude_advisor_iterations";
const ADVISOR_UNPRICED: &str = "claude_advisor_unpriced";
const ADVISOR_MODEL: &str = "claude-opus-4-8";

/// A response line as Claude Code writes it with the advisor tool: the top
/// level and the one `message` iteration state the executor's own call; the
/// `advisor_message` iteration states the advisor model's sub-inference,
/// which the top level never includes (Anthropic's documented shape).
fn advisor_line(request: &str, tokens: u64, advisor: [u64; 2]) -> String {
    let mut value: Value = serde_json::from_str(line(ROOT, request, AT, tokens).trim()).unwrap();
    let executor = json!({"input_tokens":tokens,"output_tokens":tokens,
        "cache_read_input_tokens":3,"cache_creation_input_tokens":7,
        "cache_creation":{"ephemeral_5m_input_tokens":5,"ephemeral_1h_input_tokens":2},
        "type":"message"});
    let [input, output] = advisor;
    let advised = json!({"type":"advisor_message","model":ADVISOR_MODEL,
        "input_tokens":input,"output_tokens":output,
        "cache_read_input_tokens":0,"cache_creation_input_tokens":0});
    value["message"]["usage"]["iterations"] = json!([executor, advised]);
    value.to_string() + "\n"
}

/// The advisor rows' two steps, each across a RAM Tail, a cold Full and a
/// new owner: the Tail growth that reveals the advisor parts (r3, then r2's
/// late part), ACKed and committed; a quiet new owner reads nothing; then r4,
/// which a new owner Tails from the committed split book.
fn advisor_pages(
    c: &Corpus,
    disk: &mut Disk,
    path: &Path,
    scanner: &E2ScanFixture,
    prior: ScanIndex,
    name: &str,
    priced: bool,
) {
    let mut priors = [prior.clone(), prior.clone(), prior];
    let mut bodies = Vec::new();
    for step in 0..2 {
        if step == 0 {
            append(
                path,
                &(advisor_line("r3", 30, [823, 1_612]) + &advisor_line("r2", 20, [100, 200])),
            );
        } else {
            let quiet_owner = disk.owner(SnapshotSource::ClaudeCode);
            let quiet = c.raw(&quiet_owner, priors[2].clone(), 100, true, &[]);
            assert_eq!(
                quiet.modes.0 + quiet.modes.1,
                0,
                "a quiet new owner reads no transcript bytes"
            );
            append(path, &line(ROOT, "r4", AT, 40));
        }
        input_clock(path);
        let restart = disk.owner(SnapshotSource::ClaudeCode);
        let mut pages = claude_pages(c, scanner, &restart, priors, (0, 1, 0));
        finish_claude_pages(c, &mut pages);
        let body = compare_claude_uploads(&pages);
        assert_advisor_rows(&body.items, priced, step == 1);
        bodies.push(body);
        let [_, _, mut disk_page] = pages;
        accept_page(&mut disk_page);
        let next = disk.commit(
            &disk_page.cache,
            SnapshotSource::ClaudeCode,
            &mut disk_page.index,
        );
        priors = [next.clone(), next.clone(), next];
    }
    receipt(name, &bodies);
}

fn unpriced_api(request: &str, tokens: u64) -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    let mut row = api(request, tokens, 0);
    row.cost_usd_micros = None;
    row.fingerprint = String::new();
    row.fingerprint = format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&row).unwrap())
    );
    row
}

/// [money] Each advisor part is priced under the advisor model with no
/// request of its own, except inside a request whose app-reported cost
/// already covers it; every token counts exactly once.
fn assert_advisor_rows(items: &[SnapshotItem], priced: bool, with_r4: bool) {
    assert_eq!(items.len(), 1);
    let item = &items[0];
    let sum = |advisor: bool| {
        item.model_usage
            .iter()
            .filter(|row| (row.model == ADVISOR_MODEL) == advisor)
            .fold([0u64; 3], |[requests, input, output], row| {
                [
                    requests + row.request_count,
                    input + row.input_tokens,
                    output + row.output_tokens,
                ]
            })
    };
    // r3's advisor part always; r2's only when its row has no cost.
    let advisor = if priced {
        [0, 823, 1_612]
    } else {
        [0, 923, 1_812]
    };
    assert_eq!(sum(true), advisor);
    let executor = sum(false);
    // Requests r1..r3 (10, 20, 30 each way) plus both advisor parts; r4 adds
    // 40 each way.
    let (requests, r4) = if with_r4 { (4, 40) } else { (3, 0) };
    assert_eq!(executor[0], requests);
    assert_eq!(
        [item.request_count, item.input_tokens, item.output_tokens],
        [requests, 983 + r4, 1_872 + r4]
    );
    assert_eq!(executor[1] + advisor[1], item.input_tokens);
    assert_eq!(executor[2] + advisor[2], item.output_tokens);
}
