//! A head read can stop before the last line of a frame.
use super::*;

#[test]
fn a_short_probe_ends_cleanly_where_a_full_read_rejects_extra_bytes() {
    let dir = crate::test_scratch::private_dir("codex-short-probe");
    let path = dir.join("a.jsonl.zst");
    std::fs::write(&path, zstd::bulk::compress(b"one\ntwo\n", 1).unwrap()).unwrap();
    let open =
        |probe| LineReader::with_buffer(File::open(&path).unwrap(), 0, 4, true, probe).unwrap();
    let mut head = open(true);
    assert!(matches!(
        head.next_event().unwrap(),
        Some(LineEvent::Line(b"one"))
    ));
    assert!(head.reader.fill_buf().unwrap().is_empty());
    let mut body = open(false);
    assert!(body.next_event().unwrap().is_some());
    assert!(body.next_event().is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
