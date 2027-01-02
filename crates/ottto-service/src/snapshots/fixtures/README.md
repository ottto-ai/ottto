# Test fixtures

- `claude_released_copy_prefix.json` contains released (pre-dedupe) Claude copy-prefix bodies,
  accepted-share ledgers and the raised-cap held scan-index state. A throwaway test printed
  them once at main commit `f38649b7e`, the last main revision with the copy-prefix switch OFF
  path. The fixture replaces the corpus root with `<BASE>`. Keys name the consuming fixture in
  `snapshot_sync/claude_money_e2_pipeline_tests.rs`.
- `skill_names_emitted.json` contains the request bodies the service writes for made-up sessions
  with odd skill names. `tests/skill_names_tests.rs` makes them again and compares; on a change it
  prints the new file (gzip, base64) on Linux CI. The server's tests validate a copy of this file
  with the real receiver, so change both together.
