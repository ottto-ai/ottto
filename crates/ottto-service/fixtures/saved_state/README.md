# States saved by a release

Each folder here is named for a release and holds context composition
states that the release itself wrote. The test in
`src/context_composition/v2/tests/full_reads/after_update.rs` lays one down
as an update would find it and runs the current code's first pass over it.
The state must load, and the pass must read only what was written after
each file's saved place.

## Layout

`<release>/<case>/<app>/`

| File | What it is |
| --- | --- |
| `read.jsonl` | The transcript the release had read when it saved the state. Made up for this test. |
| `later.jsonl` | The lines written to the transcript after the update. Made up too. |
| `state/` | Every file of the release's state folder at that moment. |

The cases differ in where the saved place lies.

| Case | The saved place |
| --- | --- |
| `in_turn` | Inside a turn. A call is open, its result has not arrived, and the current window has had replies. |
| `window_start` | Right after a compaction. A window has started and its first reply has not arrived. |

## How a state was made

The release's own code read the transcript through the pass-level test
harness of its tag, with counting on, in two passes: first the lines dated
2026-11-02, then the lines dated 2026-11-03. Its state folder was then
copied here. Nothing was written by later code.

To add a state of a later release, check out its tag, have the same harness
read `read.jsonl` in those two passes, and copy its state folder.

## What differs from the release's bytes

- Packed files are kept unpacked, so they can be read and reviewed. A file
  whose name ends in `.unpacked` is packed under the name without that
  ending. A file whose name ends in `.zst.json` is packed under the name
  without `.json`.
- In the transcript's two records, one in the index and one in the scope's
  shard, the things that belong to the place are blank: `path` is empty,
  `dev` and `ino` are 0 and `mtime` is `[0,0]`. The test fills them in for
  the transcript it wrote.
- The scope's manifest names its two files by digest. The digests here are
  those of the release's own packed files. The test replaces them with the
  digests of the files as it packs them.

The clock marks inside a state are the time it was made. The transcripts
name `/usr/share` as their working folder only because the reader keys a
state by a folder that exists.
