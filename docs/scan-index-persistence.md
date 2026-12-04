# Scan index persistence

## State-v2 store

State-v2 is the scan-index store for Claude, Codex and Pi. A bound route with
no published store initializes an empty graph at generation zero. The daemon
uses a bounded sniff to identify fence claims at the index path. It replaces
a non-fence root at publication without decoding, hashing or copying the old
graph, and leaves legacy siblings in place. A publication that sees an old
root, shard directory or baseline emits one counts-only `old_state_ignored`
observation. A final database without a valid fence holds as
`state_v2_fence_lost`. Existing stores follow normal custody verification and
hydrate. An unbound path loads as missing, including when a detached file exists.

Its format-1 schema uses four physical tables: control, records, shared_values
and value_chunks. Typed per-kind headers project bounded selection fields;
values preserve presence, spelling and exact accounting evidence. Variable
values use at most 256 parts of 256 KiB each, or inline storage up to 512 bytes.
Unchunked keys and strings have a checked 4 KiB fallback cap.

Whole v1 traversal fields have these per-value logical JSON admission caps,
applied before compression and again during bounded decompression:

| Record kind | Cap |
| --- | --- |
| `scan_state.traversal` | 64 MiB |
| `v1_field.birth_store` | 64 MiB |
| `scan_state.scan_residue_witness` | 16 MiB |
| `scan_state.claude_stale_family_carry` | 16 MiB |

These fields already hold their complete queues and sets in memory in v1.
Measured traversal members reached 2,848,835 bytes; residue and stale-family
carry members reached 24,083 and 1,171 bytes respectively. The bounded exception
allows collection-wide queues to grow without splitting their semantic members.
Stored bytes still use the same optional zstd codec and `value_chunks` (256 KiB
per part); compression cannot bypass the logical cap. Other kind caps are
unchanged. This exception
does not replace the mutable account/usage segmentation policy
(64 KiB target / 1 MiB segment target).

Mutable rows (account and usage families included) commit past their 1 MiB sizing
target up to the 64 MiB physical row limit, and decode under the same bound; the
target only drives `row_cap_alarm`. Values above a row's physical limit refuse
with `state_v2_value_admission`. A failed publication or load holds through the
native error and diagnostics. See the recovery guidance below.

Request-set lookup commitments are nonunique. Reuse requires streamed equality
of the complete evidence tuple, including encoding, payload, full fingerprint,
optional identity revision and count presence. Reference updates preserve the
value bytes; last-reference removal deletes the owner and all parts in the same
transaction. String vocabularies use monotonically allocated, nonreused ordinals;
resolving a string reads directly into the final owned string without loading a
whole dictionary. Semantic caller mapping and reference-closure checks across
owners remain prerequisites for routing this backend.

On an unclean state v2 open, `PRAGMA quick_check(1)` runs to completion without
an interrupt deadline. The former size budget (2 seconds plus 10 ms per allocated
MiB) is a slow-alarm threshold: `quick_check_ms` records duration and
`quick_check_slow_alarm` records whether it was exceeded. A non-ok result still
refuses the store with `state_v2_integrity_requires_explicit_repair`.
SQLite busy waits, maintenance-lock refusals, erasure recovery attempts, WAL-debt
limits and VACUUM work budgets retain their existing bounds and refusal behavior.

### Deferred erasure maintenance

Removing potentially private keys or values marks the first pending generation
and its start time in that same transaction. Later removals preserve the oldest
deadline. `secure_delete` and TRUNCATE alone cannot establish erasure: stale text
may remain in gaps in live pages, and, since the WAL is checkpointed by size
rather than truncated every pass, in WAL frames until the next WAL reset or,
after a removal, the erasure's own TRUNCATE. Completion requires a successful TRUNCATE with
a measured zero-length WAL, then a `VACUUM INTO` copy that holds only live
records, converted to WAL and passing the shared database/connection validation
(identity, generation, schema, writer capability, limits, WAL mode,
`quick_check`). The outer checks (format, parent privacy, the owner lock) are
held from the live open and are not re-run. The old connection closes, its WAL and shared-memory files are
removed, and the copy is renamed over the store between two directory syncs.
A durable metadata-only clear follows. No SQLite connection to the old file
survives the rename.

SOURCE wording: "Deleted private text is not readable through Ottto's store files within 7 days of deletion while the Mac is awake and has enough free disk. If that is not possible, it is erased at the first moment the Mac is awake with enough disk, before normal collection resumes, and the late erasure is counted and alerted."

The default deadline is 7 days; shorter deadlines are allowed. A longer
policy requires SOURCE approval; erasure is never disabled. The deadline is a
policy limit, never a grace period for overdue debt. Idle attempts start at
half the deadline (3.5 days). At five sixths of it (about 5 days 20 hours), a
maintenance pause takes precedence over Ottto's own acquisition work and
locks. The pause reserves the next checkpoint-lock turn before waiting
up to two seconds for an existing Ottto owner; new normal work yields to it.
Own-lock failure remains a failure and an overdue breach. Another process's lock is a counted breach if it prevents
completion within the deadline. Failed attempts retain debt and back off within
the remaining deadline. Successful runs normally wait one deadline before the
next, which yields to the forced maintenance pause and overdue recovery, so a
store with steady deletions rebuilds about every 5 days 20 hours. Between
rebuilds each store's WAL is normally truncated once a day, at the next idle window
after 24 hours of awake time, or after a restart that left a WAL; the upload
history does the same at its next append. It is best effort: a failed
attempt is retried after an hour. Deleted values therefore do not normally wait in old WAL
frames for the next rebuild.

Preparation and every acquisition continuation check maintenance before normal
collection. After sleep or space recovery, overdue erasure (verified TRUNCATE,
copy and publication), run at the recovery boundary before collection resumes, overriding retry and
successful-run cooldowns. Recovery has at most two consecutive bounded attempts;
if they fail, collection continues with debt and the overdue alarm retained,
and retries resume with pacing. An ordinary failed idle attempt does not arm this
recovery boundary. Previously committed data remains committed. A missing or regressed deletion
clock uses the same conservative overdue posture, rather than postponing purge.
Privacy work precedes optional daily reference verification.

Admission requires available space of at least the larger of the main file
length and the logical database size, including pages still in WAL. An
additional 1 GiB is reserved; unknown space refuses the attempt. The WAL length
is not added: the TRUNCATE before the copy proves it empty. The copy has a configurable VM work budget (2 seconds minimum, with 20 ms per MiB plus 2 seconds)
plus the existing bounded busy wait. Failed attempts increase the next work
allowance geometrically, capped at 60 seconds per attempt. This is interruptible
work, not a hard latency guarantee. Failures back off inside the remaining deadline;
overdue retries back off up to five minutes. Debt clears only after success. A
failure before the old connection closes deletes the copy and leaves the store
untouched; a later failure reopens the store by its current name, as a reload
does. The copy does not grow the store's WAL; the 64 MiB WAL alarm is not a cap. System SQLite temporary-file behavior and maintenance cost
still require platform qualification before routing or enabling conversion.

Verified completion covers the current DB/WAL/SHM, the removed migration
backup and any erasure copy an interrupted attempt left (`.vacuum` and its
journal, WAL and shared-memory files; `vacuum_remnant_inventory`), which the
next attempt deletes first. The preserved v1 baseline has separate cleanup and
inventory. A nonempty baseline at least 14 days old raises an escalation alarm
until cleanup clears its bytes. Uninstall deletes the DB/WAL/SHM, v1-readonly and private
remnants under its existing cleanup owner; source removal and forget keep them. Temporary remnants and external restart records have
separate inventory/cleanup owners; a DB VACUUM does not certify their erasure.
APFS snapshots and physical SSD erasure are outside the promise. No application
deletion or money-debt retirement is authorized merely by this storage maintenance.

The retired restart-record directory remains part of source erasure.

## Previous release carry

The `Previous release carry` workflow
(`.github/workflows/previous-release-carry.yml`, script
`scripts/previous_release_carry.py`) checks a release candidate against the
previous release's real source with test probes appended.

- When the release raises the writer capability, the previous release must
  refuse the candidate's progress-row and telemetry-only stores without
  changing a row. The candidate then reads back exactly what it wrote.
- For every release, the candidate commits Tail heads and session facts
  for Claude and for Codex, one store each, and appends to a transcript in
  each. The Codex prelude facts are version 2 sealed starts, the format a
  later build writes. If the previous release can open a store, its scan
  must collect a fresh transcript. Each Tail file is judged by the previous
  release's own session-fact decision. A file it holds, even one that has
  grown, is not read, and only its upload-debt record may change: its
  `tail.revision` rows, their `tail.frag` fragments, and the head's debt
  summary, next revision id and revision membership. The reduction and every
  page stay byte for byte. Rows compare as stored: each `records` row and each
  `value_chunks` row by owner, position, chunk number and bytes, and every
  chunk must belong to an out-of-line row with exactly its numbered chunks. A
  refused store must stay byte for byte. A file it reads on must progress by a Tail read,
  never a Full, may drop only the session-fact page it skips (fact kind 6,
  version 1), and keeps every other session-fact page byte for byte. The
  candidate then resumes the preserved checkpoints and finds every sealed
  Codex start byte for byte.
  Both sources are probed even when one fails, and the job names each
  failing source.

Dispatch it for each release candidate with `target=<candidate sha>` and
`previous=<previous release's source sha>`.

## Load refusal and source health

A native load checks the schema and accepted-ledger versions before normalizing
records. Future versions advise an app update. An older accepted-ledger version
requires support repair and leaves the committed store in place. Missing,
damaged or foreign custody holds the source for repair. A compatible native
load clears the source blocker. Scoped raw holds preserve exact record bytes
and keep their affected files or families out of ordinary emission.

## Upload progress and ACK handoff

Upload progress is read and written only as the store's progress rows (see
below); a route's first load commits empty rows. The old JSON progress ledger
and its `<index>.v2-ack-receipt` companion are never read, renamed or deleted
on load. For **DB-first** crashes, the committed `accepted.ack_handoff` retains
the original exact-body cleanup obligation; a newer body cannot be retired by
an older body's handoff. An upload error creates no acceptance, and an index
save error creates no retirement authority. Delivery is not claimed to be
exactly once.

Fresh native publication is independent of upload progress. A preserved
`v1-readonly` baseline from an earlier writer has a separate cleanup lifecycle.
With a published fence, an open store and a committed save in this process,
maintenance truncates its bytes at a modification age of 14 days and empties
the preserved shard directory. Uninstall deletes those names alongside native
storage, staging remnants, the exact ACK companion and restart records.

The startup sweep truncates ordinary scan-index and upload-progress quarantine
copies to zero bytes when the newest of the filename timestamp, mtime, ctime and
available birth time is at least seven days old. The sweep requires the existing
checkpoint lock, an exited writer, and stable same-user single-link regular files.

Schema revision one uses the forward-only `user_version` runner and checks
`minimum_writer_capability` before writes. Nonempty revision-zero layouts are
refused rather than adopted. There are no destructive migration steps or automatic
backup restoration; newer schema/writer capabilities hold the source. Writer
capability 7 writes Tail head envelope 2, which adds the write generation count;
rolling back below this release holds collection until roll-forward.

Maintenance reports any leftover ACK companion's count/bytes through
`ack_receipt_inventory`; inventory alone grants no recovery or GC authority. Baseline age/escalation gauges refresh after store open,
on authenticated saves and at maintenance/load boundaries.
`baseline_truncated` counts baseline files truncated and bytes cleared from the
baseline and its shards. The startup sweep reports `quarantine_truncated` with
the file and byte counts for quarantine copies.

Each steady save publishes its complete dirty delta in one `BEGIN IMMEDIATE` /
`COMMIT`: progress, census, evidence, ACK retirement, shared references, restart
checkpoints and generation advance together. Restart planning, preflight and
fsynced staging precede BEGIN. The restart owner receives `post_commit` only after
an unambiguous durable COMMIT; Published/Ambiguous outcomes require reopening.

Every graph commit advances the graph generation G. Owner-local upload-progress
commits advance `progress_generation` instead (absent reads as 0): the same
finalizer compares it, stamps the current writer capability and commits, and moves
no graph row, erasure epoch or Tail state, so G and the graph session's stamp stay
valid. A COMMIT error reopens and classifies from the committed CAS row of the same
kind of commit. Progress rows (`progress.cache_state`, `progress.cache_head`,
`progress.identity`, `progress.ledger`) have no private-path extraction, so
replacing or deleting one never owes erasure. The graph's catalogue walk reads one
bounded header page per progress kind it meets and resumes after that kind's last
possible key; the graph baseline never names them and the graph hydrate never loads
them. The ledger row sizes against the 64 MiB value bound, as the whole traversal
fields do. A progress refusal that leaves nothing durable keeps the graph session
current; a published or ambiguous COMMIT reloads it.

If restart staging excludes any file, the complete save is discarded and the
committed graph is reloaded. No acceptance, ACK handoff, rebuild-debt retirement
or owned-start census from that attempt is published.
The route retains excluded keys through a 60-second parsing backoff while
independent files can commit. Excluded keys stay in bounded discovery and age
retention; their committed extent, prior restart reference and owed debt remain
unchanged. The existing growth retention metadata keeps them eligible even when
they age outside the ordinary scan window. Backoff expiry permits a normal retry;
only a durably staged replacement or witnessed finish resolves the exclusion.
`v2_resume_stage_excluded` counts retained keys per Claude source pass and
`v2_resume_excluded_growth_bytes` counts additional bytes observed while held.
`v2_resume_stage_excluded_alarm` reports the same key still excluded after three
passes or six hours. These retry clocks are process-local; durable file/ref/debt
custody survives restart. Directory-fsync or store-level failures refuse the whole
transaction and must not be reported by the adapter as a per-file exclusion.

The 5,000-mutation / 32 MiB soft target sizes the next collection page. A save over
target still commits and halves the next page; a collection save under target
grows it by 25 files up to the requested page. Claim-only saves preserve the page
limit and any `state_v2_sqlite_full` hold. Charged work includes old/new values,
chunks, reference updates, metadata, tombstones and restart staging; the
complete valid delta commits at any size. A row over the 64 MiB decode bound
refuses that save as `state_v2_db_unavailable`, reloads and retries next pass;
a Tail-staged (Claude) file is set aside alone. One shared aggregate row
(traversal, birth store, request set) cannot be set aside without dropping its
state, so it still refuses the whole save; uncommitted work replays from
committed checkpoints and unACKed file progress stays owed.
SQLITE_FULL likewise rolls back and holds for retry. No partial publication or deferred-work journal exists; transcripts and
committed checkpoints retain retry custody. Unknown persisted kinds are refused.

WAL above 64 MiB, save payload above 32 MiB and page reduction are alarms, not
transaction caps. WAL/FULL, fullfsync and the 16 MiB journal size limit remain in
effect. Maintenance runs a PASSIVE checkpoint once the WAL reaches 32 MiB, not
on every pass: a save rewrites the same pages each pass, so each database page
is written once per checkpoint instead of once per pass. A TRUNCATE runs between
passes only while an incomplete checkpoint left debt or erasure is overdue, and
before every erasure copy. When a fully checkpointed WAL is reset, its first commit shrinks the file
to the journal size limit, so that limit stays below the 32 MiB threshold. A
reader can prevent the reset, and a single large transaction can exceed the
limit; the 64 MiB WAL size is an alarm, not a cap.
Custody stores and upload history allow read-only SQLite mappings up to 2147418112 bytes per database.
The effective ceiling is read back at open; larger databases continue through ordinary reads.
WAL/FULL, fullfsync, secure_delete and erasure maintenance retain their settings.
A mapped-file I/O fault or external truncation can terminate the service; supervised installs restart and recover through SQLite.
Each save or publication that writes rows reports `row_cap_max`, the largest written
row's logical bytes as a percent of its sizing target with its kind name, and
`row_cap_alarm` at 75% or more, including above 100%, which commits and never
refuses; digest-unchanged rows are not rewritten or seen.

A state-v2 load failure holds collection. A key, kind, control or version
written by a newer build holds as "update Ottto" (downgrade); any other failure
holds with a named state-v2 error and the existing local-data repair status and
alarm. Keep the database, fence, baseline
and upload-progress bytes as found. Do not reset, rewrite or delete them to clear
the hold. Growth-retained files remain discoverable so a compatible build can
catch up by Tail after the hold clears.

If a local-data hold lasts **24 hours**, escalate to **Ottto state recovery support**
with the counts-only diagnostics and named hold reason. Source applications can
age out their original transcript files while collection is held; an extended
hold can therefore lose usage. Prioritize a compatible build and preservation
of source files. A counter alone is not a recovery action.
