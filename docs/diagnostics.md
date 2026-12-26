# Diagnostics

Diagnostics help support understand local runtime state without exposing raw
local content.

## Local Collection

Collect a redacted diagnostics bundle locally:

```bash
ottto diagnostics collect --json
```

The response includes sectioned runtime, install, account, source, repair,
update, and security facts plus a redaction report.

`versions.app_version` comes only from the Ottto app's own `Info.plist`, and
only when its bundle identifier is the Ottto app's. When the service runs
from inside the app, it is that app's version. When Homebrew or the installer
owns the service, it is the version of the app in `~/Applications` or
`/Applications`, but only if every copy found there reports the same version.
In every other case it is `unknown`. It is never taken from the service or CLI
version, because the app and a Homebrew install can be at different versions.

## Account-bound terminal launch

Session launch blocks travel over authenticated local control. Reasons include
`slot_not_found`, `slot_needs_login`, `slot_not_verified`, `account_mismatch`,
`cli_not_found`, `cli_version_unsupported`, `cloud_provider_route`, `api_key_route`,
`settings_env_override`, `settings_unreadable`, `settings_malformed`,
`config_unsupported`, `forced_login_method`, `forced_org_mismatch`,
`codex_provider_not_openai`, `codex_api_key_login`, `folder_missing`,
`folder_not_directory`, `folder_not_local`, `folder_invalid`, `folder_changed`,
`launcher_dir_unsafe`, `launch_expired`, `launch_already_used`, `launch_unknown`,
`launch_cancelled`, `launch_limit`, `chdir_failed`, and `exec_failed`.
The block can name a typed settings layer, never its values or paths. Launch
status is `pending`, `starting`, `blocked` or `expired`; no successful exec or
running agent is inferred. These features add no path or nickname diagnostics.
See [the local handoff contract](session-launch.md).

## Claude Local Evidence Health

Local collection includes a `claude_local_evidence` section with separate API
and trace counters for available canonical rows, duplicate/conflicting requests,
malformed or unframed rows, oversized lines, unavailable or changed files,
and limited selection/reads. The inspection is on demand: at most four files per
store, 64 directory entries per store, 64 KiB read per file (512 KiB total),
16 KiB per line and 128 physical rows per file. Selection can be partial and is
not a complete census or a retained-history replay. Symlinks and non-files are
refused; no file is rewritten.

These are support facts, not new session totals or account evidence. The section
always reports `complete_capture_authority: false`. Available rows in a capped
file remain incomplete; a partial line or JSON object missing its final newline
is not counted as a validated framed row. Strict upload/account readers retain
their existing refusal behavior. Counts do not detect every zero-byte capture
failure, establish power-loss durability or solve capped-file growth. No request
ids, paths, fingerprints, identity observations, token/cost values or row content
appear in this section. Approved upload uses the existing disclosure and consent.

## Local Resource Measurements

The state-v2 store, the scan-index store of every source it serves, uses stage
`state_v2` in this same local sink. A row's `source` is the source whose prepare
is running on that thread; outside a prepare it is the source of the store route,
collection step or finish then running, and `unknown` when none is; the
source-erasure failure alarm names the source it failed for. Rows written
before this stage name used stage `claude_state_v2` with source `claude_code`
whatever source they came from; their fields are unchanged, so a historical
query reads both stage names. Each source's finish of a state-v2 pass prints the
post-pass plateau row below once, under that source.

Every value belongs to the source that owned the work when it was recorded, and
a row carries only its own source's values, so rows compare across sources.
`latest`, `cpu_per_pass_us`, `save_dirty_rows`, `save_dirty_bytes` and
`rss_bytes` are kept per source for the process lifetime (`unknown` work has its
own); `rss_bytes` is the process RSS read at that source's store stages. The
pass values (`stage_memory`, `retained_heap_bytes`, `decoded_per_pass`,
`tail_per_pass`) belong to the source's pass on its thread: passes of different
sources may interleave there without mixing. The plateau row carries the pass's
totals and `bytes_written_per_pass`; any other full row in a pass carries the
pass's running totals and a null `bytes_written_per_pass`. A pass that ends
without a finish (no work, a failed load, a refused collection step or an
unwind) is dropped whole and prints no plateau row. Rows before this ownership
reported one process-wide record under every source, with the last plateau's
per-pass values on every later full row; the keys are unchanged.

Pass values collect only under a live holder on the thread: an ordinary
prepare's pass (carried by its frame to finish), a continuation page's own pass
on its worker, or one standalone store load. A load inside a held pass joins
it. A standalone load (outside any prepare, collection step or continuation
page) folds its hydrate window, checkpoints, decodes, Tail totals and events
into one full row printed when the load ends, refused or not, with a null
`bytes_written_per_pass` and no `pass_end`. That row's `latest` holds only the
load's own events (`load_span` with `duration_ms` and `generation`, `hold`,
...), never an earlier operation's; the events also update the source's sticky
`latest`. It leaves nothing behind, so a later off-pass event prints at once.
Each load has one `hydrate` window, from its verified route's entry through a
warm attempt and any reopen after it.
Other work outside a holder prints its own row and keeps nothing: decodes there
are not counted. A completed, uncommitted continuation page prints one full row
with `pass_end: "continuation_page"`, its window `continuation_page_end` in
place of `post_pass_plateau`, and its CPU kept out of `cpu_per_pass_us`. A
page is accepted only when it produced no snapshots before EOF; a refused,
failed, unexpected or unwound page omits this row and its pass totals (one-key
`latest` event rows may still print as it runs). Every key of that row:
`pass_end`, `latest`, `cpu_per_pass_us`, `save_dirty_rows`, `save_dirty_bytes`,
`rss_bytes`, `stage_memory` (with `continuation_page_end`),
`retained_heap_bytes`, `decoded_per_pass`, `tail_per_pass`,
`bytes_written_per_pass`. Its stage is `state_v2` and its source the page's
(`codex`). Before this holder, rows from a continuation page or a standalone
load came out as one-key rows or under `unknown`, and their decodes and windows
joined the next row of that source on the thread.

While a pass runs on the scanning thread, each event below (`save_span`,
`hold`, `growth_claim_refused`, ...) prints its own row with only the changed
field, `{"latest": {"<name>": <value>}}`, so every save and hold stays countable.
Tail loads (`tail_load_tx_ms`) and stage reports (`tail_stage`) are the
exception: mid-pass they print no row and only fold into `tail_per_pass`, so
their per-event order inside a pass is not printed; read `tail_per_pass`, not
sums of `latest.tail_*`. The baseline gauges (`baseline_age_s` and
`baseline_14day_escalation_alarm`) also update `latest` without one-key rows
inside a pass. Stage windows, memory checkpoints, retained heap and save-work
samples print nothing mid-pass; the pass-end row (after `post_pass_plateau`)
always carries the full snapshot with every field below, once per pass even
when `latest` is unchanged. A same-name window repeated in one pass shows its
last instance. Outside a pass, events still print the full snapshot at once.
Other samples omit the full snapshot when `latest` equals the last printed
snapshot's `latest`; fresh stage-memory samples always print, preserving
memory, CPU and page-fault measurements regardless of `latest` equality.

| Field | Measurement |
| --- | --- |
| `stage_memory.{prepare,acquire,save,finish,post_pass_plateau}.current.{rss_bytes,phys_footprint_bytes}` | Current process RSS and macOS physical footprint at the named boundary; never lifetime `ru_maxrss`. Prepare and plateau are endpoint observations. Acquire samples the first acquisition step; save and finish also report sampled `peak` memory in the same shape. Older rows also carry a `select` window; selection is now the `select` stage of `source_prepare` (below), for every source. Hydrate has an additional window. Save and hydrate also report `cpu_us` (process CPU, concurrent work included; absent when unavailable) and `wall_us` across the stage. Windowed stages also report `disk_read_bytes` and `disk_written_bytes`: process disk bytes across the stage, macOS only, concurrent work included, absent when unavailable. |
| `retained_heap_bytes.active_graph.{census_hashes,census_occupancy_alarm}` | Claude rows only, from the Claude adapter at pass end: request hashes the census holds, and whether they reach 75% of 2,097,152. An alarm only: nothing is capped. Other sources keep no retained-heap observation. |
| `cpu_per_pass_us.{p50,p95,max}` | Process CPU delta from prepare through finish returning; p50/p95 use the latest 128 samples, max is the observed lifetime maximum. Concurrent daemon work may contribute. |
| `rss_bytes.{steady,peak}` | Current endpoint and sampled process RSS peak around save/hydrate. |
| `decoded_per_pass.{rows,headers,chunks}` | Successful physical value/header/chunk decodes since prepare, including repeated reads for validation or encoding. A failed value may still contribute validated chunks. Reset when the source's pass starts or ends, published at the completed pass boundary. |
| `tail_per_pass.{loads,load_bytes_sum,load_ms_sum,load_ms_max,stage_reports,stage_files_max,stage_bytes_max}` | Completed Tail read transactions since the pass started, their summed decoded reduction-page bytes (excluding heads and revisions), summed and largest wall time in whole milliseconds, and the number of staged-buffer reports with their largest `files` and `bytes`. Reset at each pass end, published at the completed pass boundary. `latest.tail_load_tx_ms` and `latest.tail_stage{files,bytes,peak_bytes}` keep the last values. Outside a pass each load or stage still prints the full snapshot at once. |
| `cache_hit`, `cache_miss` | Optional connection cache-hit/miss counts since the previous maintenance sample (`SQLITE_DBSTATUS_CACHE_HIT` / `CACHE_MISS`, reset after reading); null when unavailable. The first sample covers the connection lifetime so far. The cache target is 8 MiB per connection; these counts measure the read tradeoff. A write transaction prints one maintenance-stats row, after its commit: the write-begin maintenance still does its work but neither prints nor resets these counts, so each printed row counts every hit and miss since the previous printed row. A write that fails before commit prints no maintenance row. |
| `cache_used_bytes` | SQLite `SQLITE_DBSTATUS_CACHE_USED` current connection bytes, refreshed at maintenance boundaries. |
| `bytes_written_per_pass` | Process-attributed physical writes from prepare through finish returning, including other concurrent daemon work. No encoded-size estimate is substituted. |
| `dirty_rows_per_save`, `encoded_bytes_per_save`, `max_value_bytes`, `erasure_pending_marks` | Backend save work and transactional erasure marks; attempts may roll back. |
| `wal_peak_bytes`, `wal_alarm`, `wal_measurement_unavailable` | Measured WAL peak, alarm at 64 MiB, and unavailable measurements. The alarm is not a cap. |
| `latest.wal_checkpoint_log_frames`, `latest.wal_checkpointed_frames` | Last available nonnegative WAL-frame and checkpointed-page counts returned together by SQLite, process-wide across state-v2 stores. The checkpointed count is reported in WAL frames, not distinct database pages. Cached in memory and carried by the existing state-v2 save/finish snapshot; no new row type or query. Changing these counts can make existing out-of-pass diagnostic rows print more often. Absent until a pair is available; failure or SQLite's no-applicable-WAL result leaves the last available pair intact. They do not prove the latest attempt succeeded, and reset on process restart. |
| `latest.old_state_ignored` | One observation when a fresh scan-index publication encounters older index files. Counts only. |
| `commit_latency_us.{p50,p95,recent_samples}` | Latest 128 measured COMMIT calls, excluding encoding, checkpoint and VACUUM. Pre-COMMIT refusals add no latency sample. |
| `db_bytes`, `record_rows`, `file_rows`, `progress_rows` | Logical/main-file size and backend owner counts, with existing size alarms. `record_rows` and its alarm count graph records only; `progress_rows` counts upload-progress rows and has no alarm. |
| `save_span`, `load_span` | Latest v2 save/load duration in milliseconds and generation (null on failed load); saves also report outcome (`committed`, `not_published`, `ambiguous`, `error`) and existing put/delete attempt counts, including rolled-back work. A reconciled published COMMIT error reports `committed`; cached loads also report a span. Byte/read counts are omitted: charged save work is not bytes written, and decode counters may reset during hydration. No paths, keys, ids or values. |
| `hold` | Latest v2 hold, explicitly `"none"` after successful open or a load/save that resolves the hold. A retained save-pressure hold remains visible after hydration. This is current posture, not an occurrence counter. |
| `quick_check_ms`, `quick_check_slow_alarm` | Open-time integrity scan duration in milliseconds and whether it exceeded 2 seconds plus 10 ms per allocated MiB. The scan completes without an interrupt deadline; a slow scan never holds collection. |
| `db_unavailable_cause` | Latest v2 storage-hold cause: `at` = outermost static `state_v2_*` code, `cause` = innermost static code, `io_<ErrorKind>` or `sqlite_<extended code>`. Never messages, paths, keys or values. |
| `baseline_age_s`, `baseline_14day_escalation_alarm` | Age of a `v1-readonly` baseline an earlier release preserved, and its 14-day escalation; refreshed on store open, authenticated save, load and maintenance. |
| `ack_receipt_inventory` | Companion count/bytes/bounded inventory during maintenance; does not certify a recovery set or authorize GC. |

Null means unavailable, never zero. Physical footprint is unavailable outside
macOS or after a failed native read; RSS is not substituted. Shared Arc payloads
are conservatively charged in full to each graph that owns them; heap estimates
are neither allocator-resident bytes nor a whole-process total. Unsupported
Rust/platform layouts or unaccountable fields remain null. The existing 50 ms,
16-slot bounded samplers include stage endpoints; short peaks may be missed.
The plateau is sampled after finish returns and releases its inputs; it is an
immediate observation, not a delayed stability proof.
Hydrate checkpoints (`stage_memory.hydrate_route_entry` through `hydrate_exit`,
including `hydrate_after_misc` between the misc and files kinds) carry
cumulative process `process_cpu_us`, its `cpu_user_us`/`cpu_sys_us` split and
`minor_faults`/`major_faults` from one getrusage read; subtract adjacent
checkpoints for a segment. Shared hydrate code: Claude, Codex and Pi alike.
The retained-history goal is a store heap of at most 56 MiB and a reduction over
90% from the 630 MiB baseline, with finish peak below 164 MiB. Whole-process
steady RSS is a gauge, not that retained-history acceptance criterion.

Checkpoint count arrays are ordered PASSIVE, purge, idle reclaim. The purge slot
counts the TRUNCATE before each erasure copy, plus one failure when an attempt
stops before that TRUNCATE (for example the space refusal). A copy or swap
failure after a complete TRUNCATE counts in `vacuum_failures` and
`erasure_vacuum_failed`, not in that slot. `erasure_vacuum.bytes` adds the
pre-attempt main-file length of each attempt whose copy was published; `runs`
counts durable completions. Commit outcome arrays are ordered committed, not published,
published after error, ambiguous. Backend counters reset with the connection;
process distributions reset with the process. The pending generation, oldest
erasure time and attempt/failure pacing persist in the DB. No paths, keys, raw
values, bindings, database IDs or hash commitments enter these measurements.

SOURCE wording: "Deleted private text is not readable through Ottto's store files within 7 days of deletion while the Mac is awake and has enough free disk. If that is not possible, it is erased at the first moment the Mac is awake with enough disk, before normal collection resumes, and the late erasure is counted and alerted."

The deadline defaults to 7 days, may be shorter, and cannot be longer or
disabled; a longer policy requires SOURCE approval. Ottto's own locks do not
excuse delay: acquisition yields to maintenance by the forced pause at five
sixths of the deadline (about 5 days 20 hours), after idle attempts from half
of it (3.5 days). Between rebuilds, each store's WAL is normally truncated once a day, at the next idle window
after 24 hours of awake time, or after a restart that left a WAL; the upload
history does the same at its next append. It is best effort: a failed
attempt is retried after an hour. Another process's lock that
prevents timely purge is a breach. A due pause reserves the next checkpoint-lock
turn ahead of this process's new normal work and waits up to two seconds for
an existing owner; own-lock refusal remains a failure and an overdue breach.
Overdue recovery and recovery from a failed idle purge run before preparation
continues or acquisition resumes; retry/cadence cooldowns cannot defer them.
Failure keeps debt and pauses collection. Prior committed data remains committed.

Erasure measurements include `erasure_pending_age_s`, `oldest_pending_age_s`,
`erasure_overdue`, `erasure_breaches`, `maintenance_pauses`,
`erasure_resume_refusals`, `erasure_late_completions`, and
`erasure_vacuum.{runs,bytes,seconds}`. Fixed failure reasons appear in
`erasure_vacuum_failed`, including busy, timeout, disk_full, space_or_io,
backup_io, swap_io, own_lock, external_lock, lock_io, engine and truncate. The process events
`erasure_deadline_breach` and `erasure_late_completion_alarm` alert overdue debt
and late success respectively. Attempt/failure/deferred counts, `vacuum_latency_ms`,
`vacuum_wal_peak_bytes`, and free-space available/required/admission gauges describe
maintenance work. A pending age is null when no obligation exists or its clock
is unavailable; `erasure_overdue` distinguishes conservative clock handling.
Debt clears only after a successful TRUNCATE with a measured empty WAL, a
validated `VACUUM INTO` copy renamed over the store, and a durable epoch-matching
metadata clear. See [the store policy](scan-index-persistence.md).

Source health uses `index_retrying` and "local index busy, retrying" for typed
reload, migration and save-pressure holds. These do not increment
repair-required counters or recommend repair. Unsupported formats require an
update. `DbUnavailable` retains `index_shard_unavailable` repair advice for every
cause; explicit integrity repair, lost fences, foreign bindings and reference
drift also retain repair advice. A successful compatible load clears retrying;
a different current refusal replaces the old reason.

There is no rebuild. The retired restart-record directory is removed whole each pass (`tail_legacy_dir`) and never read.

The existing service error log contains content-free JSON lines prefixed
`ottto-service: local_resources`. The macOS app/dev LaunchAgent writes
`~/Library/Logs/Ottto/ottto-service.err.log`; Homebrew writes
`~/Library/Logs/Ottto/ottto-service.error.log`. These records add no remote
telemetry endpoint or CLI command. They contain counts, byte lengths, timing,
process id and a fixed source label; no paths, account/session identifiers,
payloads, credentials or backend response bodies.

Whole-record JSONL parsing has no line-size refusal. A native page's nonzero
`max_line_bytes` and `max_line_buffer_bytes` (line-buffer capacity, not RSS or
an upper bound) go in their own `native_collection_jsonl_lines` record right
after `native_collection_page`; `context_composition_read` carries them inline.
16 MiB is only a release point: a completed record above it frees its line
buffer; byte targets yield between records. The former `lines_over_16_mib`
count and `jsonl_repeat_parse_failure_alarm` are retired; malformed/UTF-8 lines
stay counted by the existing read report.

Records use `schema_version: 2`. Within a version, fields and stage values may
only be added; readers must ignore unknown keys and stages. Removing a field
or line, or changing its meaning, increments the version. Version 2 removes
the `sampled acquisition` text line: full-read reasons now come from
`counts.sampled_acquisition.page_events.full_reasons` in `local_resources` JSON.
Version 1 readers that need reasons must retain their text fallback while
accepting version 1 binaries; there is no version negotiation.

| Stage | Local fields | Meaning |
| --- | --- | --- |
| `startup` | `counts.malloc_large_cache_set`, `counts.malloc_large_cache`, `counts.malloc_space_efficient_set`, `counts.malloc_space_efficient`, `counts.layout_supported` | Once before serving, with `source` set to `unknown` for this process-wide row. Each allocator setting reports presence and numeric value (null if absent or nonnumeric), without verifying allocator support. `layout_supported` is always a boolean. It is `true` when the daemon can use its validated heap size bounds for this build's compiler and target. |
| `shutdown` | none (`counts` is `{}`) | Once when the process receives SIGTERM, after startup diagnostics. Unix only. Records that the stop signal arrived; it does not detect hangs or say who sent it. The process still dies by SIGTERM. A missing row proves nothing: SIGKILL, a crash, a signal before startup or a failed write leave none. |
| `claude_request_identity_over_cap` | `counts.claude_request_identity_over_cap`: `evidence_entries`, `authority_keys`, `parts_per_row`, `parts_per_item`, `rows`, `bytes`, `near_cap`, `identity_over_cap_held`; `counts.claude_request_identity_last_over_cap_item_bytes` | Cumulative, saturating process counters per cap reason, plus the attempted tagged item's last budgeted compact wire byte size, including semantic framing. One attempt can increment several reasons; retries count separately. `near_cap` counts tagged bodies above half the negotiated increased Claude cap, including bodies that fit; it is a warning, never a refusal. Missing/invalid receiver hints preserve the existing six-label output. `identity_over_cap_held` alarms from the first increased-cap body still over a cap after display shedding; its prior ACK remains and usage stays owed until a higher receiver cap or settled-history segments permit sending. Both additive labels are omitted while zero. The last size also includes these warning attempts. Recorded before budget recovery or full-strip fallback. Labels are append-only. No row content or identity is logged or uploaded. |

Claude page counters `claude_sidecar_reparse_files` and
`claude_sidecar_reparse_bytes` report side-file read attempts and actual input
bytes since the previous Claude page. Repeated reads count again; absent keys
mean zero. Nonzero values remain exact, with no separate diagnostic record.
On the same line, `claude_telemetry_held_roots` counts candidate pairs with
at least one member present and no metadata fault. The
`claude_telemetry_read_fault` counter records failures to list the stored
pairs or inspect a pair's metadata.
`claude_telemetry_held_no_transcript_roots` and
`claude_telemetry_held_no_transcript_bytes` count held pairs and member bytes
for sessions without a transcript in the last walk's roster after removing
this pass's deleted index keys.
The sweep uses metadata only. Side-file deletion is paused until exact
delivery can be proven. The sweep runs after a successful selected save
whose upload completed and fully settled, with a complete root walk in the
current process. It checks pairs for removed index keys and includes the
backlog of all stored pairs once per complete walk.

Each completed `native_collection_page` records existing scanned-file and
semantic-no-op counts. `sampled_acquisition` is `null` when unavailable. Its
full/tail/unchanged selection counts describe acquisition decisions, including
repeated or subsequently failed plans; they are not distinct file counts.
`completed_native_bytes` counts completed sampled JSONL read plans.
`completed_guard_bytes` counts the head/boundary sample bytes those plans read.
Other failed reads, joined-file replay, discovery, headers, sidecars and
independent identity reads are excluded. Zero here does not prove
zero filesystem work. Collection timing covers native initialization and steps,
including time parked between steps, and ends before post-policy finalization
and upload. A capped/partial page is still a completed page.

When sampling is present, `page_events` records existing full-read reasons as a
sparse map of closed snake_case keys (`state_missing`, `audit_due`,
`clock_changed`, `scope_changed`, `invalid_checkpoint`, `replaced`, `shrunk`,
`same_size_edit`, `head_changed`, `boundary_changed`, `unsupported_identity`,
`census_verify`). Their sum equals `full_selections`; `audit_due` is retained
for older records and is always zero now. `census_verify` is the queued re-read
of a file whose unverified identity-incomplete census record holds its root
(its outcomes are `census_hold_release_full` below): it reads Full, never from
stored state, so it can verify the record. It also records `priority_full_replays`. A nonzero-only
`same_size_touch_proven` record counts same-size files whose moved mtime an
unchanged write generation count proved a touch, so they continued from stored
state instead of a `same_size_edit` Full. Values remain exact.
Codex session-start token counts write these nonzero-only `codex` records per
pass:
- `codex_start_sealed`: starts sealed, by outcome (`group`, or the
  `start_tokens_unavailable` reason);
- `codex_start_rederived`: Full reads of a start this build sealed before:
  `same`, `differs` (same opening, another outcome), `meter_failed_same_proof`
  (a meter failure on the same opening), `new_generation` (a different
  opening);
- `codex_start_restored_v1_full_rederived`: Full reads of a start an earlier
  build began, `kept` or `removed` (its first-request breakdown);
- `codex_start_fact`: prelude facts staged, `v1` and `v2`;
- `start_token_meter`: meter builds, build microseconds, drops, held
  milliseconds, build failures, count overflows (`count_failed`), panics,
  counts outside a lend, meters lent at a boundary, built meters alive at a
  boundary (`alive_at_boundary`, report-only: the continuation worker may hold
  its own), pieces over the 1 MiB merge bound (`piece_over_bound`), merge
  scratch the allocator refused (`alloc_failed`; the count fails closed, never
  an abort), texts over the 2 MiB whole-text bound (`text_over_bound`; a Codex
  start's own count has none), the longest pre-tokenizer piece a count saw in bytes
  (`longest_piece_bytes`, a refused piece included), and the process's
  `alive_high_water`.

The separate composition worker reports one `context_composition_meter` line
per Codex or Claude Code pass (`source`) in the service error log. For Claude
Code a build is the 1 MiB word memory of its counter, made on the pass's first
count. Sum `builds` by the UTC date of `at` for daily builds. The line includes total native build time in
`build_ms`, `drops`, `build_failed`, `alive_high_water`, `lent_at_boundary`
and `alive_at_boundary`. The peak should be at most one, with both boundary
counts zero. The main process reports its own peak separately.

The same line reports total milliseconds holding built meters (`held_ms`).
It counts overflows (`count_failed`), caught counting panics (`panicked`),
calls without a lend (`out_of_scope`), pieces exceeding the merge limit
(`piece_over_bound`), refused scratch allocations (`alloc_failed`) and texts
over the 2 MiB whole-text bound (`text_over_bound`).
A single failed build can leave multiple items using length for the rest of a read.

A nonzero-only `codex_side_only_reselect_incomplete_census` record counts the
same decisions made while the walk's side-file census is incomplete: the census
flags are part of the binding, so every reached head moves with no real
side-fact change, and read admission (which needs a complete census) then reads
none of them. They are not counted in `codex_side_only_reselect`.
A nonzero-only `codex_side_only_reselect` record counts selection decisions on
physically unchanged Codex rollouts whose stored head binding (created thread,
spawn family, identity conflict) no longer matches the current home side files,
so the certified unchanged shortcut does not apply. A head stores a binding
whenever its rollout path is recognized, even with no side rows, so a state row
or spawn edge that lands after the last read counts here. A nonzero-only
`codex_side_only_first_binding` record counts the same decision for a head that
stored no binding at all, such as one written before bindings were stored; it
repeats on each walk until the file is read again. Both are counted before read
admission, so a counted file can still be skipped, retried or held, and both
count decisions, not distinct files. A held created thread re-read because its
hold memo's side facts moved is not counted. Side-file changes do not wake the
walk gate, so these show up on the next walk, and with the gate off on every
walk.
The sampled acquisition objects are absent when sampling is null.

Additive version 2 Claude counts on the existing page/check-in carrier classify
refused census-member NotFounds by the **existing immediate-parent metadata
probe**: `claude_absence_parent_missing`, `claude_absence_parent_symlink`,
`claude_absence_parent_not_directory`, `claude_absence_parent_metadata_error`.
Missing includes a NotFound parent or no parent component; metadata_error means
any other probe error. The same four suffixes under
`claude_absence_parent_subagent_` count the subset whose path has an exact
`subagents` component. Fields are omitted at zero, saturate on overflow, and
count refusals, not distinct files. CandidateWalk, CandidateForcedIndex and Open
share these totals; there is no site split. Counts follow the existing scoped
page/check-in accumulation, including cooperative steps, and reset with that
scope. A live non-symlink parent still authorizes removal and adds no refusal
count. Codex/Pi, watcher hints and nonmember candidate losses add none. No new
filesystem probe, event stream, path/key/name output or authority decision is
introduced; diagnostics only, no behaviour change.

The `codex_continuation` stage uses the same version 2 `local_resources`
point carrier, with source `codex` and no CPU/RSS measurement. Each admission
record has `continuation_pages_run` (1 when a prepared page enters the scan
step loop, otherwise 0) and a sparse `continuation_held` object whose single
nonzero count is 1. Its closed reason keys are `roster_changed`,
`context_changed`, `policy_changed`, `group_job`, and `other`. Sum these point
counts over the desired window; they are not persisted process totals.

Roster/context/policy holds occur before prepare or transcript reads. Context
wins if both context and policy changed; missing carried evidence, prepare
errors/refusals and step-admission refusals use `other`. Group refusals are
counted at resume or when a group would otherwise mint (exhausted cursor
budget and accelerated), before taking the job. Ordinary ineligible group
pauses add no continuation hold. A stepped page can
later produce an additional hold record; the two counters are not exclusive.
Timer wakes without a ready page and platform/QoS skips are outside these scan
admission counts. No path, session id, digest, error text or transcript content
is included, and the counts grant no authority.

The `codex_continuation_mint` stage uses the same point carrier and source,
with one sparse `continuation_mint` count: `minted`, `inventory_incomplete`,
`groups_completed`, `no_remaining`, or `over_bound`. Each record counts one
mint decision for a paused, accelerated ticket candidate. Completed joins take
precedence over incomplete/missing inventory. With valid evidence, missing
rotation allowance is `no_remaining`; unknown/over-limit retained layout is
`over_bound`; `minted` means inputs were admitted, before ordinary finish,
contention and cadence may still discard the candidate. These counters grant
no authority and do not imply a continuation page ran. No raw ticket means no
mint decision; authority/lifetime refusals remain outside these five outcomes.

The inventory check performs at most one `lstat` per carried rollout path
(up to 32,768), stopping on the first mismatch. It includes the held file. Any changed rollout holds continuation, so active Codex sessions
usually leave it idle. Additions wait for the ordinary census; an EOF park that
cannot fit becomes strict StateBound debt for the ordinary pass to disclose,
keeping the prior body rather than emitting a zero replacement.

A `source_finish` record wraps rotation finish, including its validation,
post-policy finalization and upload work. It exists exactly when finish was
called and returned normally, including an error return. It has no result
field; outcome reporting and transport receipts remain the
existing outcome owners. Prepare failures, prepare returning no frame,
rotation validation failures before finish, panics, aborts and hard kills
produce no finish record.

Each `snapshot_batch_call` records the actual serialized body length and the
encoded/decoded body lengths across attempts passed to HTTP. Gzip refusal adds
both the compressed attempt and its identity fallback. A refusal before send
adds no attempt; serialization failure leaves the body length `null`. These
are **attempted body bytes**, excluding headers, TLS, responses and library-level
transport activity; they do not prove successful delivery or ACK settlement.
Encoding settings, packing and delivery semantics are unchanged. Upload timing
covers serialization, compression, request/response handling and existing local
receipt processing, including failures.
The row also carries macOS `counts.malloc_in_use_bytes_start` at call entry and
`observation.malloc_in_use_bytes` at call exit, using the same allocator-zone
`size_in_use` counter as the pass summary; both are absent when unavailable.
Its footprint window uses the same shared sampler and fields as native pages,
including `observation.stage_peak_footprint_bytes`. This adds one bounded
counter allocation per call, as for a page, and endpoint reads; periodic reads
share the existing 50 ms sampler thread. No separate thread or sample history
is created for a call. Concurrent work contributes to these process-wide values.

`native_collection_page.observation.malloc_in_use_bytes` samples that same
counter at page completion and retains the sample for the pass. Immediately
before `committed_index = index.clone()`, a second checkpoint starts a window
that ends at the first `snapshot_batch_call` entry. One `index_clone_to_upload`
point row reports that entry's `observation.malloc_in_use_bytes` and signed
`observation.malloc_in_use_bytes_delta` (entry minus pre-clone sample). It
includes the clone, subsequent index mutations, collection and request
preparation up to that call; a pass without a batch call emits no such row.
The first call consumes this baseline; later batches retain their own endpoints.

A `state_save_start` point row samples `observation.malloc_in_use_bytes`
immediately before the finished pass's index save (after withdrawing the cached
manifest), including a save that later fails. Its signed
`observation.malloc_in_use_bytes_delta` is save entry minus the last native
page-end sample of the pass. Both point rows have an empty `counts` object,
zero elapsed time and no CPU or footprint window.

These deltas measure net process malloc allocation (allocated minus freed),
including concurrent work and diagnostics. Negative values report net frees;
they are not clamped. They do not measure allocation traffic, reachable layout,
exclusive clone cost or ownership. Shared graph storage may appear in more
than one reachable-layout bound without another allocation. A delta is absent
if either endpoint is unavailable or its difference cannot fit in signed 64-bit
bytes; malloc fields are absent outside macOS. Missing pass/page baselines also
omit the corresponding delta.

The clone checkpoint, page end and save entry each add one allocator-zone
statistics call on macOS; the clone-to-upload endpoint reuses the batch's start
sample. Baselines are inline scalars in the existing three source slots, reset
at prepare; a short existing diagnostic mutex acquisition stores or reads them
at each boundary and consumes the clone baseline at batch entry. Neither delta
needs a heap allocation beyond formatting its point row. No measurement changes
state, upload bodies or settlement.

`shared_process_cpu_delta_us` samples self-process CPU across the observation
window, including concurrent stages; it excludes child processes. It must not
be attributed to one provider. `process_lifetime_max_rss_bytes` is the process's
lifetime memory high-water mark, not a collection/cycle peak or current RSS.
`process_lifetime_max_rss_before_bytes` preserves the start sample when both
samples are available and non-regressing; otherwise it is `null`. A rise
correlates only with a process-wide time window, not allocation ownership.
`disk_read_bytes` and `disk_written_bytes` are the self-process disk byte
deltas (`ri_diskio_bytesread`/`ri_diskio_byteswritten` from `proc_pid_rusage`)
across the same window, on every windowed stage record: `source_prepare`,
`native_collection_page`, `source_finish`, the evidence windows and the
`offpass_*` stages. Like the CPU delta they are process-wide: concurrent stages
overlap, so never sum overlapping windows. Only the off-pass rows' added
`counts.thread_cpu_us` is per thread (below). The disk counters are macOS
only and absent elsewhere, after a failed sample or on a regressing counter.
Summed windows (`evidence_decode`, `evidence_cross_root`) and point records
omit them.
Energy and wakeup measurements use the same process sample as disk bytes:
`energy_nj`, `penergy_nj`, `interrupt_wkups`, and `pkg_idle_wkups`.
They are macOS-only deltas from `RUSAGE_INFO_V6`, omitted when unavailable
or regressing. Older kernels fall back to v2 disk counters. Off-pass
aggregates sum these deltas. Inner evidence steps and upload-call rows omit
them; their outer windows measure the work. State-v2 stage windows carry
the same four counters beside disk bytes. All measurements are process-wide:
never sum overlapping stage or source windows.

After prepare, `source_finish.counts.pass` measures prepare start through
finish end: `wall_us`, `cpu_us`, the four counters,
and `qos_utility_us`, `qos_background_us` (maintenance + background), and
`qos_default_us` (default + legacy + user initiated + user interactive).
QoS uses a cached Mach timebase. CPU and wall are portable; QoS is macOS-only.
The pass contains macOS `malloc_in_use_bytes_start` and
`malloc_allocated_bytes_start`, with finish values `malloc_in_use_bytes` and
`malloc_allocated_bytes`. `sample_cost_us` measures the summary sample work.
Pass wall and CPU include diagnostics work.
A finish without a matching prepare omits `pass`. Three fixed source slots
retain only endpoint samples.

The pass reports each of the following outcome counts even when it is zero.

- `selected` counts snapshots after policy and local hold filtering, including telemetry-only snapshots.
- `accepted` is the accepted snapshot count used by the terminal Success receipt.
- `counted_positions_trimmed_items` counts items sent with counted request
  positions cleared at the item-size preflight, per offer: a resend, a split
  half or a cache-head probe counts again; a failed POST still counts.
- `index_saved` is 1 when a scan-index save or state-v2 graph commit advanced the generation.
- `progress_committed` counts state-v2 progress pages that committed.
- `progress_unchanged` counts state-v2 progress pages that already matched the saved rows.
- `progress_not_published` counts state-v2 progress pages that returned `NotPublished`.
- `paced_request_existing` and `paced_request_bootstrap_runnable` are 1 when
  this finish asked for a paced scan: from a page reason (file limit, byte
  budget, first-read progress or deferred charge), or from the first-import AC
  arm for a runnable walk. `paced_first_import` is 1 when that request carries
  the first-import flag, and `paced_power_allowed` or `paced_power_battery`
  records the power state it saw. All are 0 when no request was made.

`source_prepare` counts say why the pass ran or stopped. Exactly one of
`due_paced` (a paced request was due), `due_ordinary` (the ordinary cadence
tier) or `due_deferred` (the cadence gate stopped the pass) is 1, together with
one power key (`power_allowed`, `power_battery`, `power_refused` or
`power_unknown`). `destination_switch` is 1 when the source first saw this
upload destination while its first import there was still owed, and so asked
for a paced scan. A prepare stopped earlier, by a backend backoff or a policy
stop, reports no due counts.

`source_prepare` also attributes the prepare's memory to fixed sub-stages, for
every source, from one stage-memory scope per prepare. `stage_memory` holds one
entry per stage the prepare reached; a stage it never reached is absent. The
top-level stages run in order: `rpc_status` (relay token, activity hint, status,
policy and cadence gate, roots and upload context), `hydrate` (custody check and
scan-index load), `progress` (upload-progress load), `claims` (recovery, claims
and their saves), `index_clone` (the committed index clone alone) and
`scan_setup` (scan construction until the frame returns). Two nested stages stay
separate entries and name the top-level stage they ran in as `within`:
`storage_hydrate` (one state-v2 store hydrate, normally within `hydrate`) and
`select` (the selector building the first page, within `scan_setup`). When a
route has no progress rows yet, its first progress import and commit are the
top-level `progress_import` stage, after `progress` ends; `progress` itself is
the progress lock and read. A top-level stage that started while another was
still open would name that one as `within`; the ordinary prepare never does.
Each entry carries `start_footprint_bytes`, `peak_footprint_bytes` and
`end_footprint_bytes` (the same primary footprint and 50 ms sampler as the stage
row), `footprint_samples`, `wall_us`, `intervals` and `coverage_pct`. Coverage is
an estimate on the shared 50 ms cadence: each periodic sample counts as one 50
ms tick, capped at its interval's own wall time, as a percent of the stage's
wall time. Ticks are shared by every open stage, so a stage shorter than 50 ms
may still catch one tick (and its peak) or catch none (coverage 0, peak from its
endpoints only). A stage reached more than once keeps its first start and
`within`, the highest peak, its last end and summed wall time and coverage.
Without a free sampler slot an entry has wall time only. `storage_hydrate`
shares the store hydrate's own sampler slot and readings. Nested and top-level
windows overlap: never sum them. Scopes do not nest: storage work inside a
prepare records into the stage the prepare has open.

`stage_checkpoints` holds the state-v2 hydrate checkpoints
(`hydrate_route_entry` through `hydrate_exit`) reached in the prepare: `at_us`
since the prepare began, the current `footprint_bytes`, the top-level stage it
fell `within`, and `count`, the first reading kept; the reading is the same one
the hydrate's `state_v2` checkpoint row reports. `stage_gauges` holds the
largest value of each shared gauge seen in the prepare, each recorded where its
unit is known: `max_stored_row_bytes` and `max_expanded_row_bytes` (a verified
state-v2 row's stored bytes, control rows included, and its bytes after the
digest check's expansion, or the stored bytes when that check expanded none),
`decoder_context_high_water_bytes` (the zstd decoder context's size after an
attempted frame expansion, before its length and digest checks; measured only
inside a prepare), `max_ledger_bytes` (the reassembled
upload ledger), `scan_roots` (the scan roots the prepare resolved),
`indexed_files` (files in the index at the clone) and `selected_files` (files
the selector chose; absent when the walk stayed idle).
`stage_adapter` holds a source adapter's own fields, named by that adapter (at
most eight per prepare): `claude_census_hashes` (Claude); and for Codex
`codex_status_homes` and `codex_status_bindings` (the homes and home bindings
the Codex status collection reported, supplied with that collection, cached or
fresh; absent for collections without them), `codex_sidecar_retained_heap_bytes`
(sidecar facts kept across passes; absent when a kept home's heap is unknown),
`codex_sidecar_reload_heap_bytes` (sidecar facts this prepare read from disk,
every reloaded home and a cold fallback load included; absent when any reloaded
home's heap is unknown, as on builds whose layout is not measured),
`codex_sidecar_reload_cause` (why kept facts were not reused; absent when they
were) and `codex_rollout_paths` (the rollout roster the selection chose from).
Unreleased builds of this row carried `stage_gauges.status_homes` and
`stage_gauges.status_bindings` for every source (zero for Claude and Pi) and
measured `codex_rollout_paths` before the roster refresh. Counts keep their largest value, a cause its last. The scope is
thread-local and fixed-size; it is closed when the prepare returns, fails or
unwinds, so nothing carries into another source's prepare. An unwound prepare
prints no row.

`process_rest_heap` is one row per ordinary sync cycle, written by the sync
loop after the cycle and never inside a pass. It reports what the process holds
at rest: `malloc_in_use_bytes` (macOS), `sqlite_memory_used_bytes` and
`sqlite_memory_highwater_bytes` (SQLite's own heap across every connection),
and entry counts for process-lifetime maps: `rearm_open_pages`,
`counted_poison_scopes`, `counted_poison_fingerprints`,
`telemetry_notice_dirs`, `telemetry_notice_roots`, `state_v2_routes`,
`grant_rebind_refusals`, `claude_token_owners`, `claude_spawn_admitted`, and
`repository_identities`. It also carries the current
`otlp_relay_journal_kept_rows` and `otlp_relay_journal_kept_bytes`: rows waiting
in the relay journal because their per-session file refused them at the last
drain (not cumulative). Counts only, never keys. A map whose lock is busy
reports `null` instead of waiting. A count that keeps rising across quiet hours
names the map behind a rising rest footprint.

`source_prepare` also reports `observation.malloc_in_use_bytes` and
`observation.malloc_allocated_bytes`, from one allocator-zone statistics call
at prepare start on macOS; absent when unavailable.
`source_prepare` wraps synchronous source preparation (including index load
and baseline construction); it emits a counts object on normal return,
including errors or no-frame returns, empty when no due counts or stages apply. Like `source_finish`, it emits no record
on panic. Both stages, for Claude Code, Codex and Pi, include
`stage_peak_footprint_bytes`, `stage_start_footprint_bytes`,
`stage_end_footprint_bytes` and `footprint_samples` when available. One shared
background thread samples current process footprint every 50 ms while stages
are open and parks when idle. Start and end reads also contribute to the peak
and successful sample count. macOS uses `TASK_VM_INFO.phys_footprint`, falling
back to resident size; Linux uses resident pages from `/proc/self/statm`.
These are sampled process-wide peaks during a stage, including concurrent work;
shorter spikes can be missed. They do not establish allocation ownership.
Up to 16 overlapping stages have independent bounded counters; overflow or
thread-start failure leaves the measurements absent. `footprint_sample_failures`
counts unavailable reads (or one refused sampler/slot attempt). Failed endpoints
and wholly unavailable measurements are absent, as are all footprint fields
on unsampled stages. Other unavailable measurements and regressing CPU deltas
are `null`. Unix observation time and process id support comparison with an
independently measured matching process. Never subtract or sum overlapping
windows or infer allocation ownership: the finish window contains its batch-call
windows.

Between-pass owners emit the same version 2 `local_resources` stage records
as one aggregate per `(source, stage, pass_overlap)` of completed work units, including returned
errors, flushed when the next ordinary source prepare begins. No new timer,
thread, history or footprint sampler is opened.
The stable stage names and boundaries are:

| Stage | Work unit |
|---|---|
| `offpass_agent_status` | Admitted shared status collection/publication pass (all sources). |
| `offpass_codex_quota` | Scheduled saved-quota round. |
| `offpass_account_check` | Admitted account-fingerprint read between scan slices. |
| `offpass_watcher` | Received debounced watcher batch, excluding receiver wait. |
| `offpass_hint` | Received hint folded into source cadence. |
| `offpass_collector_checkin` | Collector check-in across enabled sources. |
| `offpass_local_health` | Local health projection upload. |
| `offpass_control_socket`, `offpass_control_xpc` | Accepted control request, including request I/O. |
| `offpass_network_transition` | Relevant interface/address transition or pool rebuild, excluding route chatter and read waits. |
| `offpass_telemetry` | Accepted relay connection, including request I/O, decode and forwarding. |
| `offpass_legacy_relay` | Existing legacy relay supervision tick, including approval/reconciliation. |
| `offpass_mcp_inventory` | Inventory harvest across granted sources. |
| `offpass_context_footprint` | Shared Claude/Codex context harvest. |
| `offpass_context_composition` | Parent composition wake, including worker wait and health report. |
| `offpass_daily_reference` | Provider daily-reference cycle. |

These rows add `counts.count` (completed work units), `counts.cpu_user_us` and
`counts.cpu_sys_us` (summed self-process CPU deltas in microseconds), and
`counts.wall_max_us` (longest work unit). `observation.wall_elapsed_us` and
`shared_process_cpu_delta_us` are sums, preserving all completed measurements;
so are the macOS `disk_read_bytes` / `disk_written_bytes` deltas.
A CPU or disk sum is `null` if any contributing measurement is unavailable or
regressing.
`counts.thread_cpu_us` sits next to those process-wide fields and never
replaces them. It is the CPU (user+system, µs) of the thread that opened the
window, between its open and close, from one `clock_gettime`
(`CLOCK_THREAD_CPUTIME_ID`) read at each end. For `offpass_control_xpc` it adds
the request's worker thread, which the callback starts and joins; a worker that
never started adds 0. New rows always carry the key: `null` when the clock is
unavailable (off macOS and Linux, or a failed read), a reading regresses, or a
sum overflows. Rows
from older builds lack it. It does not count other threads a window waits for,
threads it hands work to, or child processes, so it is a lower bound wherever
work fans out: the per-home readers of `offpass_codex_quota` and of a manual
Codex quota refresh under either control row, the saved-slot readers in
`offpass_agent_status`, the `offpass_mcp_inventory` probe workers, the I/O and
reaper threads of `offpass_context_composition`, and the Git output reader of
`offpass_context_footprint`. Rows are inclusive: a window nested on one thread
also counts in its outer window. Today that is Verify, whose
`offpass_local_health` upload runs on the control request's thread, so never
sum `thread_cpu_us` across rows either.
The timestamp and process endpoints describe the latest completion, with the
RSS-before endpoint from the first completion; child counters remain cumulative.
Pending aggregates are in memory only and are lost on process exit.
`counts.pass_overlap` is `true` when a source pass was active at the window's
open or close, or started during it; such windows aggregate in their own row,
and an absent field means clean. A flagged row's process-wide disk and CPU
deltas are mixed: the flag does not say how much came from the pass.
`thread_cpu_us` still covers only the window's own threads.
A pass here is the ordinary source prepare-to-finish (or outcome) span; Codex
continuation pages and the narrow prepare/finish edges outside that span are
not counted, so a window that overlaps only those stays unflagged.
`offpass_control_xpc` rows also add `counts.control`: requests per decoded
command class (`status`, `claude_accounts_status`, `codex_accounts_status`,
`agent_status_refresh`, `other`; undecodable or panicked requests count as
`other`), and on macOS the Companion code-signature trust check:
`trust_checks`, `trust_us_sum` and `trust_us_max` (wall µs). Counts and µs
only; no request ids, arguments or peers. Trust fields are absent off macOS.
The cumulative `observation.cli_children` totals (child starts and CPU per
fixed argv class) print on `source_prepare` rows only, not on every row.
The classes are `codex login status`, `codex models`, `claude version`,
`other codex` (any other `codex` command), then `security`, `launchctl`, `pi`
and `git` by program file name, and `other` for the rest; a class with no
starts is omitted. Only the class is kept: no paths, arguments or output.
The status request's launchd job probe (`launchctl print`) counts as
`launchctl`. It runs at most once per 60 s while launchd runs this daemon as
the job, because the job's program cannot change until a bootout ends the
daemon. Concurrent status requests share one probe. In any other case, such
as a failed probe, every status request probes again. The LaunchAgent plist
is read on every request. `ottto doctor`, status refresh requests, repair,
install, migration and takeover always probe afresh, and so does every status
request once SIGTERM handling has begun.
The `offpass_` prefix selects these CPU-only windows in `StageWindow`; ordinary
in-pass fields and counts remain unchanged. `source` is the existing source
slug for source-bound work and `unknown` for shared/mixed work. Off-pass names
identify owners that run independently of scan passes; they can overlap a pass
or each other. The process CPU fields include concurrent process work; neither
CPU figure counts children. Never sum these overlapping windows or treat worker
wait time as child CPU.
Idle accept polls, legacy accept polls and route read waits are not measured as
separate work units. A window whose own thread panics emits no row, matching
other stage windows. A panicking XPC worker does not: its request counts as
`other`, with the worker's measured CPU when its clock is readable.

`footprint_samples_over_400` counts the successful samples in that same measure
above 400 MiB (419,430,400 bytes), a reporting line only: nothing reads it to
change behavior. Time above the line is about this count × 50 ms (the start
and end reads count as samples too). It is absent when no sample was above.

Each source's `native_collection_page` record carries the same footprint
fields, from the same sampler, for its page window: from page start (which can
fall inside `source_prepare`) to the page record. The window overlaps prepare
and finish, so compare its peak with theirs but never subtract or sum them.

Claude Code's local-evidence stage adds three outer footprint records (none on
panic), v1 and v2 alike: `claude_local_evidence` wraps the
sidecar read and fold, and contains `evidence_read` then `evidence_fold`. The
page's families run in packed chunks (next-fit in page order; the batch size
is the page's largest family by side-file bytes), and `evidence_read`,
`evidence_fold` and the records inside them repeat once per chunk; the count
of `evidence_read` records before a `claude_local_evidence` record is the
page's chunk count.
Inside `evidence_read`, `evidence_decode` (each root's strict API/trace row
read) and `evidence_cross_root` (each root's cross-root summary add plus the
final sort) are summed over roots into one record each per pass, with
`wall_elapsed_us` and `shared_process_cpu_delta_us` (two CPU samples per root
step) and no footprint fields. `evidence_cross_root` counts carry
`demanded_requests`: the page's demanded request ids each root is joined against.
Inside `evidence_fold`, one footprint record per step, in order and without
counts: `evidence_side_calls` (side calls and the read holds),
`evidence_identity_index`, `evidence_reported_usage`, `evidence_reconcile`
(request accounts and activity staging), `evidence_finish_page`,
`evidence_identity_tags` and `evidence_qualification`; then, once per page,
`evidence_census_health`.
Of the three outer footprint records, only `evidence_read` has counts: one
`evidence_mem` object of scalars. `in_use_bytes` (system-allocator live
bytes, `malloc_zone_statistics` `size_in_use`, after the API evidence is attached, after the root loop and
after the cross-root finish; `null` off macOS), `footprint_bytes` (physical
footprint at the first two points; the third is `stage_end_footprint_bytes`),
`kept_rows` (API plus trace rows the pass keeps for the fold),
`largest_root_rows` with `largest_root_kept` (the root with the most rows and
whether the pass kept it), and
`groups` with `side_file_bytes` (the chunk's families and their side-file
bytes, `null` when a size could not be read). `kept_rows` is the chunk's; the
page total is the sum over its chunks. Compare
deltas between the points only; footprint also charges memory the allocator
does not report.
A complete state-v2 hydrate adds one `hydrate_usage_heads` footprint record
around folding stored usage families into heads.

There is one bounded observation per completed page, batch call and normally
returned prepare or finish, with two CPU/lifetime-RSS samples per observation,
plus the bounded prepare/finish footprint sampler. There is no per-row sampling,
extra transcript read or new diagnostic store. Version 2 adds one record per
finish and removes one text line per sampled page; the footprint gauge adds one
record per prepare. Output is a synchronous best-effort write on the calling
thread under std's stderr lock; errors are ignored, with no retry or queue for
log output. It may block for the duration of a regular-file write, like existing
service stderr lines. Log output uses existing service retention and may be
unavailable; diagnostic write errors do not fail collection or upload.
Status/quota refresh, OTLP reception and independent metadata/discovery work are
outside this measurement slice. Installed comparisons must use the same
source/encoding settings and distinguish idle, ordinary changes, import and
recovery. A containing release and matching installation are required before
calling these measurements installed evidence.

### Tail Counters

Each source's continuation state (Claude Code, Codex and Pi) lives in the state
database. Its counters ride a `durable_tail_alarm` record (schema 2 additive,
source label) on any page where one changed; each source has its own record and
keys. Each is `[since the last record, process total]`, counts only;
they reset at process start and never decide anything.

| Counter | Unit / meaning |
|---|---|
| `tail_db_loads{outcome}` | One per load: `hit`, `miss`, `held` (a newer build's head, a session fact of a kind or version this build does not know, or a live input not available now; the file waits, see `tail_held`), `sidecar_binding` (Codex only: a head whose stored sidecar binding differs from the live one; a counted reconstruct, not a failure), `error`. Counters only: no traversal point repeats them. |
| `tail_held{kind}` | One per held file: `newer_build` (a newer build's head or fact; the walk counts it as ownership-incomplete residue, red until the walk settles, then terminal and disclosed) or `live_unavailable` (Codex: a live input missing now; counted as an `open_read` unreadable, so the census stays red, the walk retries and the walk gate does not arm). A Tail database route that cannot be read counts `tail_db_loads{held}` and the same `open_read` unreadable. Counters only. |
| `tail_db_load_bytes{head,page}` | Head and page bytes a hit read from the database. |
| `tail_reconstruct{cause}`, `tail_reconstruct_bytes{cause}` | Exact files and transcript bytes read Full because stored state could not be reused: `no_head`, `unreadable`, `corrupt`, `incompatible` (a capture mode, page geometry or revision this build does not read so), `incomplete`, `identity`, `key_epoch`, and the Codex replays `group_replay` (a group read from its first member) and `tier_prefix_replay` (a file with a protected receipt read from its start). `key_epoch` (the head's keyed fields were made under another attribution key) is an explicit action and a replay is no load outcome: neither is in `tail_reconstruct_after_head`. Attribution toggled on or off is no key change: the head is reused with its context digest scrubbed (counted in `claude_context_digest_scrubs`), never read Full. Each Codex `incompatible_sidecar_binding` reconstruct also writes one `tail_sidecar_binding_reconstruct` point record with `file_hash8` (the first 4 bytes of SHA-256 of the file's key, in hex) and `bytes`, so a reading can tell one file refused again from new files; never the key or path. |
| `tail_reconstruct_after_head{cause}` | The same, only where a head had been read, without explicit actions; the release gate. |
| `tail_shorter_file_full{files}` | A file shorter than its committed head, read Full (`Shrunk` on the acquisition's Full reason). No floor holds it. |
| `tail_bootstrap_full{no_head,metadata_only,new_file,unrouted}` | A file's first read, apart from reconstruction: no head, a head with no reduction (revisions or inventory only), a new file, or an indexed file with no database route (v1, no support dir), whose growth reads Full. |
| `tail_publish{dropped}` | A lossy or unsealed completion staged nothing. |
| `tail_full_encode{failed}` | Encoding failed, or a finish-only or live field was already set at PRE, and the file alone was set aside (`encode`). |
| `tail_refold{reason}` | A file selected for late evidence (`source_changed`, `rearmed`, `forced_family`, `authority_quarantine`, `activity_or_quarantine_retry`) that loaded its stored state, counted at the load: every re-fold, whether or not its body then differs from the ACKed one. A body that differs is sent as an ordinary update on the head CAS, the body a native read sends; an identical one sends nothing. A set-aside file, or one with a body waiting on a server retry (a head-CAS conflict), reads natively instead and is not counted. |

Each existing `native_collection_page` row also carries scalar
`counts.tail_loads` and `counts.tail_load_bytes`: successful Tail hits on that
native page and the sum of their decoded reduction-page bytes (the same bytes
as `tail_db_load_bytes.page`, excluding heads and revisions). Both are zero
when there are no hits, drain to zero after each page, and are separate for
Claude, Codex and Pi. Use these per-page fields for page memory models;
`tail_per_pass.load_bytes_sum` instead follows the existing completed read
transactions, including a transaction whose later reduction validation fails.

`tail_legacy_dir{removed,failed}` reports removal of a retired restart-record
directory beside a scan index. Each pass removes the record directory alone
under the writer lock and syncs the parent. A failed removal is counted in
each pass's point and retried by the next; an absent directory emits nothing.

The page's `sampled_acquisition` block splits native reduction bytes:
`completed_full_native_bytes` is the Full reads' part of
`completed_native_bytes`; the rest is Tail.

The old restart-record counters map as follows. Nothing below became zero by
disappearing: where a failure stayed possible, its new counter is named.

| Old | New or retired |
|---|---|
| `store_write_failed_restart_full[files,bytes]` (upper bound) | `tail_reconstruct`, `tail_reconstruct_bytes`, `tail_reconstruct_after_head` (exact) |
| `durable_tail_restart_full_alarm` | retired: `tail_reconstruct_after_head` counts each case |
| `store_write_after_save_failed`, `store_write_failed`, `store_faults`, `durable_write_failed_published`, `mutation_unproved` | `tail_set_aside{class,attempts,age}`, `tail_apply.set_aside`, SQLite save errors |
| `restore_attempts`, `restored`, `missing`, `refused_record`, `corrupt_body`, `not_rederived`, `recovery_full`, `resource_full` | `tail_db_loads`, `tail_reconstruct` |
| `full_causes.restore_outcome.{restored,held,pending,stale.<reason>}` | Claude: `tail_db_loads` (reuse is `tail_db_loads.hit`). Retired on the page block; `restore_outcome.miss` stays |
| `held_keys`, `durable_held[9]`, `held_census`, `format_hold`, `retired_upgrade_missing` | `tail_db_loads{held}` and census-red |
| `behind_accepted` | Retired: a file below its accepted entry reads Full (`tail_shorter_file_full`) |
| `rederive_head_bytes`, `rederive_named_lines`, `rederive_line_bytes` | Retired: title, first prompt, workspace and opening settings are stored session facts (`tail.page.session_facts`), so a load reads no transcript byte for them |
| `bytes_read`, `records_read`, `guard_*_bytes`, `*_verify_bytes`, `context.sample_bytes` | `completed_guard_bytes` |
| Sampled native bytes | `completed_native_bytes`, `completed_full_native_bytes`, `tail_bootstrap_full` |
| `not_persisted`, `ineligible`, `certificate_refused`, `write_deferred`, `active_bound`, `budget_refused`, `rederive_budget`, `peak_body_bytes`, `near_cap` | Retired: no budget, record or admission. `tail_stage` (in a pass: `tail_per_pass.stage_*`), `tail_stage_dropped`, `tail_publish{dropped}` |
| `disk_records`, `disk_bytes`, `max_record_bytes`, `bytes_written`, `records_written`, `records_clean`, `batches`, `native_flushes`, `peak_codec_bytes`, `store_bytes_alarm` | Retired with `.rec`; `tail_apply`, `store_growth`, `wal_size_alarm` at database level, with no source label on engine statistics |
| `retail_*`, `stale_full`, `pace_anomaly`, `pace_evicted`, `upgrade_missing_full`, `d3`, `restore_pending_quiet` | Retired with their mechanisms |
| `store_disabled`, `t14_*`, `mode_repaired`, `stale_record_refused`, `temp_*`, `resource_pause*`, `memo_evicted`, `receipt_*`, `uninventoried_records`, `owed_overflow_discovery_only`, `native_stage_skipped`, `restore_unavailable_*` | Retired, `.rec` mechanics. A corrupt row is `tail_reconstruct{corrupt}`; the database owner's mode is the store's own |
| `gc_*`, `rec_orphans_erased`, `native_class_*`, `records_invalidated`, `off_v1_*` | `tail_legacy_dir`, `tail_apply.retired`, the erasure epoch and deadline, `tail_reconstruct{identity}` |
| `private_label_*`, `skill_label_native_dropped` | Retired: local labels are data and consent filters upload only. Uninstall, identity-failure erasure and failed-purge alarms stay; source removal and forget keep local data |

Not built, and so absent from the counters: `tail_candidate_owed`,
`tail_set_aside_probe`.

### Claude Census Holder Lifetime

A Claude transcript census record lives while its file is indexed or is held
new custody; it is dropped, with its file's money marks and stored copy
removals, only when the file leaves the index. No age, overlap, occupancy or
size rule retires, refuses or strips a record, and the census and the stored
copy removals have no capacity limit. The one signal is the occupancy alarm on
the retained-heap line: `census_hashes`, the request hashes the census holds,
and `census_occupancy_alarm`, true once they reach 75% of 2,097,152. Records an
older release stored retired (no request ids) or over budget keep that shape
until their file is re-read. Counts only; no path, id or wire event.

## Credential File Cap Refusals

Schema 2 adds `credential_file_cap_refusal` point records on the same
`ottto-service: local_resources` stderr carrier. Snapshot device-authority,
destination, promotion-guard and connection loaders count typed device-binding,
file-backed-secret, pending-credential-journal and connection-binding cap errors through the service's existing diagnostic emitter before error detail
is replaced. Both ordinary snapshot sync and retained retry use those loaders.
Core returns typed errors and never emits or keeps counters itself. Metadata rejection before body
allocation and growth past the cap during the bounded read both count once;
oversize invalid UTF-8 counts as a cap refusal before decoding. Other I/O,
JSON, UTF-8 and missing-file failures do not increment this counter.

`counts.file_kind` is `device_binding`, `file_secret`, `connection_binding` or
`pending_device_credential`;
`credential_file_cap_refused` is 1 for this event and
`credential_file_cap_refused_total` is a saturating process-lifetime total for
that kind. Count attempts, not distinct files. Totals include only those observed
snapshot authority/destination loads (including continuation authority), so
`source` is `unknown`; other core
callers are not counted. Never attribute totals to Pi alone or sum cumulative
totals. The observation is a point with
zero elapsed time and null CPU/RSS samples. These records contain no path,
account, secret or content, add no probes or reads, and use the same ignored
stderr-write errors as other local resource records. They remain local and
may be unavailable if logging fails. Native Keychain loads are outside this
file cap and remain in the shared ordinary-path resource domain. A connection
binding read, parse or cap failure now stops endpoint resolution and propagates
before creating a credential-bearing client. Environment/default endpoint
fallback applies only when the binding is absent, never after a failed load.
This applies to every source and composition/footprint/inventory harvest.

## Unreadable Connection Binding

Endpoint resolution also emits a schema-2 `connection_binding_read` point on
the existing `local_resources` carrier with
`counts.connection_binding_unreadable: 1` for each failed binding load (I/O,
parse, UTF-8 or cap refusal). Absent and valid bindings do not count. Cap
refusals also retain the distinct cap event above; these are two causes for
one attempt, not two refused uploads. There is no cumulative total for this
cause. No path, endpoint, account or error text is emitted.

The existing canonical health blocker registry, used by `ottto doctor` and
status, checks endpoint resolution too. An unreadable binding adds the blocking
`connection_binding_unreadable` finding: get a fresh claim code from Ottto Apps,
then run `ottto login --claim-code <code>` to reconnect this Mac and resume uploads.
Plain `ottto login` may reuse a cached connected state and leave the corrupt file
unrepaired; an explicit claim attaches and persists the fresh binding. Human doctor/status output shows the first blocker's
guidance; `--json` retains all findings. The finding clears on the next health projection after
the binding is repaired or removed. Each failed diagnostic check counts as a
load attempt too. This uses the existing health and diagnostic channels; it
adds no background subsystem or upload fallback.
The safe diagnostic names the connection binding and asks to reconnect; it
contains no path or endpoint URL. During owned-scan authority revalidation,
an endpoint load failure remains a local-state rejection.

Claude's supported old-binding migration reports `counts.migration` as four
`[delta, process total]` pairs in this order: held classification, awaiting
reservation save, claimed A5, durably replaced. These are events, not unique
file gauges. `upgrade_state_missing` counts actual first native read attempts
under A5; claiming or saving a reservation alone does not increment it. The
saved release/key spend survives restart. A witness's captured floor remains
immutable for that permission. Completed native output, exact saved selection
and the current-target directory-sync receipt are required to count replacement.

O3 adds a termination path to the existing option (i). Other migration refusals
on real growth use the counted, shared paced `old_binding_no_match` Full, with
no migration/replacement authority and no A5 refund. This includes spent grants,
a shorter current extent, obsolete certificate length, generation-ahead records,
object changes and resource failures. Genuine idle and correctness barriers
(future revision, owed replay, context/namespace or downgrade) stay held.
Fallback counts and pacing are separate from A5 reads and durable replacements.
Generic growth eligibility past the activity window remains an integration
dependency; this migration path does not add a Claude-only discovery exception.
Idle migration files take no body read. A changed object or mtime can require
existing bounded certificate samples before a stale/no-match hold; samples are
counted separately from body I/O and mtime alone grants no real-edit acquisition.

Only O3's negative release/key spends use the existing `reread_guard` wire slot,
under `replayed[upgrade_state_missing:<release>]`. They survive production decode,
partial checkpoints and restart; live grants never survive serialization or an
index copy. Ambiguous or malformed spend evidence refuses migration authority.
The retired generic reread budgets and selection holds remain absent.

Unregistered replay rejected by a Claude binding is still Stale policy. The
existing restore carrier includes its typed `stale_attribution`; this is neither
a generic Miss nor an ACK. `pace_anomaly` reports implausible wall-clock stamps
separately from capacity `pace_evicted`; both are delta/process-total pairs.
Clock anomalies expire the Full pace toward reading without refunding Tail
allowance already spent.

## Line Delivery Counters

Schema 2's `native_collection_page` can add two sparse, counts-only objects.
They add no wire fields, persisted state or transcript reads, and contain no
paths, identifiers, hashes or line content. Missing keys mean zero in that
observation; an absent object also means zero, or a page line that was not
written. Counts saturate at `u64::MAX`.

`counts.line_delivery` is keyed by the fixed name of the page's one registered
line observer, for example `{"footprint": {...}}`. The observer receives the
physical lines the page's primary reads already consumed; group and
one-shot reads deliver nothing. All values are
page events, not gauges, and are never summed across observers:

- `lines`: newline-complete physical lines delivered, including blank,
  malformed, invalid UTF-8 and overlong lines. An unterminated final record is
  not a line until its newline arrives in a later read.
- `bytes`: physical bytes of those lines, newline and skipped overlong bytes
  included. These are bytes the read already consumed, never extra reads.
- `incomplete`: files whose delivery ended before their read completed: removed
  unfinished by a hold or refusal, a read failure, a paged job pausing, or the
  page ending or being dropped mid-file. A file the observer skipped is not
  counted. A later page can count the same file again.

**Owed-key discovery retention.** `DiscoveryRetention` (`snapshots/discovery/retention.rs`) is the
one shared exemption from the discovery window, used by every age gate: the
Claude/Pi walk, candidate revalidation and open, and the Codex roster. A key owed by a registered source stays
discoverable and observed whatever its age while it is owed, so reconciliation
never prunes it. Its growth goes through the counted Tail path. Only a validated
catch-up or a proven, counted removal releases it, and it is never a Full cause.
Whole-file size no longer limits admission. Registered sources today are a sealed-prefix
or older-build sampled tag (any source) and Claude withheld-account holds. A new
owed source (a Codex owed-residue set, a compressed hold) registers as one field
plus its lines in `discovery_retention!`, `unverified` and `owes`; it adds no
separate exemption.

The former `oversized_discovery_alarm`, `size` and `withheld_oversized`
observations are retired with whole-file refusal. `last_oversized_file_count`
remains on the wire and emits zero. Saved refusal debt stays decodable and is
cleared after load through the ordinary save path.

`native_collection_page` carries nonzero page scalars `largest_file_bytes`
(the largest file listed or read since the source's previous page),
`first_read_files` (files new to the index whose read finished) and
`first_read_max_ms` (the slowest of those reads). The former per-file
`first_read` window and `file_size` point, with `first_read_over_300s` and
`file_over_1gib`, are retired. `hold_wake` (`keys`, `oldest_expired_secs`)
counts expired growth claims selection woke since the previous page, replacing
the per-pass `hold_wake` point. Existing
`bounded_traversal_transition` records report `max_unread_bytes` on retirement
or in `previous` when replacing a traversal, with no per-file log emissions.
This traversal maximum uses disk length minus the last native checkpoint's size
(zero if none); it conservatively includes uncommitted reads.
It resets on restart/new traversal. No persisted fields or per-file clocks are
added; unread age and its six-hour alert are deferred because existing metadata
does not record when an extent first became owed. Observations contain no paths
or identities and never gate reads.

`counts.line_delivery_unselected.age` counts a discovery decision outside the
window without an owed-growth, verification or unresolved-account exemption.
`counts.line_delivery_unselected.first_read_age` counts a file not admitted for
its first read: no read evidence, committed debt or queued read, and modified
more than 60 days before the census. Files already read keep the window above.
Both are drained by that source's completed page, whether or not an observer is
registered, and count decisions rather than distinct files or bytes.

`DiscoveryRetention::owes_with_len` also retains a file whose current length
exceeds its committed indexed `size_bytes`, using metadata already available at
the age gate. Grown since committed: retention ends when the growth is committed
(`size_bytes` catches up). Untouched and truncated files gain no exemption. This
covers the walk, candidate/open rechecks and Codex roster.
`counts.discovery_retained.grown` counts aged growth-retention decisions by
source on the page diagnostics line, drained per page and omitted at zero. It counts
one event per gate check, even if another retention source also matches; a file
may pass several gates. Oversized growth stays observed for reconciliation
without a full parse under the existing size cap. Retention grants no new
Full-read cause. Directory traversal does not prune old directories by age. This
arm performs only an indexed committed-size lookup and reuses current metadata,
adding zero stat calls and zero directory walks; all discovery remains inside
the existing per-pass walk budget. Tail starts at the committed extent where the
RAM layout is supported. Unsupported layout, restart or eviction takes the
existing counted Full fallback; shrink retains A2.

After a successful index save, the existing `local_resources` schema also emits
`stage: discovery_growth_fate` for any page that observed indexed growth. The
same `DiscoveryRetention` collects metadata already available to the walk,
roster, candidate and open gates, including size refusals, for **all sources**
(Claude, Codex and Pi). `counts.discovery_retained_grown_fate` gives one outcome
per observed key: `committed` when the saved index extent catches up to the
observed length, `still_retained` when it remains behind, and `unindexed` when
no saved entry remains. This is evaluated after held-key restoration and index
save, including partial checkpoints; a completed parse alone cannot count as a
commit. It is an extent comparison, not an upload ACK or verification grant.
The row is a snapshot of that saved page, not an additive lifetime total. The
older `discovery_retained.grown` remains the separate per-age-gate flow counter.

`counts.discovery_retained_grown_age` counts only the still-retained keys in
that snapshot: `le_30d`, `d31_90`, `gt_90d`, and `unknown`. Age is a **wall-clock
estimate since the last available file mtime**, recomputed at save time, not a
persisted growth/hold start time or a retry deadline. Touches can reset this
estimate; missing or future mtimes are unknown. A page includes recent growth
as well as age-exempt growth. It does not estimate undiscovered keys, unparsed
usage or bytes appended after its last metadata observation. Repeated gates
for a key update one observation instead of multiplying its population count.

This is page scratch in the existing resource probe and then scan result,
charged by the scan owner's existing heap accounting. It is discarded with the
page, adds no persisted field or cross-page ledger, and performs no additional
stat, transcript read or directory walk. Scratch admits at most 4,096 observations per page, below the existing
10,000-entry discovery-tick bound. `counts.observation_overflow` reports refused
diagnostic observations (possibly repeated), making coverage explicitly partial
when roster/selection observations plus walking exceed it. This diagnostic cap
never caps growth retention. A failed save emits no committed outcome; a page
that never reaches a save has no fate row. Population/age rows describe bounded
page observations, not a whole-index census.

Retention changes no refusal/backoff or acquisition decision. Unchanged account
refusals keep the existing content memo skip; large-file growth remains observed
without parsing each pass. The dedicated `discovery_growth_tests` fixtures cover
real account-hold classification, Completed restoration and two unchanged passes
with zero extra body bytes, saved catch-up, and large-file aging in all three
sources. Existing identity/anchor controls remain in
`reread_trigger_content_tests::truncate_regrow_with_unchanged_samples_is_reread_by_mtime`,
`fe_claude_truncate_then_regrow_after_short_eof_keeps_main_failure`,
`fe_claude_regrow_after_reader_passes_frozen_with_new_head_refuses`,
and the certificate restore tests in `transcript_acquisition`.
They retain counted rebuilds for observed rewrites/shrink/sample mismatches;
length-only retention grants no Tail authority. Existing sampled acquisition's
accepted unsampled-interior-edit limitations still apply.

Oversized retention costs count attempts, not unique files. An
over-cap grown file cannot commit the unread suffix: it stays observed and is
counted in both grown retention and size refusal on every eligible pass,
indefinitely until its state changes. Counting has no once-per-process cap.
Codex's already-known unterminated EOF fragment is excluded from grown retention
and its fate/age population when a validated cursor certificate and retained
prefix reduction bind the entire residual to the unchanged object. This RAM-only
binding reuses discovery metadata (no additional stat), requires known birth,
and grants no Full credit or custody release. The selector also requires
the existing sampled fingerprint to match, after independent context gates.
Real extra bytes, termination, replacement or missing binding use the ordinary
counted catch-up path; a length difference alone never proves a known fragment.

The fragment-only Codex exclusion holds within a source preparation; the witness
isn't retained across index reloads yet, so an aged, unchanged unterminated-fragment
Codex file may be counted grown and Tail-read once per preparation past the window
(bounded; never Full). Follow-up: cache-retained witness.

The retained-cache residual is **at most one Tail per unchanged unterminated
fragment per source preparation; never Full; fail-open; fragment bytes only
(from the committed fragment offset to EOF)**. A preparation is a fresh source
scan frame: the ordinary rotation offers each due source once per sync cycle
(`snapshot_sync.rs:4569`, index reload `:6051`), after its negotiated cadence and
backend-backoff gates. Later `step` turns of the same frame do not reload it.
Each admitted Codex continuation worker page also prepares and reloads its own
frame (`snapshot_sync/continuation.rs:1078`, `snapshot_sync.rs:6528,6594`); it is
not limited to once per outer sync cycle. Thus the bound is per preparation,
not per process or per day.

On the Codex `native_collection_page` diagnostics line,
`counts.codex_fragment_tail_repeat{files, bytes}` counts this residual using the
approved fallback: actual aged Tail completions with no RAM fragment witness,
an unchanged sampled source fingerprint, a start equal to the committed prefix,
an end at the observed EOF and no newly terminated record. `files` counts read
attempts, not unique paths; `bytes` is the native fragment range, excluding
identity/guard samples. It is recorded after reading, never used to select or
pace a read, and drained per emitted page. It does not count Full reads, real
appends/completed records, or in-preparation Skips with a retained witness.
The literal never-Full bound describes the retained, valid prefix-cache case;
true cache loss and unsupported layouts retain their separately
named existing Full causes and are outside this Tail-repeat counter.


Withheld ownership debt is a **correctness hold**: it stays Unknown, remains
discoverable while recorded, and publishes or settles nothing until resolution
or eligible absence. The approved interim Full exception is the named, counted
`withheld_reparse{start,evidence,growth}` path; it is unpaced because it publishes
nothing and matches main's recovery. This is not a Full cause for arbitrary
ownership holds. At the 4,096-hold cap new unrecorded debt stays withheld/Unknown
without an invented age exemption; unknown identity cannot grant a memo Skip.

On Claude pages, `counts.withheld_reparse` counts re-parses of keys withheld for
an unresolved account: `start` (first in this process), `evidence` (same size,
but the sampled content, the file object, its api/trace sidecar stamps or the
request identity contract changed) and `growth` (the size changed). A withheld
key whose content and evidence are unchanged is skipped and not counted; an
mtime, ctime or xattr change alone causes no parse or line delivery; existing
bounded identity samples still read the opened file. A validated completed parse
records its content witness immediately. Equal committed fingerprints never
grant an ordinary Skip to a recorded hold without that CONTENT witness. Missing,
refused or poisoned advisory state recovers through the existing counted parse;
genuine authority/correction/rearm constraints retain priority. Unknown object
generation (including missing birth identity) fails closed to that same path.
Restored upload-context, body-witness adoption
and missing-activity repair debt likewise cannot settle an account hold on
unchanged content. The completed CONTENT witness is scoped to the active body
revision and upload context: within that authority it defers repeated local
adoption/activity repair, including after one counted restart/discard recovery.
A newly activated revision/context, actual quarantine retry, family correction
or genuine external rearm still selects independently. W2 token/age disclosure
remains available while the memo is admitted. The memo behind that skip is RAM only.
`counts.withheld_birth_clamp_accepted.events` counts an accepted backwards
birth/mtime clamp, emitted on the Claude page and drained per page (numeric
only, not unique keys). A completed RAM CONTENT memo may continue only with the
same device/inode, length, bounded samples and account/output evidence, a
strictly earlier known birth, and birth exactly equal to mtime in the platform's
normalized nanoseconds. Acceptance updates the memo birth to that clamp once;
identical later passes neither re-parse nor recount it. This is platform-neutral
code: Linux normally retains birth unchanged. Forward birth, unequal birth and
mtime, changed identity/content/evidence or unavailable identity keep the
existing fences and counted acquisition paths. This avoids parse/line delivery;
existing bounded identity samples remain. No new persisted state or read occurs.

Known gap: APFS birth-clamp continuation accepts an object with an identical [device,inode], length, bounded samples and evidence whose birth moved down to its mtime. A reused-inode replacement crafted to match all of these (unsampled interior differing) would inherit the withheld memo until binding or real change. APFS does not reuse inode numbers in normal operation; Linux cannot produce the signature. Counted by withheld_birth_clamp_accepted.
The effect is a withheld memo Skip until binding or a real change, never a wrong upload; no unprivileged continuity witness is available (`st_gen` needs root). No ACK, census or money credit is granted.

`counts.withheld_hold_released` counts released holds: `deleted` (the held file
was proved absent), `deleted_tokens` (its last-known withheld tokens, when
available), and `resolved` (a parse bound the account). A hold a parse
releases on a page clears that entry's source fingerprint and queues it for one
re-read before upload and save, because no stored copy discharges its debt. The
same pre-save step queues one re-read for an unverified identity-incomplete
census record at its entry's current revision, which otherwise holds its root
until a Full read. The attempt is keyed on the file's state as its index entry
records it (length, modification time and birth; the re-arm itself changes none
of these): one attempt per unchanged file per process, and a changed file is
attempted again no sooner than six hours after its last attempt. Attempts are
remembered in RAM only, for at most 4,096 files, so a restart allows one more
attempt per file. The re-read reads Full as `census_verify`, also when the file
has grown since it was queued, and a loss-free one releases the root. It takes
no growth claim, so another Full of the same file keeps its own six-hour pace.
A re-read that has started is not repeated for a file that grew: the next page
reads its appended bytes as usual. When an attempt's read finishes on the same
file state and leaves the record unverified (a parse that is never loss-free),
the root stays held and the file is not read again until it changes.
`census_hold_release_full{outcome}` counts these attempts as process totals on
the existing `local snapshot census claude parse reasons` stderr line, after
`identity_incomplete_holds_cleared_process_total`, one
` census_hold_release_full{outcome="<name>"}=<count>` field per nonzero
outcome: `attempted` (a re-read was queued), `verified` (the record is verified
at the next look, also after the file grew), `unverifiable` (it finished on
the same file state with the record still unverified; counted once per file
state) and `waiting` (owed, but the attempt memory was full of files it must
remember, so it waits for a later page). A read's outcome is counted at the
next pre-save step, so it shows on a later line; the line prints only on a page
with one of its other reasons. Counts only, no path or id. A
held account is retired only after two consecutive rooted NotFound observations at least
600 seconds apart under the same validated parent, after a later directory
walk has started and completed (details below). Elapsed witness time uses
RAM-only monotonic `Instant`, independently of wall-clock corrections; an earlier
monotonic observation resets the sequence. Each observation uses
`sampled_audit::proven_absent`: ENOENT of the file or a missing intermediate
directory beneath a readable configured root. Descriptor-relative nofollow
opens revalidate the chain before accepting absence. The existing capped memo
pins the nearest existing parent's descriptor and missing-component depth
between probes; inode reuse cannot substitute a different parent. Presence,
symlink/non-directory ancestors, permission errors, parent replacement,
missing/unreadable roots or unavailable memo state reset the sequence and keep
the hold. Restart loses the witness and requires two new observations. Descriptor
open failures also fail closed. The memo admits at most 32 retained parent
descriptors and at most one eighth of the process soft descriptor limit; failure
to query the limit refuses admission. Unadmitted keys keep their hold and retry
on later inventory passes as admitted keys retire.
The inventory probes at most 4,096 recorded holds at each Claude page end,
including held-new keys, outside aggregate terminal authority. These are metadata-
only rooted openat walks, never transcript reads. A pinned parent on a removable
root can delay eject for at least 600 seconds. Each discovered held-file presence
check resets its witness using one key construction and memo lookup. Indexed reconciliation and removal hints
share this eligibility gate; generic file removal preserves account holds.
Retirement preserves existing ACK custody and counts
`Vanished::RequestCensusRemoved` when it removes a request-census record. It
provides no Full, source, census, manifest, ACK or money completion credit.
Codex-protected entries keep their separate protected history.
`counts.withheld_hold_unrecorded` counts refused admission attempts past the
4,096-hold cap (`events`) and their withheld `tokens`; these are attempts, never
unique keys. Admission follows the completed-parse order; existing holds remain
updateable. Such an unrecorded key has no hold age exemption and remains
Unknown; no $0 is invented. All three are drained like
`line_delivery_unselected`. `counts.withheld_memo` is a gauge of that memo:
`entries` (at most 4,096) and `retained_bytes`, the bytes charged to the sync
owner's process-retained bound using a conservative layout-independent allowance
(1,536 bytes per entry for a possible B-tree node, boxed content witness and
pinned absence witness, plus a
root and state header).
Codex-version and continuation graphs are admitted first;
this memo is charged only from the remainder. Its own refusal drops only the
memo details and cannot discard those admitted sibling graphs. An unsupported sibling alone does not discard a memo that
fits the available allowance. Persistently refused memo details remain unknown
and require the existing counted recovery path until they can be retained.
An empty memo releases its B-tree root and optional heap charge. The existing
transcript-cache owner shares the memo with its working index handles in all
builds; rotation prices its optional state once. The completed content witness
is a fixed 64-byte value boxed in the memo. A compact map entry and its box fit the same
existing per-entry allowance; pending completion owns its value inline. `counts.withheld_held_tokens` is a gauge of the withheld
tokens across recorded holds (each key's tokens at its last parse), and
`counts.withheld_held_age` counts those held keys by wall-clock estimates since
this process first recorded them held: `le_30d`, `31_90d` and `gt_90d`. Both are
counts only and RAM only, and omitted while nothing is held.
`counts.withheld_held_count` discloses the durable population;
`withheld_memo_unavailable: true` explicitly discloses missing/refused advisory
details, omitting unknown tokens/ages instead of reporting zero. First-seen
resets on restart or refused retained charge, so these wall-clock age estimates
are a lower bound; after a restart each held key re-enters on its one `start`
re-parse. A released key (resolved, deleted, or dropped from the hold map)
leaves both. The map is charged with the memo.

A held file whose rename preserves its member (session stem/subagent root)
within a configured root keeps its **correctness hold**. Before age rejection,
both bounded directory discovery and candidate gates (including watcher hints)
reuse the birth/move owner's recorded physical generation (device/inode, known
birth and append-compatible extent). Proven custody moves its hold, indexed
entry, incidence, stored copy-removal groups/retry age, money marks and
advisory memo to the destination. Copy proofs naming the moved holder follow it.
The owned committed baseline follows before held-result restoration. Moving
custody grants no upload, ACK, census or release credit. An indexed destination
keeps its current checkpoint/exact incidence; carried-ACK custody preserves the
prior incidence, and only the normal classifier resolves transferred debt.

Temporary bounded member lookups are derived once per walk/selection batch or
page, with at most two observed paths per held member. They are not move proof
or another registry. No extra walk, stat or transcript read proves a move: the
walk/candidate gate reuses metadata it already holds. Unknown, replaced or
ambiguous identity keeps old-path custody; filesystems without birth time keep
but never move that hold. The existing observed-key view records same-member
presence even when age skips it. An ambiguous surviving sibling can retain the
stale hold indefinitely, consuming a slot under the 4096 cap and delaying complete
rebuild. `counts.line_delivery_unselected.withheld_absence_ambiguous` counts each
F4 refusal for that reason (probe decisions, not unique files).

F4 additionally requires a completed directory walk whose traversal window is
later than the one at the first NotFound. Pending directories keep the witness
but cannot authorize release; unreadable coverage, directory-entry cap refusal
or ambiguous presence resets it. Two validated NotFound probes under a retained stable parent must
still be at least 600 monotonic seconds apart. A resumed old generation, even if
held open beyond 600 seconds, cannot retire the hold; a restart loses the RAM
witness and waits again. This uses ordinary bounded traversal only. Renames
that change the member are not attempted, and out-of-root destinations are not
covered; these retain ordinary positively proven deletion semantics. Hold caps
and ordinary size gates remain.

Same-size middle-only rewrites remain an accepted residual.
Evidence outside stamped inputs (including API/trace metadata tokens and
reader-health recovery) wakes only after restart: a delay while a recorded hold
keeps the file discoverable, not an age-based drop. A never-binding account
keeps usage off the server; token/age disclosure is implemented, and
bounded-lifetime release remains a SOURCE follow-up.

## Heap Points Of A Collection Page

After each source's `native_collection_page` line on macOS, a `native_page_heap`
line carries `counts.malloc_in_use_bytes`: the heap in use at `page_start`,
`sidecars_read` (title and state files), `files_listed`, `work_list_built`,
`codex_files_planned` (Codex only: its files' headers read and grouped by
session) and `files_read`. The page line's own `malloc_in_use_bytes` is the
value at the end. A page that resumes an earlier one can miss points. Sizes
only, local diagnostics only; nothing in the service reads them.

## Change Reason Counters

After each source's `native_collection_page` line, a `native_change_reasons`
line carries `counts.change_reasons` when any count is nonzero (its own line
keeps the page line under its size bound): nonzero counts of why a body was
read or uploaded, by one first cause. They are local diagnostics only; they
gate, cap and upload nothing.

- **Causes:** `append` (growth, or a new file in a known index), `finalizer_revision`,
  `account_evidence`, `copy_ownership`, `parser_revision`, `ack_recovery`,
  `head_conflict`, `source_reset`, `destination_bootstrap`, `admin_other`,
  `operator_repair`, and `unattributed` (a tag lost to a restart or a changed
  body with no tag; never guessed). Sharing-policy changes apply on the next
  ordinary read.
- **`upload`** (per entity, once per page): `entities`, `accepted` (stored or
  unchanged ACK), `usage_identical`, `money_changed_or_unknown` (`accepted` minus
  `usage_identical`), `placement_y`/`placement_n`/`placement_u` and `upload_bytes`.
  Placement is known only for Claude with complete accepted state; else `u`.
  An exact resend of a held, refused or catch-up body takes its delivery cause.
- **`read`** (per file): per cause, `files`, `native_bytes` and
  `validation_bytes`. How a file was read stays in
  `sampled_acquisition.page_events.full_reasons`.
- **Sub-counts:** `source_reset_same_size_edit_files` and
  `admin_other_sidecar_or_fingerprint_files`. `unknown` lists what the daemon
  cannot see: money-only reveals and late external evidence.
- **`admin_other_read`** (per file, at body-read completion): `files` and
  `native_bytes` of `admin_other` reads by fixed joint label, each prefixed by
  the selection cause. `fingerprint_object` is a moved fingerprint whose
  opened-object ctime witness differs from the stored one (a sidecar may have
  moved too). `fingerprint_unattributed` is any other moved fingerprint: the
  index keeps no per-input digest, so a Desktop store, OTLP sidecar, launcher
  context, inode or sampled-byte move cannot be told apart. `adoption` is a
  non-money body-witness revision adoption, `rearm` a cleared entry
  fingerprint, `memo` an account memo-miss, `new_file_fresh_index` a new file
  after a fresh index without prior-history evidence, and `other` the rest.
  - `<cause>.<mode>` is the actual acquisition mode: `unchanged`, `tail`,
    `full:<reason>`, or `no_plan`. A `no_plan` read counts its parser bytes and
    is never in `read`, so the planned modes sum to `read.admin_other`.
  - `<cause>.restore.<outcome>` is the Tail restore at selection: `miss` (cold
    or held), `bypass` (no load), or `hit`. A kept `hit`
    compares the loaded seal and the plan's opening extent with the prior
    indexed size: `hit.indexed_gap` (seal below it), `hit.new_bytes` (extent
    above it), `hit.both` or `hit.neither`. A re-fold of a moved fingerprint
    should read 0 native bytes in `tail` or `unchanged`.

Upload counts land on the line after the source's next page line.

`native_full_prior_stamp` reports sparse counts and completed bytes at
`counts.full_by_prior_stamp.<parse_reason>.<bucket>.{count,completed_native_bytes}`,
using `unattributed` for no reason.
Buckets: `listing_unchanged`, `same_size_moved_mtime`, `size_changed`, `no_baseline`
(new/missing entry or mtime). Frozen at selection, including Codex tier replay;
group replay is excluded. Equal stamps do not prove equal bytes.
`full_by_parse_reason` keeps its shape and now covers Codex and Pi. The
Claude and Codex text census lines omit the retired `upload_context=0` slot.

## Context Footprint Discovery

Context footprint opens no transcript. Its workspaces come from the cwds of
the Claude lines snapshot sync's primary reads already delivered to the
`footprint` line observer, kept in RAM only (no transcript path, nothing
persisted). Coverage follows that read:

- After a daemon restart, only files read since then are known; a workspace
  idle since the restart is not proposed until it is used again.
- An org backfill window of 1-13 days narrows footprint's 14 days to that
  window; 0 days leaves almost no history.
- While reconciliation is off, Claude is disabled for the source or snapshot
  sync is down, nothing new is delivered; files already known stay usable
  until they age out of the 14 days or are evicted.
- Claude files over 256 MiB are never delivered, and a cwd only on a line
  over 16 MiB is not seen.

Each footprint cycle's `context_footprint_harvest_metrics` line adds these
counts, with no paths or values:

- `probe_folder` (this cycle, when at least one workspace was found): `ok`, or
  why the fixed working folder `<support>/claude-empty-cwd` stopped the
  cycle's empty-folder `/context` reads: `not_empty`, `symlink`,
  `not_a_directory`, `not_owned` or `unavailable`. On macOS, a folder is
  `unavailable` when its extended access control list grants access or
  cannot be checked. The daemon preserves the folder's contents. Empty or remove
  a populated folder to resume empty-folder reads. The next read recreates a
  missing folder.
- `managed_mcp_blocked` (this cycle): reads skipped because a readable,
  valid `managed-mcp.json` makes Claude Code reject `--strict-mcp-config`.
  A refused file read, including one over 1 MiB or two seconds, also counts.
  Empty-folder reads always require strict mode. The one read that samples
  MCP servers in a trusted workspace can still run.
  [Claude Code managed MCP configuration](https://code.claude.com/docs/en/managed-mcp#servers-passed-with---mcp-config-or---strict-mcp-config).
- `trust_files_read`, `trust_files_missing`, `trust_files_skipped` (this
  cycle): Claude Code `.claude.json` files (the default one and one per
  registered Claude account folder) read for folder trust, absent, or skipped:
  unreadable, not a regular file, over 64 MiB, not valid JSON, or a file
  (or the folder holding it) that is not yours alone to write. On macOS,
  access grants in an extended access control list or an error checking the
  list also skip the file. Deny-only lists are accepted.
  A skipped file grants no trust that cycle.
- `trusted_workspaces`, `empty_folder_workspaces` (this cycle): route
  selections, counted before each read starts (a read refused before Claude
  Code starts still counts): workspaces routed to a read inside the folder
  because you trusted it in Claude Code, and workspaces routed to the empty
  folder.
- `rows_left_out` (this cycle, also on the Codex line below): skills and custom
  agents left out of the lists read, because an id is in their name. The kind's
  total still includes them. A list whose upload is then skipped counts too.
- `discovery_path_scopes` (this cycle): workspaces scoped by their own path
  (no repository, or a repository probe that failed).
- `start_wait=<reason> start_wait_hours=<n>`, a line of its own: no start is
  saved on this Mac for the signed-in account, so sessions, folders, session
  starts, the memory list and the task list wait. The reason is `no_answer`
  (the settings could not be fetched or do not say), `unclear` (the server
  cannot read its own record) or `sign_in` (a sign-in under way kept the start
  from being saved). The hours count from the first such pass since the app
  started.
- `footprint_sent`, `footprint_left_no_day`, `footprint_start_unclear`,
  `footprint_start_day` (this cycle): what the start saved for the signed-in
  account did to this upload. `footprint_sent` is the uploads made, the same
  number as `uploaded`: one per repository, or per folder when no repository
  is found for it.
  `footprint_left_no_day` is the working folders in the list that were left
  out because no day kept for them is one this account takes (0 when no
  start is saved); several of them can belong to one repository.
  `footprint_start_unclear` is 1 when the account's start is not known, or
  has no first day that is a date, so nothing goes; otherwise 0. With an
  unclear start `footprint_left_no_day` stays 0: everything is left out, and
  this field says so once.
  `footprint_start_day` is the first UTC day that goes; it is absent when no
  start is saved and when the start is unclear. On the day of the start
  itself it is the next day, and everything is still left out.
  The Codex line `codex_session_start_harvest_metrics` carries the same four
  as `codex_prelude_sent` (uploads made), `codex_prelude_left_no_day`
  (session starts left out), `codex_prelude_start_unclear` and
  `codex_prelude_start_day`. Each app's daily context line
  `context_composition_v2_metrics` ends with the same four as `upload_sent`
  (the same number as `uploaded`), `upload_left_no_day`,
  `upload_start_unclear` and `upload_start_day`, counted per repository, or
  per folder when no repository is found for it, so two folders that resolve
  to one repository count once. There a folder left out is counted only in
  the passes where it is due to be looked at (at first, when what is kept
  for it or a setting that shapes the upload changes, about weekly, and
  again after a receipt that could not be saved), not in every pass, and
  it stays 0 in a pass that has no upload target. For an account that
  started without its earlier history, on the day of the sign-in itself the
  daily line shows the start day ahead and counts nothing; folders are
  counted from the first day on.
  The two footprint lines count from the first pass. Counts and that one
  date only.
- `footprint_observer_files`, `footprint_observer_bytes` (now): files held and
  their charged RAM (cwd allocations plus a fixed per-file slot), capped at
  4 MiB with at most 8 cwds per file.
- Since daemon start:
  - `footprint_observer_passes`: snapshot-sync Claude passes that registered
    the observer. 0 means no delivery reached footprint.
  - `footprint_observer_evicted_files`: files dropped at the cap, oldest
    modification time first.
  - `footprint_observer_cwd_dropped`: cwd values over 4 KiB, not kept.
  - `footprint_observer_incomplete_files`: each delivery that ended before
    its read completed, plus the first appended or unchanged read of a file
    whose earlier lines this process never saw (restart, durable restore or
    eviction). That second count repeats only after the file stops being held
    (evicted, aged out or without a modification time). What was delivered is
    kept.

## Codex Census Fence Rows

Each completed Codex page logs at most two `local_resources` rows with stage
`codex_census_fence`, one per existing authority check: `phase` is `outer` or
`inner` and `outcome` is `passed` or `rejected`. The row never changes the
check's result and carries no path, account or error text.

## Approved Upload

Upload only when the user approves the upload and accepts the retention
disclosure. An active login or support claim is required:

```bash
ottto diagnostics collect --upload \
  --approve-upload \
  --accept-retention-disclosure \
  --support-claim <claim> \
  --json
```

If the user is already logged in, a support claim may not be needed. Follow the
JSON `upload_report` and next-action fields.

Support claims are authorization material. They are sent only on the upload
request and must not appear in the returned JSON payload or uploaded bundle
content; the JSON report exposes only whether a support claim was provided.
Stable local identifiers, including machine ids, must appear only as redacted
placeholders such as `[machine_id]` in diagnostics output. Account, user,
organization, device, and installation identifiers must follow the same
redacted-placeholder rule.

## Service Log Rotation

Each time the service starts, before it serves, and after each sync cycle
while it runs, it checks the file its stderr writes to. When that file is at
least 64 MiB, it is renamed in place to
`<stem>.<YYYYMMDDTHHMMSSZ>.log` (UTC rotation time), for example
`ottto-service.err.20261105T142358Z.log`, and a new empty file takes the
original name. Archives matching exactly that pattern are deleted once older
than 7 days, but the newest 2 are always kept; pruning never touches the
live file or any other name. Pruning runs at every start and, while running,
right after each rotation. While running, only the file stderr wrote to at
startup rotates: if no new file can be opened after a rename, stderr keeps
writing to that archive until the next start, and the archive is not
rotated again. To read the full history, read the archives in name order, then the live file. A terminal,
`/dev/null` or pipe on stderr is left alone.

Two stderr log families share the log directory: `ottto-service.err` (the
app's and the developer LaunchAgent) and `ottto-service.error` (the Homebrew
service). Rotation prunes only the family stderr writes to, so a family no
service writes any more would keep its live file and newest archives forever.
Once per start, after rotation, the service removes the other family when its
live `<stem>.log` is missing or was last modified more than 7 days ago. Only
that live file decides: an archive newer than it does not keep the family. The
family stderr writes to is never a candidate. Only regular files
named exactly `<stem>.log` or `<stem>.<YYYYMMDDTHHMMSSZ>.log` in that same
directory are removed; subdirectories are not entered, and symlinks are
neither followed nor removed. One `stale_log_family_prune` record (source
`unknown`) reports `outcome` (`pruned`, `fresh`, `live_not_file`,
`unreadable` or `own_unknown`), `deleted_files`, `deleted_bytes`, `failed`
(removals the system refused; never fatal) and `kept_not_file`.

## What To Share

Share:

- command family;
- exit code;
- high-level status;
- support bundle id or uploaded state;
- next user action.

Do not share raw local paths, prompts, account ids, machine ids, credential
material, cookies, or command output. Also keep raw user, organization, device,
and installation ids out of diagnostics summaries and support handoffs.

## Upload Receipts

An upload receipt is a local record of one snapshot batch attempt and the
backend acknowledgement, when one was returned. Every attempt gets one, whatever
its outcome: accepted, partial, shed, rejected, authorization refused, transport
error, or a response that did not validate. Use receipts to confirm when a source
uploaded, how many entities the backend accepted, and whether the backend shed,
rejected, or partially accepted a batch:

```bash
ottto receipts --limit 20
ottto receipts --json --since 2026-09-10T00:00:00Z --source codex
ottto receipts --json --before 41234
```

Receipts live in an owner-only SQLite file, `upload_history.sqlite`, in the
daemon's `snapshots` directory. Each new receipt removes receipts older than 30
days in the same write, except each source's newest receipt, which is kept
whatever its age so a source that stopped uploading still shows its last
attempt. Nothing else deletes receipts and no timer runs; a wall-clock jump
backward keeps receipts longer, and one forward expires them early (each
source's newest still stays). The file is not compacted: removed rows are
zeroed once SQLite next checkpoints its write-ahead log (after about 1,000
pages of writes), and their space is reused, so the file stays near its 30-day
size. A history write that fails is
logged once and never holds or retries an upload; a file another process holds
costs at most a brief wait, and the attempt is then missing from the history.
`history_rows_not_written` in `ottto receipts --json` counts those missing
attempts since the daemon started; it is omitted while none are missing.

SQLite history (schema version 1) is created on the first live receipt append.
Until then, `ottto receipts` prints “No upload receipts.” Only
`ottto receipts --json` shows `state_path_present`, which is `false` until SQLite history exists. Any legacy
JSON receipt file stays on disk and contributes no attempts. An unsupported
history schema produces `could not read snapshot upload receipts`.

Output is newest first in the order attempts were recorded. One page returns at
most `--limit` receipts (at most 500, reported as `ring_capacity`). When older
receipts may follow, the JSON carries `next_before`; pass it as `--before` to
read the next page. Public receipt output replaces source
session ids with a 12-hex SHA-256 prefix and limits snapshot fingerprints to
12 hex characters. Raw source session ids are never stored in receipts.
Request bodies, authorization headers, tokens,
and raw backend rejection details are not included. `device_label` and
`account_binding` use only the user-facing label and binding state already
shown by `ottto status`; raw device, account, user, and organization ids are
never stored. If `server_request_id` is present, provide it to support so the
local attempt can be correlated with the server request. Older backends may
omit the optional `X-Request-ID` header, in which case the field is `null`.

```json
{
  "schema": "ottto.upload_receipts.v1",
  "receipts": [
    {
      "uploaded_at": "2026-09-10T02:54:21Z",
      "outcome": "accepted",
      "http_status": 200,
      "server_request_id": "req-server-01HX",
      "retry_after_seconds": null,
      "source": "codex",
      "device_label": "Test Mac",
      "account_binding": "connected",
      "batch_item_count": 1,
      "accepted_count": 1,
      "accepted_entities": [
        {
          "source_session_id_hash": "7d96706e12ab",
          "snapshot_fingerprint_prefix": "abcdef012345",
          "occurrence_count": 1
        }
      ],
      "unchanged_entities": [],
      "conflict_entities": [],
      "rejected_entities": []
    }
  ],
  "ring_capacity": 500,
  "state_path_present": true
}
```

The private, owner-only history file may additionally retain content-free
request-specific ACK evidence after the existing validator succeeds. This
annotation contains full semantic fingerprints and body-witness hashes,
one-way session/destination identifiers, hashed head references, occurrence
counts, uploaded cache-patch presence, two numeric usage scalars and explicit
retained-coverage limits. It follows the receipt's 30-day retention, and each
receipt retains at most 50 entity records; the history also stores the number
of entities the response named.
It is excluded from public receipt output, local-control responses and
diagnostics bundles. Raw head tokens, session ids, request bodies and
credentials are not retained.

An HTTP success receipt alone does not prove that a request-specific ACK
validated. Even a validated ACK does not prove that local checkpoint saving,
backend publication or customer-page freshness completed. Legacy count-only
responses and missing or truncated proof remain explicitly unproved; private
evidence is diagnostic and never authorizes delivery or a retry.

## Provider Requests

The daemon keeps a local log of every call it makes to OpenAI and Anthropic:
quota reads, sign-in and login-refresh runs of the provider CLIs, and Codex daily
usage totals. Use it to count those calls per day and see why they ran:

```bash
ottto provider-requests
ottto provider-requests --json --since 24h
```

Each call is one JSON line in `provider-calls/YYYY-MM-DD.jsonl` (UTC day) in
the Ottto support directory, readable only by the user:

```json
{"v":1,"at":"2026-10-15T12:00:00Z","provider":"openai","kind":"codex_app_server_quota","trigger":"schedule","account":"01234567","result":"ok","duration_ms":1250,"basis":"subprocess_lower_bound","requests_at_least":2}
```

- `provider` is `openai`, `anthropic`, or `unknown` for a model request whose
  provider the daemon cannot tell. Retained logs can include
  `pi_smoke_prompt` and `claude_smoke_prompt`.
- `trigger` is `schedule`, `explicit_refresh`, `setup`, `startup` or `other`.
  The first status pass after the daemon starts
  is `startup`, and the first pass after the Mac wakes is `schedule`. Older
  retained lines may still show `older_app_compat`.
- `account` is the first 8 hex characters of the account identifier hash, or
  `unknown`.
- `result` is `ok`, `http_<status>`, `timeout`, `exit_<code>` or a short
  error class.
- `basis` is `observed` for an HTTP request the daemon made itself (one
  request), or `subprocess_lower_bound` for a provider CLI run, which makes at
  least `requests_at_least` requests the daemon cannot see. Requests count
  when sent, answered or not; `result` shows how the call ended. A Codex quota
  read through `codex app-server` that started counts three (workspace
  discovery, models and the rate-limits read), or two when the daemon gave it
  that Codex's own bundled model list (`codex debug models --bundled`, saved
  under `codex-probe/` in the support dir), which by Codex's source skips its
  startup model request (modeled, not measured), and one more with the
  detailed read, even when it fails or times out. A read given the list that
  ends, not timed out, without an account answer stops its use until that
  Codex binary changes or the daemon restarts. A sign-in counts one once a
  code was submitted.

Lines never contain tokens, URLs, prompts, emails or provider responses. Days
older than 7 are deleted. A day holds at most 30,000 lines and 8 MiB, and the
directory at most 32 MiB; a day that reaches its bound ends with one
`log_full` line and the summary marks it. Logging is best effort: it never
fails a provider call, and a line it cannot write promptly is dropped.

## Claude Relay Endpoint Mismatch

- `relay_bind_failed`: immediate source warning — Claude telemetry listener unavailable; restart Ottto, then Verify.
- `relay_listener_failed`: source warning after 60 seconds failed — Ottto is rebinding the Claude telemetry listener; if this persists, restart Ottto.

When the relay is connected but approved Claude telemetry settings name a
different loopback port, `ottto doctor` reports both ports. `ottto status --json`
and `ottto doctor --json` expose `relay.last_error.code` as
`claude_relay_endpoint_mismatch`; `relay.state` remains `connected`. The
`claude_local_evidence` diagnostics section includes the same finding.
Canonical local health carries it as a `Warning` blocker with the same code
(owner `source`), so the machine reads `degraded` and the existing machine-health
upload reports it to Ottto the same day. Its uploaded text carries no ports.
To avoid flapping on a restart or rebind, the finding and blocker appear only
once the same mismatch is seen again at least 60 seconds after first sight; the
first agreeing check clears both. The support diagnostics item is not delayed.

This compares current approved settings with the daemon's listener state; it
does not probe exporters or prove that a running Claude process reloaded its
settings. It clears when ports agree or Claude telemetry approval is absent
or disabled. It does not rewrite settings or change account identity.

After a listener failure, the relay re-reads approved settings on each retry
and tries an approved candidate port up to three times using its existing
capped backoff. If all three attempts fail, recovery immediately uses the
old-port, default-port and per-user fallback order so control, health and all
OTLP sources can serve again. A busy approved port can then produce the mismatch
finding above. Without an approved candidate, the fallback chain applies immediately.
Startup retains its existing behavior of falling back if the approved port is
busy.

## Claude Stale Exporter Port

Claude Code keeps its telemetry endpoint for the life of a session. Ottto can
serve up to two older approved candidate ports on loopback, accepting only
`POST /v1/logs`, `/v1/metrics` and `/v1/traces` through the same local export
handler. Control and health routes return 404 on these listeners. A private,
versioned port record retains the newest two previous approvals. On first
approval it seeds once from retained Ottto-owned Claude settings backups,
reading at most the newest ten JSON backups with the existing size and
no-symlink checks. Ports must be in the current user's relay candidate list;
seed discovery does not guess ports or connect to them. Busy ports are skipped
and retried every 60 seconds. Legacy binds first probe IPv4 and dual-stack
IPv6 wildcard addresses, then bind IPv4 loopback. Successful wildcard probes
stay bound through the loopback bind and listen, closing that acquisition gap.
All three binds use `SO_REUSEADDR`: live wildcard or IPv4 loopback listeners veto
the port, while our connected sockets and TIME_WAIT allow immediate replacement.
IPv4 remains available when the probe reports that IPv6 is unavailable.
A port observed as the current approval is removed from legacy ingress; primary
recovery releases that legacy socket before attempting its bind.

Every legacy export rechecks Claude endpoint approval and the listener's live
approval generation immediately before capture. Refused exports return 403 and
store no evidence or successful-request activity. Claude telemetry disable,
default-approval removal and setup opt-out operations invalidate that generation
synchronously and wait up to two seconds for the supervisor to persist
retirement and close sockets. Secondary-account removal
and browser-login cleanup preserve legacy listeners and default approval;
acknowledgement waits never hold the Claude settings lock. Each tick captures
its generation before reading approval, so a concurrent revoke also fences
sockets created later in that tick. A pending revoke also blocks exports and
new/refreshed listener activity until retirement is persisted and sockets close.
Periodic checks retire ports only after two consecutive definite non-approval
reads. I/O errors, missing
settings and truncated or unparsable JSON are unknown: that export is refused,
but listeners/history are preserved and the consecutive-revocation streak resets.
Idle expiry also retires a port. Retirement survives restarts and prevents
re-seeding or reopening until that port is explicitly approved again and then
superseded. The primary listener continues its existing behavior for all sources.
The optional record is separate from existing daemon formats: older daemons
ignore it, and missing fields or unknown extra fields decode without error.
Retirement is persisted before socket closure, with a separate owner-only
`legacy-relay-retired.json` tombstone protecting against replay of a stale main
record after a failed write. A write failure closes legacy listeners and attempts
to remove the stale main record. If both state and tombstone writes fail,
compatibility supervision stops and logs the failure; retirement may be unknown
after restart. Existing atomic-file durability guarantees apply.

A legacy entry retires after 24 hours without a successful OTLP request, starting
when it enters the persisted record even if a busy port never binds. Entry time
and request activity persist across daemon restarts; activity writes are
limited to once per 10 minutes, so a crash can lose up to that much recent
activity and shorten retention. No request content or identity is in the port
record. The primary relay's `/healthz` response includes process-local counts
under `legacy_relay`: `otlp_legacy_listener_bound` (current gauge),
`otlp_legacy_listener_requests`, `otlp_legacy_listener_busy` and
`otlp_legacy_listener_closed` (cumulative counts since process start). Busy means
bind attempts skipped. Closed counts only actually open sockets released,
including on supervisor exit; retiring a never-bound entry adds no close.
With no open sockets the supervisor waits until its next tick or a command.
Live sockets drain up to 16 pending connections per turn. Resource-related
accept failures back off; unusable sockets release for later tick rebind, keeping
recent request activity. Release checks descriptor ownership before closing. Accept
error logs are limited to one line per minute per socket.

Canonical health reports `claude_stale_exporter_port` as a `Warning` owned by
`source`, with runtime authority, while a legacy listener has accepted OTLP
within the last hour in this process. Restart those Claude Code sessions to
reload the current telemetry endpoint. The uploaded warning contains no port
number. It follows blocking account and source findings in the blocker list.
This restores future local evidence; it cannot recover dropped batches
and does not change consent, account attribution or money calculations.

## Common Diagnostics Flow

```bash
ottto status --json
ottto receipts --json --limit 20
ottto doctor --json
ottto diagnostics collect --json
```

If support requests an upload, rerun with the upload flags after the user has
approved the disclosure.

## Checkpointed Hold Settlement Total

The checkpointed-upload log includes a process-lifetime count of settlement
decisions for Rejected pages with non-progressing, restorable local holds.
Recorded Claude account holds are included. It increments before the index
save, so it does not count durable-save successes or unique pages; restarts
reset it.

Claude Desktop census restarts emit a `bounded_traversal_transition` record with
`event: restarting` and `reason: sidecar_census_restart` before discarding an existing
checkpoint. It carries the old `index_generation`, `window_unix_seconds`,
`pending_directories` and `pending_candidates`; no record is emitted without a prior
checkpoint. This is distinct from `retiring` and does not count as census completion.
The store census also reports `max_depth_seen` as a diagnostic scalar; depth never
feeds its error state or an alert.

## Routine census scheduling observations

The `snapshot terminal_census` status line reports the disposition of held
bodies. The `terminal_contract_retry` and `terminal_contract_retry_exhausted`
fields were removed from that line. Ordinary quarantine retry activity appears
in the `quarantine_retry` and `quarantine_retry_body` diagnostics.

The `collector status` line is written after a sent status report when its enabled
flag, `code` or `cause` changed, and once after a start. `cause` follows only a report
that carries a block cause (`code=census_blocked`) and uses the report's words:
`unreadable_events`, `disappeared_files`, `state_loader`, `ownership_incomplete` or
`other`, the first failed check in that order.

Claude, Codex and Pi share these local scheduling observations.
`bounded_traversal_transition` rows with `event: starting` or `event: retiring`
include `recensus_armed` (boolean) and `context_fingerprint` (only the first
8 hex characters of the traversal context digest). Equal prefixes suggest a
matching context, subject to truncated-hash collisions; they are not identity proof.
On starting rows, `recensus_armed` means the new census window is routine. On
retiring rows, it means the next walk in that context is armed as routine.
Complete and clean-follow-up retirements arm that next walk. When a Codex walk's
census-complete page read a joined or tiered file, its complete retiring row is
written at the end of the pass, after the group capture. Terminal-unhealthy
retry starts become routine only for file-level problems: `walk_loss` must be false
(no metadata/directory loss or unattributed unreadables), with no directory cap,
rejected symlink or watcher overflow. Open/read failures and disappeared files remain
eligible. Retry arming needs no same-process evidence: after a restart or upgrade,
a kept terminal-unhealthy traversal's first eligible retry walk is routine under those
conditions. A context-change start stays non-routine. Watcher-overflow,
parent-resolution and sidecar restarts do not arm a walk. The active marker stays
process-local and is not restored when resuming an unfinished walk from a checkpoint.

Retry and follow-up walks are estimated to finish census about 25–45 minutes later
at routine cadence; this is not a bound. Continuous arrivals can extend completion;
nothing is dropped. Unhealthy retries have no give-up limit and their backoff delay
is capped at one hour; walk time and the next eligible pass can add further delay.
Source-generic transition tests cover Claude, Codex and Pi; end-to-end upload tests
through retry and follow-up walks cover Pi only.

Completed native scan pages carry `routine_recensus`, `page_file_limit_hit`,
`pending_work` and `first_read_progress` booleans on `native_collection_page`.
`pending_work` means queued directories or candidates remain. The file-limit
pacing decision is `page_file_limit_hit && pending_work && !routine_recensus`; a
resident deferral can still request pacing independently. `first_read_progress`
means the page recorded a selected census read of a file new to the index, or a
listing tick consumed queued directories and left census directories queued.
During a source's first backfill, `first_read_progress && pending_work` also
requests the existing paced pass unless the census completed on that page or the
pass is a routine re-census. A re-read of a recorded file, a failed or deferred
read and a page that read and listed nothing new do not. A page whose selected
files are all skipped waits the ordinary cadence. These observations add no
timer or trigger.
No full fingerprint, path or key is emitted, and none of these fields enters uploads.

## First-read recency tiers

During a new destination's first import, Claude, Codex and Pi read their
history in recency tiers: files active in the last day (24 hours before the
first census end) first, then 3, 7, 14 and 30 days, then the rest of the
60-day first-read window (the final tier). The final tier's paced passes run
at background QoS at the same pace. Report-only fields:

- The `source_finish` pass carries `first_read_tier_days` while a tier gates
  the source; it is absent at the final tier and when the source is untiered.
- The `source_finish` pass carries `tier_pulled_family` and
  `tier_pulled_folder` when its pages selected Claude files older than the
  tier: the first counts those selected through a path family pull (a member
  of the family is read or in the tier), the second the mains selected
  because a read copy in their folder disclosed an unproven prefix. Both
  count selections, not reads, and are absent when zero.
- Terminal scan status carries the optional `tier_ready_cutoff` next to
  `first_read_cutoff`: the source's first census end minus the days of the
  highest completed tier that the source finished itself, as UTC
  milliseconds. It is absent before the 1-day tier completes, until a source
  that joined late, returned from a stop or recovered from a failed pass
  finishes a tier itself, after the source's import completes and for
  untiered sources, and never sent without `first_read_cutoff`. Check-ins
  omit it.

A deferred file stays queued and owed; it is counted in pending and skipped
census counts like any queued file. None of these fields enters uploads.

## Idle passes of a settled source

A pass the walk gate held logs `walk_idle=true` at the end of its
`snapshot terminal_census` line, with `census_complete=false` and no scanned
files. It sends no status receipt, so the last walk's receipt, loss disclosure
and manifest stay current; check-in beats keep them fresh, and while a record is
armed the cycle-start beat carries no scan start. Nothing was read, uploaded or
saved. A hint, a listing request, a changed input, a failure, an account switch
or a restart makes the next pass walk, and a settled source still walks at
least once every listing interval (three hours). Codex home side files are not
inputs: a change to them waits for the next walk.

Each pass that starts a walk instead of resting
emits one `local_resources` point with stage `walk_gate` and a fixed-enum
`rest_veto`: the first condition that failed, in the gate's order. The values
are `uncovered` (no live watcher over every root), `upload:<kind>` (owed
upload or cycle work: `backfill`, `reoffer`, `fresh_index`, `copy_prefix`,
`ack_capacity`, `cache_heads`, `context_resend`, `head_conflict`,
`identity_503`, `quarantine_retry`, `reason_reoffer`, `quarantine_due`,
`continuation`, `telemetry`), `gap` (no pass within the pass gap, including
the first pass after a start), `key:<input>` (the first gate input that moved:
`scope`, `index_path`, `context`, `replay`, `hint`, `policy`, `upload_context`,
`telemetry`, `launch_inbox`, `sidecar_epoch`), `generation`, `backstop`,
`owes:<kind>` (index debt: `persistence`, `unsettled_upload`, `decode_hold`,
`account_hold`, `authority_quarantine`, `authority_correction`,
`growth_claim`, `file_debt`), `cleared:<why>` (the record was dropped by a
`hint`, a `listing` request, `disabled` collection, a `window_zero` stop, an
`account_switch`, `walk_all`, a `failure`, a `resumed` source or an
`idle_page_walked`) and
`no_record`. A rest the gate allowed but the scan's sidecar or census health
check refused reports `health`. Passes inside a walk and resting passes emit
nothing. A finish that retires a walk emits one `walk_gate` point with `arm`:
`armed`, or `not:<why>` (`unsettled`, `upload`, `telemetry_unread`,
`owes:<kind>`, `no_start`, `key:<input>` for an input that moved during the
walk, or `generation`; a retiring finish that exits before arming reports
`entity_deferred`, `entity_refused` or `receipt_failed`; one whose terminal
receipt read a zero window reports `window_zero` and clears the record).
Counts and enum names only.

A pass that starts a walk while cache heads are pending emits a second
`walk_gate` point, whatever its `rest_veto`, with counts of those rows, one
row per file: `pending_cache_heads_total`; `pending_cache_heads_headless` (no
session of the row holds an accepted head yet); and
`pending_cache_heads_oldest_unchanged_hours` (the most whole hours since any
row's indexed file last changed; 0 when no row's file is indexed). The ledger
keeps no pending-since time, so the hours are a clue to a row's age and not a
measure of it: a row recorded on an old file reads old at once, and a row
whose file changed again reads young. Hours that keep rising from one reading
to the next while the total holds point at rows that do not settle.

`bounded_traversal_transition` rows carry the walk's counts, including
`listing_changes_without_hint`: changed files a listing queued that no watcher
hint announced. `listing_changes_by_class` splits that total into six rows of
`[first, repeat]` counts, in this order: Claude main transcripts, Claude
subagent transcripts, Codex live rollouts, Codex archived rollouts, compressed
Codex rollouts and Pi sessions. `first` counts a file's first sighting in the
walk's generation and `repeat` a later one. The cells sum to the total. The
field is report only and is omitted while every cell is zero.

## Prior Held Family Observation

A `bounded_traversal_transition` row with `event: starting` includes
`prior_held_family_roots` and `prior_held_family_set_digest`. For Claude, a
known valid persisted `claude_full_rearm_progress.held_family_roots` scope
reports its count and the first 16 lowercase hex characters of SHA-256 over
its sorted, concatenated, fixed-width canonical root digests. Only those
already-persisted digests are hashed; no raw root, identifier or path is read
or emitted. Equal observations suggest the same held-family set, subject to
truncated-hash collisions; they do not prove the same individual entity.
Unknown, empty, malformed or over-cap scopes, and other sources, report count
zero and a null digest. Null does not prove the absence of holds.

This local diagnostic observation adds O(held roots) work per start, constant
scratch space and no persisted state. Hold-reason observation below uses the
existing classification/commit branches, without another index scan. Both
observations stay local and never enter wire payloads or uploads. The reason
counters are counts-only; the set digest is a content-free aggregate of
canonical digests, not collected content.

## Claude Re-read Attribution Counters

Schema 2's existing `native_collection_page`
record can include two sparse, counts-only objects for `source: claude_code`:
`counts.claude_reread` and `counts.retained_cache_page_events`. A
`native_collection_page` for any other source can carry
`counts.retained_cache_page_events` only. Missing keys
mean zero events in that observation. Counters saturate at `u64::MAX`. They
add no wire fields, collected data kinds, persisted state or transcript reads.
No paths, identifiers, fingerprints, bodies or content are emitted.
Two sparse scalars ride the same counts: `link_scrape_bytes`, the text the
always-on link scrape tokenized, and `links_over_limit`, links left off an
upload because their value exceeds the receiver's 512-character limit.

Collection counters cover initialization and all cooperative steps of one page,
including steps before a pause or a move to another worker thread. Additional
collection records cover preparation (including load normalization) and
post-collection finalization/save. These are disjoint event intervals: sum their events for the
page; neither object is a gauge or a count of distinct files across pages.
Nested operations, other sources and other threads cannot contribute to the
active interval. Abandoned collection pages have no completed collection line.
The same collection stage reports nonzero preparation/save events after work,
including early preparation failures when no page is collected.

A due terminal that skips whole-index re-arm can additionally emit
`counts.rearm_veto_ignored`, a sparse object with the closed keys
`withheld_account`, `evidence_gap`, `requests_refused`, `identity_refusals`,
`invalid_rows`, `duplicate_rows`, `client_mismatch`, `multi_root_claims`,
`proof_failure`, `reconstruction_failure`, `missing_inputs`, `rebuild_failure`.
Each observed reason increments once per skipped terminal, including reasons
accumulated on earlier pages of that census window. This is the canonical
selected refusal, not every hypothetical failure in malformed evidence.
Nonterminal, non-due and re-arming passes do not increment these counters.
`counts.rearm_fingerprints_preserved` counts nonempty Claude file fingerprints
that survive every independent clearing condition on those skipped terminals;
already-empty or independently cleared entries are excluded. It is not a count
of distinct files across terminals. Window changes reset the process-local
reason mask; the existing page scope/merge carries published counts.

These are scheduling diagnostics, never proof or attribution. Request refusal,
identity refusal, proof, input-consistency and rebuild classes can read native
facts as well as telemetry. Native transcript duplicates retain a structural
veto even under an unrelated invalid family. A stable native copy keeps vetoing every due terminal by design.
`counts.rearm_structural_native_duplicate` counts due closed-fence terminals
where this native-duplicate veto is present (other vetoes may coexist). It is
sparse, saturating and count-only. Unique appends and unique new
sessions/members do not enter a scheduling projection: no such
projection is added. Telemetry duplicate rows/multi-root claims alone do not
activate this native veto. Strict loader/read-health failures remain retryable even when their malformed rows would also fail a
semantic reducer. No extra reader, output stream or persisted diagnostic state
is introduced.

The three terminal scheduling fields (`rearm_veto_ignored`,
`rearm_fingerprints_preserved`, `rearm_structural_native_duplicate`) are emitted
only on the existing `native_collection_page` carrier. The fold follows scan
collection, so a terminal with nonzero scheduling counts emits an additional
row with `scanned_files: 0` and `semantic_noops: 0`. This row reports only the
terminal delta; it does not drain identity, money or record-cap observations.
The comparison carrier omits these fields to avoid counting them twice. Sum
counters rather than treating diagnostic row count as a page/file count.

`claude_reread` contains these closed keys:

- `restored_empty_held`, `restored_nonempty_held`, `restored_empty_sibling`,
  `restored_nonempty_sibling`: `committable_subset` replaced a working entry
  with a nonempty parsed source fingerprint by its previous entry. Empty versus
  nonempty describes the **previous** fingerprint. Held means a decode hold or
  an entity/head in the caller's local hold set; sibling means neither. Existing
  empty working debt and keys without a previous entry are excluded. A restored
  previous nonempty fingerprint can equal the working fingerprint.
- `held_reason`: sparse counts under the closed labels
  `authority_unbound_revision`, `authority_correction_pending`,
  `account_hold_unrecorded`, `not_restorable`. The first three count held
  snapshots in the existing progress-blocking classification: missing or
  mismatched revision/witness evidence or an invalid/unbounded authority record
  (including failed contract, fingerprint-shape, failure-count or deadline
  checks); a RetryPending record with a correction grant; or an account deferral
  without its durable disclosure. The correction
  label wins when that branch rejects the record before checking its witness or
  member revision. Missing revision or record/witness pair is unbound.
  `not_restorable` counts completed commit attempts whose non-progress-blocking
  holds fail the existing restore check, once per attempt, not per file.
  Bound authority holds and recorded account deferrals add no reason. These
  counts sit beside the restore counters but are not a partition of them:
  snapshots, file keys and commit attempts have different units. They change
  no hold, selection, money, census, checkpoint or upload decision.
- `sibling_exact_incidence_only`: subset of sibling restorations rejected by
  the early exact-entity incidence branch whose legacy head/equality fallback
  would have admitted them. This records the branch, not proof of settled body
  equivalence, acceptance or permission to advance the checkpoint.
- `owned_start_calls`, `owned_start_cleared`: corrective owned-start reparse
  clear calls and actual nonempty-to-empty transitions.
- `account_reproof_calls`, `account_reproof_cleared`: invalid account witness
  reproof clear calls and actual nonempty-to-empty transitions.
- `retry_admission_offered`, `retry_admission_cleared`: existing indexed members
  in the actually offered oversized-family contiguous prefix, and actual
  nonempty-to-empty clears.
  This family reserve is distinct from the transcript file byte cap.
- `authority_normalization_cleared`: nonempty-to-empty transitions while dropping
  unbound authority records on working load/save. Discarded CAS probes are
  excluded, matching the existing authority-drop totals.
- `history_permitted_not_stamped_not_accepted`, `_telemetry_unread`, `_held`,
  `_other`: upgrades the history gate permitted on this page that did not stamp
  the active revision. `not_accepted` stamped but a partial save kept the
  committed entry; `telemetry_unread` and `held` were held after the permit
  (unread telemetry; the stop latch); `other` finalized below the active
  revision for any other reason (incomplete parse, decode or local hold).
  These concern the history-upgrade gate, not request identity.
- Removed with the identity permit (contract 5 always on): the gauge
  `stamped_without_permit`. The local money mark it counted
  (`STAMPED_WITHOUT_PERMIT`, 64) is no longer set or cleared; stores that carry
  it keep decoding it, and nothing reads or replays it. Files stamped while the
  permit was off are not re-read for identity: they gain identity tags on their
  next real content change. User effect: such sessions may show no
  subscription until then.

`retained_cache_page_events` keeps its name but carries only the content-free
page counters that share `process_retained_cache_lifecycle_totals`' event keys:
`prefix_excluded_bodies`, `prefix_tag_clears`, `pi_cost_refused_overflow`,
`pi_cost_precision_rounded`, `pi_fork_copies_skipped_entries`,
`pi_fork_copies_skipped_tokens`, `codex_non_default_thread_tier`,
`usage_iteration_model_differs`, `usage_unknown_numeric_key` and the OTLP skip
counters below. Unlike the
process totals (cumulative, cross-source, labelled `unknown`), these are exact
deltas from that source's page.

The in-memory reduction cache is gone: every continuation loads its stored
Tail state, counted by `tail_db_loads` (reuse is `tail_db_loads.hit`). Its
keys are no longer emitted: `take_*`, `insert_*`,
`cursor_reservation_entries_evicted`, `copy_refusal_*`, `clear_*`,
`retention_*`, `insert_count_entries_evicted`, `insert_byte_entries_evicted`,
`reinsert_failed`, and in `sampled_acquisition.acquisition_admission`
`cache_lookup_miss_unknown_origin`, `retained_entry`,
`retained_entry_rejected_by_eligibility` and `comparison_target` (it never
matched).

All diagnostics are best-effort local stderr observations. Their counters never
feed collection, proof, save, memory admission, account attribution or upload
decisions. Scopes and counters use fixed integers and inline storage, with no
new locks, heap allocations, event history, lookups or background work.

### Stale-start carry rejection histogram

By design, `stale_carry_rejection_counts` rides the plain census re-arm stderr
line, separate from the `local_resources` records.

The existing local text line beginning `local snapshot census re-armed stale
Claude request evidence:` appends `stale_carry_rejection_counts={...}`. This is
**a text-line suffix**, not a new `local_resources` field or a wire field. The
JSON object has eleven fixed `u64` keys, including explicit zeros:

- `provenance_or_context`: retained provenance rewind or missing same-context
  admission prevents this carry route. Valid legacy full-rearm-window carry
  remains eligible through its existing separate route.
- `contract`: missing identity contract or its changed latch.
- `accepted_ledger`: accepted ledger version/reconciliation is not current.
- `upload_context`: retained and active upload context differ.
- `window_scratch`: active full-rearm window's combined Fix 2/C1b scratch price
  refused, selecting the existing empty-carry fallback.
- `ordinary_scratch`: selected ordinary carry scratch or streaming structural
  admission refused.
- `member_evidence`: membership, body/ACK, pending, legacy/fence or evidence
  qualification refused after earlier route admission.
- `cancellation_funding`: the selected cancellation price refused.
- `reserve_allocation`: an actual member/replay vector reservation failed.
- `eligible_before_funding`: roots that passed member/evidence qualification
  before the selected route's cancellation reservation. Streaming pre-prices
  cancellation before member qualification, so an early refusal can have zero
  observed eligible roots; this is not a claim that no root could qualify.
- `final_carried`: final carried roots after both cancellation funding passes.

Counts are captured immediately before the existing stale-start fingerprint
clear and appended where the existing re-arm text line is emitted. A resumed
page, cadence wait, or start that emits no such line adds no log write or JSON
serialization. These fixed counters add no retained graph, root history or
extra source walks. Structured traversal-transition rows and their size budgets
are unchanged. Integers saturate; no tokens, paths, sessions, hashes or content
are included.

Each stale root has one first rejection on its selected route or a final carry:
the nine rejection buckets plus `final_carried` sum to the line's pending-family
count. Window scratch is checked before entering ordinary carry; within an
ordinary start-admission refusal, precedence is context, contract, ledger,
upload context, then remaining legacy/member admission. A successful streaming
alternate rescues ordinary scratch refusal. Failed whole-set/batch probes are
discarded when a smaller batch succeeds; uncovered/deferred roots retain the
first whole-set capacity refusal, while selected roots use their actual outcome.
An existing admission cursor's whole-set deferral counts as structural scratch
refusal. This describes carry admission, not unique families over multiple
starts, proof completeness, actual rereads, or permission to change checkpoints.
Capped roots retain their earlier carry rejection and cannot be counted again
if the final combined cancellation funding refuses them.

### Claude Contract Debt Counters (schema 2 additive)

The existing `native_collection_page` carrier
also includes sparse, counts-only `identity_contract_transition`
(`from_empty`, `to_empty`, `collector_e2_grouping`, `mid_traversal_placeholder`)
and `identity_contract_latch` (`set`, `cleared`). The existing synchronous
preparation, collection and finish scopes own these deltas: merge disjoint
scopes, never sum a repeated scope twice. Relay-token and activity-hint errors
retain the last contract and reach the existing early collection/unwind carrier,
including when no page is collected. There is no new event stream or wire
check-in payload.

Contract 5 is always on for Claude Code: every Claude cycle captures markers
and builds identity evidence, and the activity hint's
`session_request_identity_contract` token is decoded but never read. The
per-cycle `request_identity_permit` counters (`permitted`, `denied`,
`fetch_failed`, `hint_failed`) are removed with the permit. A Claude cycle
always records the full contract, so `to_empty` no longer occurs; `from_empty`
counts the one transition of an install that ran without the permit. That
transition sets the latch but re-owes no history. Its latch re-arms at one
complete census terminal only (the first one under the recorded contract
behind a fence that stays closed; persisted as the full-rearm progress's
`contract_cutover` state; census, evidence-gap or restart flips never repeat
it), and that terminal's structural record carries over to the new contract,
so the cutover forces no whole-index re-arm. `contract_cutover_rearm` (`runs`,
`files`, `bytes`) counts that terminal and every family file it re-armed (an
upper bound: the count includes files that other rules re-arm at the same
terminal).

Transitions count observed state changes, not repeated observations of the same
placeholder. `mid_traversal_placeholder` counts entry into and exit from a
placeholder, including recording the actual contract at a genuine start.
`set` / `cleared` count in-memory false-to-true / true-to-false observations;
a partial save can retain the durable latch through its existing OR rule.
Decode containment setting the latch is outside these observation counters.
`deferred_by_contract_debt` counts finally funded families once per traversal
start, summed only when multiple starts occur in one page. Deferral keeps
correction debt and the old census window; it grants no current projection,
identity, ownership or duplicate-fence proof. Unknown or sweep-wide settlement
debt refuses deferral. The upload-context mismatch veto remains unchanged.

`traversal_context_change` counts comparisons with the process-observed retained
traversal's start: `backfill_changed`, `active_upload_context_changed`,
`policy_changed`, `attribution_available_changed`, `attribution_epoch_changed`,
`cache_capability_changed`, `replay_changed`, `roots_changed`. Each comparison
may increment multiple components. The first observation in a process, an
unobserved retained traversal and an unavailable component are unknown and
increment no change counter. Epoch differences require both epochs available;
availability has its own counter. Ordered roots are compared through a
domain-separated SHA-256 digest with length-prefixed normalized path bytes, so a same-count
replacement or reorder counts. Diagnostics retain no root paths.
`root_count` is the most recent comparison's gauge, including zero. These process-local observations do not
persist or affect decisions; no roots, paths, keys, namespaces, hashes, token
values or body contents are emitted.

The deferral count includes newly classified storage-only singleton deferrals;
those retain custody without granting carry or proof. Under contract debt the
existing stale-carry `contract` rejection bucket also includes member-evidence
refusals. While a placeholder is stored, a contract change cannot be
classified into `from_empty`, `to_empty` or `collector_e2_grouping` from that
unknown prior contract.

### Restore Provenance (schema 2 additive)

Completed `native_collection_page` records can include
`counts.full_causes.restore_outcome.miss.<class>` for every source: saturating
u64 counts, scoped to that page, of files read without a Tail load, by the
class below. A Tail load's outcome is counted by `tail_db_loads` instead; reuse
is `tail_db_loads.hit`, with no `restored` alias.

Zero fields and an empty `full_causes` block are omitted. An absent miss
class means zero attempts of that class, not a disabled store.
`sampled_acquisition: null` retains its existing unavailable meaning.
A pre-acquisition guard hold is not a restore attempt and adds no count here.
Retries count again; a cooperative yield does not recount a completed decision.

Miss keys are fixed, content-free class labels: `no_entry`,
`ineligible.history_owed`, `missing`, `unavailable`.

## Pi reported-cost parsing

Pi cost fields use checked decimal arithmetic and an inclusive $100,000 ceiling
per field per source record. Negative values, including numeric or string `-0`,
and malformed fields remain Unknown. Arithmetic overflow or a value above the
ceiling also remains Unknown, preserving valid sibling fields. Strings retain
their original decimal lexeme; JSON floating numbers use serde_json's shortest
round-trip f64 representation because their original lexeme is unavailable.
Integers remain exact.

More than twelve fractional decimal places after applying the exponent rounds
half-to-even to picos. `pi_cost_precision_rounded` counts each accepted field with
that precision, including trailing zeros and values rounded to zero. It measures
lexical source precision, not an anomaly: Pi computes costs with floating point,
so their decimal representations often carry more than twelve fractional digits.
`pi_cost_refused_overflow` counts each field refused for arithmetic overflow or
the ceiling, including a sub-pico excess above it. A string lexeme whose digits
overflow checked `u128` arithmetic also counts, even when its mathematical value
is in range; that field safely remains Unknown. Other invalid fields do not increment
these counters.

Both counters are cumulative saturating process totals in the lifecycle registry,
reported through `process_retained_cache_lifecycle_totals`. There is no labelled
log line or per-line diagnostic emission. Counts are per observed usage line,
before response deduplication, timestamp drops and token-field validation;
rereads count again. Shape probes do not count. These are observations rather
than retention failures.


## Codex non-default thread tier

`codex_non_default_thread_tier` in `process_retained_cache_lifecycle_totals`
counts each `thread_settings_applied` line whose `service_tier` is `fast`,
`priority` or `flex`. Rereads count again. It is a cumulative saturating
process total with no labelled log line and no path or session id. It never
affects money.

## Claude usage iteration on another model

`usage_iteration_model_differs` in `process_retained_cache_lifecycle_totals`
counts each Claude usage line with a `usage.iterations[]` entry whose `model`
differs from the line's model (a refusal fallback's declined first attempt, which
is billed at the line's model); rereads count again. An advisor iteration
(`"type": "advisor_message"`) is not counted: the advisor tool's sub-inference is
priced under its own model, on a row with no request of its own. It is a
cumulative saturating process total with no path or session id, and it never
affects money.

## Claude usage keys the parser does not read

`usage_unknown_numeric_key` in `process_retained_cache_lifecycle_totals` counts
each numeric key the Claude usage parser does not read, in `usage`,
`usage.cache_creation`, `usage.output_tokens_details` and the same three levels of
each `usage.iterations[]` entry. Non-numeric values and deeper objects are not
counted. A non-zero value means a new numeric usage field is not reaching money.
Counts are per parsed usage line, not per unique request; rereads count again. It
is a cumulative saturating process total with no key name, path or session id,
and it never affects money.

## Claude forced-family seeds

The Claude `native_collection_page` line carries, nonzero only,
`forced_family_seeds` (path twins whose own candidate decision selected them,
one per twin, keyed by that `CandidateParseReason` label, `other` for a Parse
without one, or `identification_failed`, and again as `root_member` or
`child_member`), and in `page_selection` `forced_family_roots` (distinct roots
those twins forced), `forced_family_members_pulled` (family paths the closure
for every forced root names: the ones it adds and the ones already on the page)
and `forced_family_member_scoped` (distinct roots read only as their own homes:
every seed of the root is an identified root copy and its other copies are
unchanged and verified, so its subagents keep their own decisions). Counted after
selection since the previous Claude page; counts only, no ids or paths; they
never affect selection or money.

## Codex byte-budget pacing

The Codex `native_collection_page` line carries `page_byte_budget_hit: 1` in
`page_selection` when the page put a file back because a page byte budget was
spent. During a first backfill, such a page with queued work requests a paced
pass. It never affects selection or money.

Completed native pages also carry a `first_import_default_qos` boolean: the
pass ran a paced request made during the source's first import while on AC
power, so it kept the thread's default QoS instead of background QoS. Battery,
Low Power Mode and unknown power behave as before, and paced passes requested
after the first import stay at background QoS. The reason is held in memory
only; it changes priority, never selection or money.

A Codex selecting page may read more decoded singleton bytes than an ordinary
page (`PAGE_TOTAL_FACTOR`, currently twice) while Codex's first import for the destination is pending and no
other granted source is importing for it (a Full replay of a completed
destination is not a first import). The 64 MiB per-file threshold that sends a
file to the resumable cursor, the cursor's own allowance and the context-read
room do not change, and continuation pages stay ordinary. Such a page carries
`codex_first_import_page_total: true` on its `native_collection_page` line; the
key is absent otherwise. The flag is held in memory only; it changes which page
reads a file, never money.

## Claude OTLP spans and relay requests: stored and not stored

These `process_retained_cache_lifecycle_totals` counters tell a request Claude
Code never reported apart from one the daemon received and did not keep. A
`claude_code.llm_request` span stores no ownership row when it carries
`success=false` (`llm_request_span_success_false`), no session id
(`llm_request_span_missing_session_id`) or no start time
(`llm_request_span_missing_start_time`); other span names are not counted. The
local relay counts connections refused at its concurrency limit
(`otlp_relay_busy_503`), malformed HTTP requests (`otlp_relay_bad_framing_400`,
also one `bad_framing` log line), Claude exports acknowledged while Claude
collection is off (`otlp_relay_collection_disabled`) and bodies with an
unsupported content encoding (`otlp_relay_unknown_content_encoding`). The
local relay also counts evidence rows it accepted (`otlp_relay_appended_rows`)
and their encoded bytes (`otlp_relay_appended_bytes`), counted when the request's
rows are appended to the shared relay journal, before the exporter is answered,
with no fsync. Counts only: no ids, paths or payload content, and they never
affect usage or cost.

The relay appends each request's rows to one shared journal file under
`local-otel` instead of to each session's evidence files. A drain moves them to
the per-session files, in arrival order and one append per file: at daemon
start, at each scan start, and inline when a request takes the journal 16 MiB
past its length after the last drain (scans stalled; nothing is refused or
dropped for size). Rows a drain could not move set that length, so a refused
backlog never drains on each request. A drain first renames the journal to a
new numbered `prev` file (`claude-code-relay-journal.prev.<n>.jsonl`), with no
copy, and keeps each `prev` file until a drain at least a minute
after its own rows reached their per-session files, so rows keep an on-disk
copy until those writes have been written back. That drain removes it, also
with an empty journal, so frequent drains never grow a `prev` file and an idle
one lives about one scan interval. While an earlier `prev` file is still kept, a
drain syncs the new one before it answers again. The first drain after a start replays every
`prev` file, oldest first (the single `claude-code-relay-journal.prev.jsonl` an
earlier release kept comes first), then the journal.
Readers read only the per-session files, after a drain. A replay or a crash
mid-drain can copy rows twice; the readers drop identical rows. A torn line
from a crash mid-append, in the journal or a per-session file, is ended before
the next append and never joins a full row: text after the last newline is
padding only when it is all whitespace. Retention holds a session's files while
the journal or a `prev` file holds one of its rows, so a later replay never recreates
files retention removed. Rows a per-session file refuses wait in the journal
until that file accepts them, and only that session's files stay held. While
they pass 32 MiB, each drain emits one `local_resources`
`otlp_relay_journal_kept_alarm` point with `otlp_relay_journal_kept_rows` and
`otlp_relay_journal_kept_bytes`, like the other local alarms; the rows are kept.
A notice for the
telemetry-only path is taken when a row is captured with notices active and
delivered when its rows reach the per-session file. The walk gate of a settled
Claude source binds both the accepted row count and the drained row count, so a
row accepted after one scan-start drain wakes the pass that follows the next
drain. `ottto-service snapshot-audit` never drains: with Claude sidecars
supplied and rows waiting in the journal it prints one stderr line that its
input is incomplete, with the waiting row count. The doctor's support
inspection reports the journal's size and the `prev` files' total
(`relay_journal_bytes`, `relay_journal_prev_bytes`); the stores it samples hold rows as of the last
drain.

The same `process_retained_cache_lifecycle_totals` row carries these cumulative
writer counters in `counts` (all sources; the row's `source` is `unknown`):

| Field | Measurement |
| --- | --- |
| `{claude,codex,pi}_sqlite_pager_wal_page_bytes_cumulative` | Per verified state-store source: SQLite `SQLITE_DBSTATUS_CACHE_WRITE` pages multiplied by the 4096-byte page size already verified at connection setup. In WAL mode these are pager writes to the WAL, not checkpoint writes to the main database. |
| `upload_history_sqlite_pager_wal_page_bytes_cumulative` | The same pager/WAL page measurement for the upload-history connection. |
| `sqlite_tempbuf_spill_bytes_cumulative` | Remaining SQLite `SQLITE_DBSTATUS_TEMPBUF_SPILL` bytes after resetting `CACHE_WRITE`, across the same verified state-store and upload-history connections. In SQLite 3.54.1 this remainder is external-sort temp-file bytes only; ephemeral intermediate tables and statement journals are in neither counter, so a low value does not rule out other TEMP file writes. |
| `sqlite_checkpoint_reported_pages_cumulative` | Sum of the checkpointed-frame count each existing state-store WAL checkpoint call returns, including partial/busy results. Each call reports every frame backfilled so far in the current WAL, so a PASSIVE call re-reports frames an earlier call already copied: this is a sum of reported frames, not bytes copied. Successful TRUNCATE can return zero. The sum is neither an upper nor a lower bound on copy-back; upload-history automatic checkpoints are not included. |
| `sqlite_checkpoint_logical_write_bytes_cumulative` | Process `ri_logical_writes` (`proc_pid_rusage`) delta across each state-store WAL checkpoint call (PASSIVE and idle TRUNCATE), plus the upload-history daily TRUNCATE. Process-wide: other threads writing during the call are included, so it is an upper bound on the checkpoint's own writes. macOS only; zero elsewhere or when either read fails. |
| `erasure_vacuum_logical_write_bytes_cumulative` | The same process logical-write delta across each erasure (Purge) VACUUM attempt, including its TRUNCATE checkpoint, the `VACUUM INTO` copy and its validation, whether or not it publishes. Also a process-wide upper bound; macOS only. |
| `shared_cache_helper_write_bytes_cumulative` | Payload bytes from successful complete writes through `write_json_atomic` and `replace_json_cache`. Counts temp-file writes before rename, even if rename later fails; does not mean all status persistence. |
| `json_cache_write_bytes_cumulative.{active_sessions,context_footprint,mcp_inventory,codex_prelude_footprint,upload_policy,other}` | The same helper payload bytes split by a fixed cache kind that each caller names; `other` is for callers outside that list. A fixed map: no paths or ids. Each write adds to the total before its kind, so the kinds sum to at most the total in one row. |
| `otlp_relay_appended_bytes` | Existing cumulative encoded row bytes the relay accepted, counted at the journal append; the same bytes later land in the per-session files. |
| `otlp_relay_journal_appends_cumulative` | Successful relay journal writes: one per request that stored at least one row. |
| `otlp_relay_journal_drains_cumulative` | Drains that found a non-empty journal. |
| `otlp_relay_journal_drained_rows_cumulative` | Rows a drain appended to their per-session files. |
| `otlp_relay_journal_skipped_lines_cumulative` | Journal lines a drain skipped and did not copy: a torn line left by a crash mid-append. |
| `otlp_relay_journal_drain_ms_cumulative` | Wall time of non-empty drains, in milliseconds; the relay waits on the append lock meanwhile. |
| `otlp_relay_journal_drains_ge_1s_cumulative` | Non-empty drains that took one second or more. |
| `otlp_relay_file_appends_cumulative` | Successful per-session evidence file writes: one per evidence file per drain, each extending that file. |
| `otlp_relay_append_handle_opens_cumulative` | Evidence file handle opens: first use and every miss after eviction, file replacement, the per-cycle handle release, or on every append when no handle cache is available. |
| `otlp_relay_append_gap_{lt_1s,1_5s,5_30s,30_120s,ge_120s_or_first}_cumulative` | Per successful file append, the time since the previous append through the same cached handle, in fixed buckets (lower edge inclusive). An append through a newly opened handle (first use, eviction or release) counts as `ge_120s_or_first`. Kept in memory with the handle; no new state. |

State-store pager counts are read and reset at the existing maintenance cache
sampling boundary and before connection replacement or drop. Fixed field names
come from the verified store identity, independent of the legacy maintenance
row's blanket source label. Relaxed, saturating process totals carry sampled
bytes across VACUUM publication, COMMIT reconciliation and later opens, so a new
connection never resets a field. Upload history is sampled before this existing
per-page row under a nonblocking try-lock (busy means retain the last sample),
and on drop. Sampling uses `sqlite3_db_status64`, with no additional SQL.
SQLite 3.54.1's [status counters](https://sqlite.org/c3ref/c_dbstatus_options.html)
overlap through TEMP-table pager writes; resetting `CACHE_WRITE` before
`TEMPBUF_SPILL` removes that overlap, so readers may ADD this spill counter to
the pager bytes.
macOS charges each small file-extending append a fixed cost of about 13-24 KB
of writes, so the relay gap histogram shows how many per-file appends a
per-file or shared batching window could merge.
File writes add one relaxed saturating atomic update through the existing
counter helper, without allocation; pager/spill sampling adds two status reads
and relaxed atomic updates per connection boundary, without new threads or
timers. The existing counter helper also feeds active page diagnostics. Each total is a
separate relaxed observation, not an atomic snapshot of all writers.

These are payload attribution diagnostics, not process logical-write totals.
Uncovered, apart from the two upper-bound logical-write deltas above:
cumulative checkpoint bytes (including WAL epochs and TRUNCATE), VACUUM output,
stderr/log writes (measure log-file growth separately),
account-store writes, unpublished imports, failed opens, recovery/rollback,
headers, shm and metadata. Failed partial file writes are not counted; SQLite
defines its page-write counter as unspecified after write errors. Compute the
residual against process `logical_writes` offline, without assuming a disjoint
or exact sum. Difference only observations from the same process lifetime;
all cumulative counters restart at zero with the process.

The same row also counts small status files that are replaced whole, by class
(`_durable` or `_pure_cache` suffix on each field):

| Field | Measurement |
| --- | --- |
| `small_file_writes_{durable,pure_cache}` | Files written. |
| `small_file_writes_skipped_unchanged_{durable,pure_cache}` | Writes skipped because the file already held exactly the new bytes. |
| `small_file_write_bytes_{durable,pure_cache}` | Payload bytes of the files written. |

A **durable** file is read back by a restart, an account decision, an upload, a
usage path or a security decision; its writer keeps its own fsync. A **pure
cache** is rebuilt from other state when it is missing or stale; it is written
through a temp file and a rename, without fsync. The skip check opens the file
without following a symlink, takes one `fstat` and compares bytes, so a
deleted, truncated or edited file is written again.

Counted writers:

- Durable: the Claude slot-collection state, and the per-account Claude usage
  cache, read schedule and breaker. These keep their fsync. The per-home Codex
  saved quota is also durable and keeps its existing no-fsync write.
- Pure cache: context posture, the detected-uses cache per source,
  and `machine_icon.json`.

Most durable files carry a timestamp that changes on every collection, so their
writes are real changes and are rarely skipped. Counts only: no paths, kinds or
contents. Only successful writes and skips are counted.

## Compressed Codex reader refusals

The existing `local_resources` carrier emits stage `codex_zst_refused` with
`counts.codex_zst_refused{cause}`: a sparse map of the non-zero, saturating
process-lifetime counters. One line is flushed per Codex pass, only when the
counters changed since the last flush. These count refused attempts, not distinct
sessions, decoded bytes or money. No path or session id is included.

| Cause | Unsupported boundary |
| --- | --- |
| `CompressedReplayNotAuthorized` | Tail/protected-tier replay reopen |
| `CompressedGroupProbeUnsupported` | Group ordering probe |
| `CompressedGroupReadUnsupported` | Initial member, member swap and legacy tee |
| `CompressedPhysicalOffsetUnsupported` | Physical acquisition, cursor and memo offsets |
| `CompressedHeaderUnfunded` | Temporary header inventory/dependency refusal |
| `CompressedCompatibilityUnfunded` | Temporary compatibility/plain-parser refusal |
| `CompressedAdmissionRefused` | Transient decoder reservation or singleton yield |
| `CompressedDecodeFailed` | Invalid or damaged encoded input |
| `CompressedDecodedOverLimit` | An explicitly bounded decoder exceeded its caller’s bound |

These refusals authorize neither discovery nor a decoder. A refusal publishes no
empty or zero-cost replacement body: previous accepted output remains stale, or
usage remains unknown. Raw bounded samples of compressed physical objects remain
legal identity observations; they establish no decoded-offset certificate.

A paid compressed-input decoder reserves the existing SharedCache credit under
retained → cursor before taking the durable Stores leaf lock. It keeps a
fixed admission floor (one 8 MiB primary entry) free
for primary Tail reads and never charges retained bytes twice. When free room is
short and the claim can fit beside the whole cursor state, it reclaims optional
header facts, then releases retained copies, counted in
`cursor_reservation_entries_evicted`. It never drops a suspended proof, join
owner, witness or durable owed state. A released copy can mean one more existing
`state_missing` Full. `decoder_refused_header_occupancy` is no longer counted.
Only one paid decoder is live per process. Full streams use the ordinary decoded-byte
page budget, without an archive file-size cap. A claim that cannot fit evicts nothing.
It or a busy singleton yields `None`, counts `CompressedAdmissionRefused` on
`codex_zst_refused`, and changes no acquisition evidence. The ordinary candidate is
requeued with its census/watcher flags before yielding. No archive reservation,
retry timer, Held queue or separate power/work gate remains.

Compressed `.jsonl.zst` is an ordinary Codex rollout encoding. Plain exact siblings
win before header/body selection, and both encodings use the same mtime age rules;
compressed rollouts keep their original modification time, so they age as the plain file did.
Never-seen old plain and compressed files are skipped equally.
One secure header opener
supplies ownership proof. The inventory has no file-count, directory-count, cache
population or cumulative read-volume cap; optional header facts still use reclaimable
state-memory credit, and the existing per-header recognition bound remains.
`inventory_hold` uses the existing unreadable causes and sampled failed-file counts.
A proven acquisition failure withholds only its dependent ownership set; an unknown
header remains a wildcard over every potentially colliding session. Header/listing
uncertainty still prevents absence-based evidence collection. An owning-header change
holds that pass’s Codex publication until the next pass; a rollout moved while it is being
read is carried on a later pass. Multi-file compressed sessions remain unsupported for
grouped replay.

A proven representation/path carry preserves old logical fingerprints, ACK/context
facts and debt in one prepare-time transaction, using the ordinary graph delta and
Tail save. RAM adopts the destination after COMMIT; ordinary saves keep their
original per-file boundaries. A failed carry holds only its proven owner and counts
on the existing inventory cause. Rename performs no header, sample,
decoder or body read and no POST. A compressed rollout rewritten by the provider as
a new plaintext file is read in full once (counted), as any replaced file is today.
A restart mid-first-read re-decodes the prefix, counted on
`codex_zst_decoded_bytes`; completed stored bodies retry without transcript reads.
Older archive fields and causes within them remain decode-compatible and inert; downgrade
scheduling and zero replay are not promised. Downgrade to 0.1.214/215 may redo one
header attempt per archive; no money effect. Whether an older binary decodes carried
state remains an open risk: the Linux workflow does not run the historical-binary driver.

On close, each body decoder prints `codex_zst_input` on the diagnostics row with
consumed `codex_zst_compressed_bytes`, produced `codex_zst_decoded_bytes` and decoder
thread `codex_zst_cpu_micros`, including failures. Inventory header reads decode
every `.zst` once per walk, so their closes print no row of their own: the Codex
pass flush that prints `codex_zst_refused` also prints one `codex_zst_input_headers`
row, when any header decoder closed since the last flush, with
`codex_zst_header_decoders` (retries included) and the same `codex_zst_*` fields
summed (`codex_zst_decoder_native_peak_bytes` is the maximum). Unlike the refusal
counters, these totals reset at each flush. There is no content or path in these
counts. Callers close the decoder and explicitly release after Stores drops.
Fallback Drop release counts `codex_zst_owner.counts.leaked_release`; it is a
cancellation/unwind safety net. Stores-held debug assertions guard admission and
explicit release, including real durable I/O paths.

Pi fork files exclude copied usage entries whose envelope timestamp is strictly
before their session header time. If the envelope time is absent, the provider
time can establish the cutoff. Entries at or after the header time retain normal
identity and deduplication. Missing or invalid cutoff evidence never proves a
copy; ordinary timestamp validation still applies. Pi has no stored section
until its Tail codec: a fork's `has_parent` and local header timestamp live in
the RAM reduction only. The cutoff never enters logs, diagnostics or uploads.
The `parentSession` value is checked at the header and never retained in the
ledger or included in records, logs, diagnostics or uploads.

The fixed cache lifecycle counters `pi_fork_copies_skipped_entries` and
`pi_fork_copies_skipped_tokens` count physical usage-bearing entries excluded
and their tokens. A copied message/message_end pair contributes two skipped
entries, even though normal pairing would count one request. Counts accumulate
per process and in the existing per-page observer; repeated Full reads count
again.

Historical parent spend is excluded even if its file was never uploaded. Copies
from a machine whose clock ran ahead can have timestamps at or after the fork
header and still count; detecting them needs parent history, which this reader
does not acquire. There is no clock-skew counter. Correcting an earlier inflated
Pi session produces a normal lower-usage revision, without a Claude usage-decrease
marker or an additional history read. A complete fork containing only copied
usage publishes a zero-usage revision; copied usage does not make that read
incomplete. Malformed owned evidence retains normal loss handling.

Pi joins the shared sampled RAM reader. Its `native_collection_page` acquisition
counts report Full, Tail and Unchanged decisions with the actual planner reasons.
Pi inherits the accepted sampled residual: an interior same-length rewrite plus
growth can Tail a stale prefix until the next Full. Pi's writer is append-only,
and its header rewrite reads Full. The shared
`sampled_native_hidden_middle_edit_remains_an_accepted_sampled_residual` test
pins it for Claude Code, Codex and Pi.
Age and clock changes do not invalidate checkpoints, and a checkpoint is never
re-read Full on a timer.
An indexed Pi file that changes without an available RAM reduction reads Full under the shared `state_missing`
planner reason in `sampled_acquisition.page_events.full_reasons`.
A Pi usage ledger has no key cap and is never truncated.

The tag-1 audit-safe bootstrap core is a hard release pair with the grouped
custody and stored-representation binding completion. The first part preserves
main's narrower current-representation binding formula. Grouped Codex members
still have main's index-reset recovery gap there; the paired completion closes
it for every member/alias. Both parts must ship in the same release, in order;
the first is not a standalone recovery-complete release.

## Codex ownership-incomplete causes

The existing `snapshot terminal_census source=codex` line appends nonzero,
count-only `ownership_incomplete_contributions{bucket="<name>"}=<count>` fields.
The labels are closed: the six causes below and `unattributed`, emitted last.
Omitted new fields mean zero in their stated scope. Existing fields keep their
order; no paths, ids, tokens, membership, distinct counts or cap flags are emitted.

Contributions reset at the generation-start marker (`ownership_incomplete_generation_start`).

**Buckets count CONTRIBUTIONS, not distinct files.** Contributions are
generation-cumulative, restart-retained, the same unit as scanner S in
`ownership_incomplete_files`. Both the scalar and buckets are generation-cumulative;
repeated selections, memo replays and holds contribute again. Compare totals across
generation starts: growth means new work, stable means the same work recurring.
This is a contribution comparison, not proof that particular paths are identical.
`unproven_terminal` (U) and any existing account-deferred term added to the public
scalar remain separate from S and the bucket partition.

**First-match precedence: exactly one bucket for each existing scalar addition:**

| Order / bucket | Matching site and contribution unit |
| --- | --- |
| 1. `inventory_hold` | Compound A1/group-preparation refusal: group member count. Incomplete-inventory remaining-singleton clear: remaining candidate count. |
| 2. `other_group_receipt_legacy` | Strict group member count; one per terminal member disclosure or failed tier replay candidate; receipt-cap alias members (minimum one); incomplete joined-replacement alias members; distinct affected keys per legacy-hold invocation. |
| 3. `parent_unresolvable` | Retired: no current build increments it, because no rollout is held for its parent. The slot stays for decode compatibility and reads zero. |
| 4. `created_thread_proof` | One per held parsed rollout in the native-created-thread-only path, including failed parentless A2 conjuncts, after parent precedence. |
| 5. `protected_absent` | Newly missing protected path index keys excluded by the existing traversal residue set. |
| 6. `other_parser` | One per remaining ownership-incomplete parsed rollout. |
| 7. `unattributed` | Last-resort remainder of scanner S without a recorded cause, never U. |

Precedence matches the site/outcome of the individual addition, not every fact
that might apply to its path. Inventory and group exits do not also merge a
parsed-rollout contribution. Held memo replays retain their original cause.
Post-parse legacy holds are separate contributions, not reassignment. No path
membership is retained or consulted. Round 4 removes input-encoding counters too:
the only cause observations retained are contributions; no Absent-parent origin
is inferred. Two original input slots remain decode-compatible but are never
incremented or emitted.

The six classified buckets plus `unattributed` equal S exactly in the terminal
projection. `unattributed` is expected approximately zero by construction:
**nonzero = chase this**. Pre-upgrade checkpoints and an older object-form save
can legitimately lose the split until the next fresh traversal. Otherwise
investigate a missing hook or the invalid/reset disclosure below.

`ownership_incomplete_generation_start` is the existing traversal's frozen census
window boundary, expressed as Unix seconds: a numeric generation-start marker.
It is derived from the already-persisted `census_window_end` each page, so routine
save/load/resume and process restart preserve it. Fresh traversals use their new
window boundary. It has second resolution: separate traversals started within the
same second can share a marker; compare across timestamped generation starts,
not as a globally unique id. Invalid/nonpositive timestamps omit the zero marker.
No new generation field is persisted or used for admission.

Checked additions and checked aggregate/subtraction arithmetic protect the new
counters. Per-slot addition/merge overflow clears the diagnostic split, counts a
reset, and later contributions may be classified again. At terminal projection,
an unrepresentable sum or classified sum greater than S instead clears the
projected split and reports all S as `unattributed`. It does not rewrite S or
repair the stored record. `ownership_incomplete_invalid_resets` counts arithmetic
resets observed by the in-memory traversal owner, plus one when the current
projection is invalid. Repeated invalid projections each disclose that condition;
they do not accumulate repeated reads as additional stored reset events. The
reset count saturates at `usize::MAX` and resets on checkpoint reload (including restart) or a fresh generation; lost
attribution remains visible in the restart-retained unattributed remainder.
This explicitly discloses lost attribution; silent clamping is forbidden. A
legacy S overflow is detected if it leaves classification greater than the
observed scalar; the pre-existing scalar arithmetic itself is unchanged.

Persistence uses the existing traversal counts: `causes` is a trailing defaulted
slot after retired positional slots. Its eight numeric contribution slots keep
the prior order (six causes, two retired input counters). Empty `causes` is omitted
from object-form checkpoints and JSON diagnostics rows, including Claude/Pi defaults;
fixed positional arrays retain zero elements because position is their schema.
SOURCE approved class N counts and these absence/re-upgrade semantics on
2026-10-29. Object form is the only supported downgrade representation;
positional array form is never emitted. An older object reader ignores `causes`
and drops the split on save; re-upgrade preserves S as all-unattributed, without
backfill. Existing old-object/old-array decoding stays supported. No format,
parser or scan-identity bump, new reader, hold, selection, admission or upload
behavior is introduced.

## Codex state-only fallback (removed)

The daemon no longer sends a Codex session's bare total from the local state
database when the session has no readable rollout. Every Codex usage body comes
from a parsed rollout. A session whose rollout is gone sends nothing in its
place, and the server keeps the body it already holds. A rollout that parses to
no usage stays uncounted. The `codex_state_only*` `local_resources` lines are
gone. An older store's state-only fields and the residue's blocked session ids
decode and drop; the next save writes neither. The status body no longer carries
`last_census_residue_blocked_session_count`, so the server reads it as 0.

## Retired-pin recovery

An exact retired v1 pin is a missing reduction, never decoded as current.
Quiet files consume zero transcript bytes. A grown file takes the existing
missing-record Full path, counted under `resource_full.repin`, and shares the
six-hour per-key pace. Admission uses the existing history-upgrade page:
2,000 files / 1 GiB total, at most 512 MiB for one file, with no first-file
escape. Other history reservations consume the same page, not a second budget.
No repin custody map, carry/age counters or private per-pass cap remains.

The normal write-ahead path conditionally replaces the old inode. Pending local
receipts and upload ACKs keep their existing distinct obligations: local receipt
reconciliation cannot grant a stored upload ACK. Refused, not-stored and partial
uploads do not settle the body; retries use ordinary discovery/pacing. Unknown
pins and newer formats remain protected. There is no post-upload-ACK GC gate.

## Claude request-identity cap priority

`native_collection_page.counts.identity_cap` contains sparse page observations
for `retained_buckets`, `refused_new_buckets`, `accepted_state_unknown`, and
`accepted_overflow.{same_as_parent,differs}`, `accepted_share_changed`,
`unpriced_part_untagged`, `accepted_row_vanished` and
`accepted_state_unknown_cause.{no_key,epoch_changed,untracked_session,incomplete}`.
Labels are append-only.
`accepted_share_changed` counts bucket observations where a previously accepted
row gains a different authority or loses a tagged share/presence. Unchanged
shares stay tagged; changed/missing shares become untagged with one refusal
per affected row. Such a bucket is not counted as retained.
`accepted_state_unknown_cause` splits each `accepted_state_unknown` attempt
into exactly one cause: `no_key` (no usable attribution key, so share
protection is off while shares are still tagged), `epoch_changed` (this pass
discarded hints of a different key epoch), `untracked_session` (no hints for
the session: never stored-body ACKed, evicted or invalid) or `incomplete`
(whole buckets evicted at the share limit). `accepted_row_vanished` counts
frozen tagged rows absent from their still-present accepted bucket, such as
usage moved to a new row key by late effort or billing resolution; it is
counts-only and changes no tag or money.

The final derived rows mirror the receiver's identity-part money presence
rule: a row carrying a cost field needs it on every part. A share whose
contributing buckets all lack a cost its priced row carries has no exact
value, and no zero or guessed identity stands in. That whole model row (top
row and every bucket row) goes out untagged with unchanged money and one
refusal per newly untagged bucket row; orphaned evidence is pruned and the
wire is reconciled again. `unpriced_part_untagged` counts such model rows; a
stripped row with frozen accepted shares also counts in
`accepted_overflow.differs`.

The default classifier always uses `differs`: a local starting login, creator
hint or display cannot prove the backend's parent binding. Zero
`same_as_parent` is explicit when this object is present. Counts describe tagging
attempts, including retries, rather than distinct sessions.

`native_collection_page.counts.request_identity_refusal` names why usage was
left untagged with a refusal, as sparse page counts of refusal events under
closed, append-only labels. Per request whose own identity evidence was
refused, by classifier reason: `conflicting_duplicate`, `foreign_owner`,
`invalid_evidence`, `contradictory_org`, `bad_clock`, `untrusted_flip`,
`incomplete_evidence`. Per request (or request-owned grain) refused while
grouping: `invalid_login` (a login that is not 8 to 128 lowercase hex
characters) and `row_authority_cap` (a row already carrying its maximum
authority keys). `cost_missing_collapse` counts bucket rows left untagged
because app-reported money could not be split per request; `over_cap_strip`
counts bodies for which the full-strip fallback was selected, before delivery.
Like `identity_cap`, counts describe tagging attempts, including retries and
held bodies; one attempt can count several labels, so their sum need not equal
the body's `request_identity_refusals`. A request-owned body is grouped after
its account fold has already placed each request or left it unknown, so it
never counts the classifier labels, and an over-cap request-owned body is held
rather than stripped. Partial cap recovery (`refused_new_buckets`,
`accepted_overflow`) and the `accepted_share_changed` and
`unpriced_part_untagged` routes are counted in `identity_cap` above, not here.
No id, key, path or session text is recorded.

Within the existing item caps, acknowledged tagged buckets have priority over
never-acknowledged buckets. If those accepted buckets overflow, a fitting open
current-hour accepted bucket has priority; settled buckets are considered newest first, preferring to drop the oldest
within the classifier's priority. One unencodable bucket does not erase
independent accepted proof; the complete accepted set is checked first. Dropped usage goes out untagged with a
row refusal; there is no upload hold. Top-level shares are refolded from exactly
the kept bucket shares and the untagged remainder, as required by receiver
reconciliation. Evidence is pruned and references remapped. Display names only
accounts still proved by emitted bucket rows.

Accepted overflow removes buckets from the collective set in that drop order,
using reversible per-share sums and money-presence counts. A bucket need not
fit alone: multiple buckets can collapse a temporary top-level parts row. Only an unavoidable representation
lower bound can exclude an impossible bucket before the collective check.
Row byte deltas and reference widths are updated incrementally; allocation
does not serialize the growing item for each candidate or removal.

Money follows the receiver's presence arithmetic independently for all five
cost fields: add present values, ignore absent contributions, and leave the
sum absent only if none was present. All eight counters sum exactly. There
is no unpriced-witness rule: an absent contribution cannot erase known money.
Re-admission can complete a shared top row when this collapses Parts to Single;
failed row completions are cached until selection changes. The byte budget
includes the existing semantic envelope, the largest policy flag encoding and
a possible cache predecessor. The upload owner reserves any cache reconciliation
growth once before selection, without changing the local cache patch. Full
wire size is checked again after allocation; 640 KiB is unchanged.
Individual shared-row completions are tried before their union, so unrelated
new buckets sharing another row cannot prevent a fitting accepted completion.

The destination-scoped upload progress stores class L hints: hashed session
keys, sorted bucket starts, and SHA-256 row/authority fingerprints of each
row's first accepted share set, including whether an untagged share was present.
It never stores or reconstructs identities. Only stored-body ACKs update it;
a later stripped/refused ACK cannot bless a new authority or missing presence.
Restoration still requires current held proof. An always-missing sibling row
has no accepted tagged fingerprint and is not spuriously refused.

Limits are 5,000 starts and 1,536 share-presence records per session; sessions
are not capped. On a routed destination each session's hints are one
`progress.identity` row, read for the page's sessions before use and released
after each durable save. Each share record occupies 80 inline bytes on the
requested 64-bit layout; one maximal session is below 256 KiB. Whole buckets are
evicted from the hint ledger at the share limit, never partial share sets;
`accepted_state_unknown` counts attempts using incomplete or missing state.
Eviction, timestamp-only migration and older-decoder loss degrade to currently
proved buckets that fit. The append-only progress field still defaults empty;
invalid L hints do not invalidate neighbouring billing ACKs. No wire cap or
backend rule changes.

The pure `measure_identity_cap(item, accepted_state)` hook returns
`tagged_recent_buckets`, `refused_recent_buckets`, `accepted_retained`,
`accepted_overflow` and `item_bytes` without reading evidence, logging or
uploading. Here recent means the currently proved, never-accepted candidate
buckets; already stripped proof cannot be recovered from the hint ledger.

Upstream authority-key allocation loss remains fail-closed: inherited partitions
are not reclassified as request proof by budget recovery or a uniform starting-account
retry. Only an intact current grouping can enter the cap allocator.

The state-v2 route reports current bounded states through the
existing local resource diagnostics sink, including `growth_claim_refused` labels.
It keeps CPU/RSS, WAL, erasure inventory
and baseline-age/escalation gauges. It does not maintain a second cumulative event
or label counter registry. Hydration and saves create no rolling backup copies.
Each save reports `save_dirty_rows` and `save_dirty_bytes` distributions (`p50`, `p95`, `max`)
on the `state_v2` row. Samples include refused attempts; percentiles use
the last 128 samples and maximum is process-lifetime. Charges include old/new
values, chunks, metadata, tombstones, reference updates and restart staging.
`save_kinds` splits each committed save's charges by kind: record kind name
(or `meta` for control rows, `shared_set` for shared values) → `[rows, bytes]`,
only kinds charged in that save. Rows and bytes use the same accounting, so they
sum to that save's `save_dirty_rows`/`save_dirty_bytes` sample. A row rewritten
with an identical header is skipped before it is charged. Counts and bytes
only, never keys.
`save_page_reduced` and the existing WAL alarm (>64 MiB) flag pressure without
splitting a save; the complete valid save commits. A row over the 64 MiB decode
bound refuses that save as `state_v2_db_unavailable` (`db_unavailable_cause` at
`state_v2_value_admission`), reloads and retries next pass; a Tail-staged (Claude)
file is set aside alone. `sqlite_full` counts disk-full failures;
`state_v2_sqlite_full` holds uploads through rollback/reload until a save succeeds.
`path_diff_conservative` (`bytes`, `rows`) records a save whose replaced-row
string diff passed its 32 MiB memory budget: the save commits and requires
erasure instead of comparing strings.
`row_cap_max` reports the largest written row as a percent of its sizing target
(1 MiB for mutable rows), with its kind name; `row_cap_alarm` flags 75% or more.
Above 100% the row still commits; the alarm never refuses.
`store_growth.claude`, `store_growth.codex` and `store_growth.pi` sample their
SQLite store once a day, on any between-cycles window, before reference verification.
Each reports `page_count`, `freelist_count`, `page_size`, and `kinds` with row count
(`rows`), `key_bytes` and `value_bytes` for each present catalogue kind, plus
`shared_value_bytes` and `chunk_bytes`. Value bytes use the store's logical
length metadata; chunk bytes sum stored chunk lengths and overlap the logical
record/shared values, so do not add them together. These are payload lengths,
not per-table allocated space. Sampling has its own VM budget, the same size as
the reference check's. `partial: true` means
sampling was interrupted, failed or ran out of budget; completed counts remain,
unavailable scalar counts are null and missing kinds are unknown, not zero.
`reference_check_failed_causes` counts each failed reference check by a fixed cause:
timeout (ran out of its VM budget), busy, disk_full, engine or decode. Drift is
counted separately in `reference_drift`.
Only registered kind labels and counts are emitted, never keys or values.

### Removed: `identity_retained` bucket rows

The daemon no longer reads `session_request_identity_retained_contract` and
never sends `identity_retained` or `copy_invalidated` on bucket rows; every body
uses the accepted-priority rules above. A stored identity hint that still
carries the removed `proved` or `missing` field, in the JSON ledger or as a
state_v2 identity row, loads with those fields dropped; the next write of that
hint omits them.

### Freshness alarm (all sources)

Each source emits one `local_resources` `freshness_alarm` point when a root walk
ends and one on every failed pass. `debt` is the source's persisted per-file
freshness debt, `null` for a graph with no state-v2 store or when its store
cannot be read. Each listed file's owed changes are kept as metadata of its
`tail.head` and `tail.revision` rows, so they survive restarts: a create, append
or rewrite adds a revision timed at the live mtime, and only the file's own
matched exact upload receipt retires it, and only the prefix it covers (a newer
suffix keeps its own time and bytes). A stamp match, a read, a hold or a newer
receipt elsewhere retires nothing. One answer stands in for the receipt that no
stored body can earn: `unchanged` with `unchanged_basis: usage_identical` says
the server already holds that body's usage. The daemon then holds the exact body
terminally at once, so it is not offered again (a current-context re-offer
answered `dominated_by_head` keeps its 6 h, then 12 h retry). For a file with one
entity, the walk retires the read prefix as a receipt would, while the index
still holds that body under the same destination, upload context and replay
generation. The
answer is kept in process memory only: a restart before the walk that lists
the file leaves its debt held until the file changes. A rewritten file folds its old debt into the
new object with the earliest time. Compressed Codex extents count by compressed size, and
outside the discovery window no new debt starts. `outstanding_files` counts every
owed file, `held_files` those whose debt is read or held rather than unread
(every hold reason counts alike), `unread_bytes` the bytes no read reached, and
`never_indexed_files` this walk's owed files with no index entry yet, including
compressed rollouts, whose age is a lower bound. `over_6h_files` counts those whose oldest
owed change is more than 21,600 seconds old, and `oldest_age_s` is the oldest of
those ages, with `oldest_age_lower_bound` true when that age is a lower bound or
some debt has no known age. `no_upload_required_files` counts this walk's files
that owe nothing by per-file evidence: a confirmed-empty file at its stamp,
and a Claude subagent journal, which the snapshot rule excludes
from upload. `deleted_unaccepted_files` is the cumulative count of files erased
while still owed: a complete walk erases the debt of a file it no longer lists
and whose index entry is gone. `listed_history_held_files` counts owed Claude
history that the history gate holds for the re-emission list, including committed
heads this walk did not list (for example, when resumed after a restart):
its stamp matches, its revision is below the active one, the list is active and
names its family, and no snapshot of it was refused. Such files stay in
`outstanding_files` and `held_files` but leave `over_6h_files`, `oldest_age_s`
and the unknown-age count. `last_complete_discovery_at` is the Unix time a
walk that covered every root without a listing error or an unconfirmed missing
directory last began. Members of an `UnprovenTerminal` Claude usage-authority
family with debt are also reported apart, in `authority_terminal_files` and
`authority_terminal_oldest_age_s`: their hold keeps the pre-growth stamp and no
read reaches the growth, so they are real unuploaded data, never counted as
accepted or $0. `alarm`, and `debt.alarm` without the last two causes, is true
when a file is over 6 h, when any debt has no known age, when there has been no
complete discovery in 6 h, when `debt` is `null`, or when
`authority_terminal_files` is above 0 at any age. With `basis: "walk"` the row is
the walk just ended; a failed pass may never reach the walk, so with
`basis: "last_walk"` it carries this process's last walk aggregate re-aged, with
no authority-terminal counts, and before this process's first walk end `debt` is
`null`. Only the walk in progress is process-local, so a walk resumed after a
restart erases nothing and records no complete discovery. The row carries counts
only.
