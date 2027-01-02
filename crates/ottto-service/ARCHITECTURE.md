# ottto-service architecture

`ottto-service` is the local daemon. It reads Claude Code, Codex and Pi session files on the
user's machine, reduces them to usage, and uploads that usage. This page states the shipped
design and the stable rules every change keeps. Paths are under `src/`. When a change alters
behaviour described here, update this page in the same PR.

## Read path

```
file-system hint / periodic listing → select file → read new bytes from saved offset → per-source reducer
  → running result kept in RAM (Claude: the state database's Tail) → upload → exact acknowledgement → index save
```

- **Discovery.** The recursive watcher (`snapshot_watcher.rs`) turns file-system events into
  hints. File-system events are advisory and can be missed, so a periodic listing that compares
  size, modification time and file identity remains the safety net (`snapshot_roots.rs`). On macOS
  the open-file limit bounds how many folders one process can watch. The service raises the limit
  at start; if the watcher is still refused, listings and the scan cadence carry on without it. A file
  whose length grew past its saved size is never dropped from discovery because of its age. A file
  never read, last modified more than 60 days before the walk, is not read for the first time;
  a file already read, owed or queued keeps the walk's window.
  Each listing gives hint priority to indexed files whose listing stamp changed since their
  last read, promoting queued files in place. Unchanged census files, including owed files,
  keep their ordinary queue order. Existing selection budgets and read gates still apply.
  A queued Claude directory or census member missing below its own readable scan root
  is a removal when the secure absence proof succeeds, even with missing intermediate
  directories. A missing configured root, including a nested root, keeps the census
  incomplete. Recreation before that proof keeps the loss; recreation after a valid
  witness belongs to the next ordinary census, under its existing admission gates.
  Candidate discovery retains its earlier immediate-live-parent shortcut, which does
  not provide the secure proof's ancestor or recreation guarantees.
- **Settled sources skip repeated walks** (`snapshots/discovery/walk_idle.rs`). A walk that
  completed its census cleanly, with nothing owed to the index, the upload or telemetry, arms one
  in-memory record per source, bound to the inputs the walk read and the store generation its
  finish left. Until `WALK_GAP` (the listing interval, three hours) after that walk's first
  pass, a pass with no watcher hint or listing request, unchanged inputs, a live watcher covering
  every existing root, and a pass gap of at most one hour returns an empty, census-incomplete page:
  it reads, uploads and saves nothing and sends no status receipt: the walk's receipt and manifest
  stand, and check-in beats (sent with no scan start while a record is armed) keep them fresh.
  Anything else walks as before: any failure, an account switch, a restart, another writer's
  save, or a policy stop (collection disabled or a zero backfill window, which withdraws the
  server's census). A
  pass that took a hint clears the record before any fallible step, so a failed pass is
  followed by a walk. An
  idle pass never emits a body. A watcher overflow, a dropped-event rescan (FSEvents
  MustScanSubDirs with its user or kernel drop flags) or a watcher re-create requests a listing,
  so that pass walks. Limit: a change the watcher misses silently, with no event and no drop
  flag, waits for the backstop; if its file is deleted before then, its unread usage is lost.
  Back-to-back walks narrow that window to about one walk but do not close it.
  Desktop store-only edits to idle sessions (rename, archive, removal) do not wake the gate:
  their titles, lineage and placement can show up to `WALK_GAP` late. Amounts are unaffected.
  Codex home side files (`state_5.sqlite`, `thread_history_1.sqlite`, `session_index.jsonl`,
  `config.toml`) are not gate inputs either: a change to them neither wakes a settled Codex
  source nor keeps a walk from arming. A walk uses the side facts current at that pass (reused
  from cache while the files are unchanged) for each rollout it reaches. A side-only change to an
  unchanged rollout is applied when the next eligible walk reaches that file: during use the next
  rollout change, otherwise the remaining backstop gap plus pass lag plus the time to reach the
  file. A rollout with a held created thread is owed work, so its source keeps walking. The
  existing shortcuts still apply: a certified unchanged head compares only its reduction binding
  (created thread, spawn family, identity conflict), so a title-only or extent-only change on it
  waits for the file's next read; an accepted legacy rollout and an unowed compressed archive with
  no reduction head reuse their stored decision. A side fact that changes and changes back before
  that walk is never applied, and a rollout that leaves the backfill window or is deleted in the
  wait is not read again. The freshness alarm ages unread transcript content; it carries no age
  for a side-only change. `codex_side_only_reselect` and `codex_side_only_first_binding` count
  selection decisions on unchanged rollouts whose stored head binding no longer matches; a held
  created thread re-read because its hold memo's side facts moved is not counted there. While the
  walk's side-file census is incomplete the census flags (inside the binding) move every reached
  head without a real side-fact change; those decisions count in
  `codex_side_only_reselect_incomplete_census` instead, so `codex_side_only_reselect` stays 0
  in a pass whose census is complete unless a real side fact moved.
- **Selection.** Each pass picks files and a read mode (`transcript_acquisition.rs`). Tail, a read
  from the saved offset, is the normal mode, so bytes read track bytes appended. A Full read has a
  named cause (new or replaced file, missing or invalid saved result, a real edit) and is counted
  by cause. Re-reading unchanged content that was already uploaded is treated as a bug.
  Separately, after selection and ownership checks, the Claude upload can consult
  the same root file for [cache conditions](../../docs/cache-observations-v1.md)
  on outgoing rows. This bounded lookup never advances a checkpoint.
  Forced Claude twins with a current, verified, loss-free census may use the same validated Tail
  loader. They still provide no copy proof or body-binding authority. When the loader holds,
  they read natively on their holder's page. Exact/Empty growth can lose
  census verification and require a native read on the next force.
  Every plain Full/Tail acquisition with a read plan stops at its opening frozen length.
  Appends beyond that extent belong to the next ordinary pass. A grown in-page read
  validates its held-file prefix and path before publishing; it keeps no new Tail
  checkpoint and earns no Full or source-verification credit; its index entry carries a
  sealed-prefix tag until a whole native read replaces it. An unfinished
  boundary record remains withheld. If the prefix would weaken a committed body,
  that file gets one same-walk retry; a second growth
  refusal releases a committed body to the next pass, or leaves a new file unreadable.
  A changed scope or object at strict revalidation discards the attempt and shares this
  persisted same-walk retry, which holds the walk as a census member until the file reads
  or refuses again; a file whose growth Full is paced gets no retry. If the allowance is
  spent, strict revalidation records the file as unreadable.
  Unsampled native reads without a plan (including some protected/forced paths) remain unbounded and out of scope.
- **Reduction.** One reducer per source turns lines into usage and keeps a running result. Old
  evidence is read only for the session group a change affects.
- **Skill use.** Each reducer matches calls to their results. A provider start
  takes precedence over a file read, and a confirmed read takes precedence over
  an uncertain one. A read counts as "not used" only with a proof: nothing came
  back but names and descriptions, the app marked the call as failed, or every
  line is a known failure. Anything else is uncertain. A search or mention
  needs the file's opening block and instructions in the result. Whatever a
  limit drops, and a skill read next to another file of its name, marks the
  list incomplete. A call or result over 1 MB is not looked at and counts as
  uncertain. The head keeps started and opened names and the incomplete marker.
  Optional session fact 8 (version 1) holds the uncertain names, up to 32
  pending calls and one typed command, with call or cell ids, read kinds,
  output edges and what earlier partial results showed. It holds no command or
  result text. Older heads continue without the page. An older reader holds a
  file with the page as newer state. When all places are taken, the oldest call
  is settled as uncertain and its name stays. At upload a pending read counts
  as inferred without changing the page. The first eight skill facts and up to
  256 names use the strongest spelling of each name, subject to the names
  policy. The summary lists the names in byte order, as the server hashes them.
  A name the server would refuse is left out and the marker says incomplete: it
  would cost the session its whole upload. New names alone select no read and
  no upload.
- **Codex counting.** Every new parse uses V2. An accepted old-formula file keeps its
  accepted body until its physical content stamp changes, including during retry
  and cursor resume. A changed file is recounted to cold V2 exactly, even when
  the total falls; a joined group recounts together when any member changes.
  Missing or corrupt old heads remain skipped with repair owed. Index rebuilds and
  a new destination start with V2. V2 heads and paused jobs ignore retired counting
  views and retain their existing Tail path. The process-local `codex_legacy_recount`
  alarm records shrink, unknown baseline or previously unaccepted usage; retries or
  crashes may repeat it. Historical counting slots still decode without selecting a rule.
  Retired counting histories drop their values; two empty store roots remain for older readers.
- **Codex cache pauses.** Completion and interruption both close the named turn for
  request ordering. An interrupted turn starts the next pause only if it had a request.
  Stopping an empty turn preserves the previous pause, including across a restart.
- **Codex rollout encodings.** Plain `.jsonl` and compressed `.jsonl.zst` use the same
  ordinary first-read selection, reducer, modification-time age rules and decoded-byte page
  budget. Exact plaintext siblings win before either header opens. Decoder memory is funded
  inside the shared state-memory allowance; a refusal requeues the ordinary candidate with its
  census and watcher flags. The start-token meter (`start_token_meter`) is not charged there:
  each meter has its own fixed MeterBound allowance outside the cache, at most 48 MiB
  during build and 40 MiB while held. The main process has at most two meters
  (sync lane and continuation worker). The locked composition worker has at most one,
  built lazily for owned Codex text with window counting enabled. Claude text uses the
  same slot for its word memory (1.1 MiB): whichever counter is built is dropped before the
  other is made. In the composition worker only, one pass counter may stay built, but not
  lent, through that pass's saves and uploads; it is dropped when the pass ends, also on an
  error or unwind, and is never stored. Each synchronous
  file read drops its lend before save, upload, wait or return, including on a
  deadline cut, error or unwind. The o200k rank table is generated
  at build time, its token bytes stored transformed (XORed with a key of their offset), and linked as
  static bytes read in place; a lent meter holds only the
  compiled pre-tokenizer pattern and the token counts of merged pieces it already counted
  (at most 32K pieces of up to 32 bytes, about 3 MiB, inside the 40 MiB held line). A scan page lends it to each step, builds it on the first
  count and drops it when the page completes. It is never stored in SharedCache, a cursor, a
  Tail head or page, a fact or any stored row, and none is lent at `finish_sync_source`, its
  upload, saves and waits, a continuation return or the end of a snapshot cycle. A meter in
  a parked frame is this line, not PARKED_BUDGET or `heap_bound`. A count's merge scratch
  (about 28 bytes per piece byte, reserved up front) is freed after each piece, but after a
  long piece the allocator keeps and reuses it: at most about 20 MiB per meter under the 1 MiB
  bound, with at most three meters across both processes. A count takes text up to 2 MiB,
  so many short pieces cannot run long; a longer text keeps its length estimate. Only a
  Codex start's own count has no whole-text bound, so a long opening keeps its exact total
  and spans. A piece
  is merged only up to 1 MiB (about 28 MiB of scratch); a longer piece fails the count closed
  (`meter_unavailable`) before anything is reserved for it; scratch the allocator refuses
  fails it the same way (never an abort). A build or pattern failure
  is token-only (`meter_unavailable`). There is no separate archive queue, reservation, pacing or inventory
  population/read-volume limit. A fresh-data page first fills up to half its slots with fresh
  plain rollouts in queue order, so a hinted archive backlog cannot hold recent sessions back;
  the remaining fresh work stays FIFO, archives included. Freshness and ordinary pages
  then fill spare slots with non-fresh census members in queue order, using the same read
  budget and deferred-path requeue. Fill does not count as a census turn. A periodic relist
  can select files and certify their membership from the retained census while only
  non-census directories remain pending; pending census-member directories still block.
  Compressed rollouts keep their original modification time, so they age as the plain file did.
  A provider-written new plaintext object takes the existing
  counted Full path; only a returning original object can continue from its saved suffix.
  A restart during its first read re-decodes the prefix, counted as decoder work, before reaching
  EOF. It does not restore a compressed decoder or introduce a stepped compressed reader.
- **Codex skill-list footprint.** The line-delivery observer counts the rendered
  world-state host skills under the scan page's existing o200k lend and charges the
  counts to the bounded in-memory feed. With the receiver's current opt-in, each
  skill can send its standalone line count alongside its legacy UTF-16 size.
  The request-level total covers every skill row and any omission marker, including
  rows withheld by the names policy. The approximate renderer cost covers those same
  lines, rounding UTF-8 bytes including the newline up per line. The budget comes
  from the current Codex home config or is inferred by reversing the logged usable
  window's default 95 percent fraction. The footprint harvest itself needs no tokenizer.
- **Codex ownership.** One secure header opener supplies ordinary membership proof for either
  encoding. A failure holds its file and decisions depending on it; an unknown header remains
  a wildcard over every potentially colliding owner. Boundary validation covers surviving
  singleton sessions and joined groups across every registered home. A new file
  naming a page owner fails; unrelated new files defer to the next roster refresh.
  New directories are recursively listed with the same helper and their rollouts
  use the same owner check, including same-owner subagents. Empty directories defer.
  Validation leaves the census unchanged so the next refresh queues new directories
  for the existing bounded traversal.
  Every header ownership change and vanished census directory fails closed.
  Refresh and checkpoint share the stable `DirectoryCensus::relist` helper.
  Each boundary re-lists changed directories and re-reads new or changed headers.
  The page roster moves from the traversal snapshot into validation; clones share
  it in memory, and no additional traversal state is persisted.
  New archives use every filename ownership candidate, like held archives;
  archives beside known, still-present plaintext defer. If unrelated plaintext
  vanishes and activates its roster archive, that archive uses the same filename
  fence: a page-owner candidate or missing filename proof fails the page.
  Unknown or unreadable headers remain conservative failures, including unrelated
  compressed rereads.
  A symlink entry that refresh cannot certify can block pages across homes.
  A new rollout seen before its first complete header fails that page once.
  A proven compression or same-object move commits the old and new graph closures
  and Tail keys together during preparation; RAM adopts the destination after COMMIT.
  A compression is proven only when the archive's zstd frame header records the
  plaintext length the predecessor's head read, that read ended on a sealed line,
  and the predecessor retains no growth. Any other archive (another length, which
  holds turns appended after the last read, or no recorded length) is read once
  as a new file, the absent predecessor retires, and the local
  `codex_compression_carry_unproven` row counts the reason.
  A refused carry holds only its predecessor's proven owner and counts as inventory debt.
  A rollout moved while a reader owns it waits for a later pass.
- **Codex revert groups.** Same-home revert files with one native session id can
  publish one whole-session body when their independently admitted usage keys are
  disjoint. Each member keeps its own parser, cumulative counters and cache detector;
  original billed turns after a revert's history boundary remain in the sum.
  The first offer waits until every member is a compressed sealed archive; live
  groups hold before any header/decoder read. Compressed members use the ordinary
  decoder. Different member accounts, incomplete
  members, overlap or missing proof hold the complete group without singleton output.
  A first acquisition without saved reductions keeps every contribution and its key
  proof in memory until the full offer is built. It uses the existing counted Full
  counters; an interrupted process discards the attempt and the next one reads the group
  again. Deterministic failed attempts reuse the existing per-group refusal memo
  and attempt fence, so an unchanged next pass does not replay the transcripts.
  On the first source-aware load, indexed unsettled sealed groups with saved owner
  proof reuse the existing cleared-source re-arm debt and observed-file queue.
  Captured or settled groups never re-arm. Exact acknowledgement settles only the captured member revisions through
  the existing entity incidence and member-set witness. Accepted unchanged members
  reuse their existing inventory stamps and read no transcript bytes after restart.
  An accepted group that goes on is summed again from every member's first line and
  replaces its own body, once every accepted member is present and compressed, none is
  smaller than the sum read it, and one is larger or new. The counts of each sum are
  saved with its pending mark before the upload; a later sum that is lower in requests,
  input, cached input, uncached input or output is not sent and the group stays held.
  A group summed before counts were saved follows the same file rule. Its first new sum
  has none to compare with and may be lower; one without any usage is held. A touched file
  and any other change stay held and are shown as not fully counted. Reading a group takes the durable six-hour growth claim,
  first sums included; a sum of the same file revisions that waits for its answer follows
  the retry of its upload instead. A file left of a summed session is never counted alone.
  `durable_tail_alarm` counts these as `codex_joined_session` rows: `first_sum`,
  `summed_again`, `lower_sum_held`, `sum_refused` (every refused sum, lower ones included),
  `read_waits` and `changed_after_sent`.
  Missing accepted members remain owed when the saved state cannot prove
  a complete replacement. Member activity/tool and
  provider-skill facts merge before their existing projection; changed files stay distinct and artifacts
  use the existing union. Continuous plain groups
  retain their existing replay path; no admitted-key ledger is persisted.
- **Claude copied history.** An earlier main file proves a later copy's
  pre-birth requests from local facts: an accepted body, or a counted,
  identity-complete body committed here or on the same page, with a current
  census and no hold, quarantine or content-twin hold on that page. Unproven
  copies count at once, with no acceptance wait. Removals relying on a holder
  not yet accepted are provisional: an index save drops them and marks the copy
  for one re-decision when that holder failed to commit or was deleted. Saves
  re-mark only copies whose saved decision disagrees with current ownership,
  groups or census; census walks run to completion. Stored groups keep
  historical removals, including accepted holders deleted later. The byte
  format stays compatible with 0.1.239–0.1.251, but rolling back below this
  release is unsafe once a copy is decided locally; fix forward. Source and
  copy uploads stay independent, so ACK order can leave a temporary gap.
  An all-covered copy-only page drops its items when the session has another
  file; own turns still publish. The first on-page file of a session carries its
  summed body; its start is the earliest and its last-activity clock the latest
  of every on-page file of that session, whichever file carries it, and only a
  later request clock sets its end. A selected content twin pulls every live
  overlapping census main, and a selected main file (not history-held)
  pulls every live census content twin sharing a request hash. Ordinary discovery
  acquires pulled files through the existing history and resident admission gates.
  A missing overlapping twin with additional hashes or a non-Exact census holds
  the replacement before all-copy suppression; the items stay owed without receipts.
  A page containing only census twins also waits for every live filename
  member of that session. The `absent_content_twin` diagnostic counts held
  sessions; even a bound contributor hold keeps the session progress-blocking.
  Deletion or retirement of the contributor's census hashes releases the content
  dependency. Disjoint and missing-census twins remain outside this fence;
  unrelated sessions sharing hashes may conservatively wait together. A twin
  whose session main shares no request with it can wait until that main is
  independently selected. Twin pulls can read extra overlapping copy sources.
  Money rule three selects content twins, path twins and disclosed main
  files once, using every census hash and one in-memory census walk without
  a deadline. Only a candidate sharing ids with an earlier locally owned holder
  and that holder are re-owed, with the rule version stamped in the same save.
  Disclosed main files include cross-session resumes whose own path and
  content identity would otherwise leave their counted prefix unchanged.
  Money rule five compares settled, unheld disclosed main files against current
  holder proof once per store, using the save-time decision comparison and
  accepted request rows. Only counted hashes newly covered by an earlier holder
  select a copy for one ordinary correction obligation; holders are not marked
  and body revisions do not change. Existing content-twin scheduling co-reads
  overlapping mains: an isolated copy and same-session main cost at most two
  ordinary reads per mark, without forcing Full. Larger overlap closures retain
  their existing scheduling; the rule adds no population-wide read bound.
  The normal save records the marks and version together, so marks number at
  most the settled disclosed mains and never rearm
  on restart. A resumed same-session copy still needs its holder on the same
  page to remove the prefix; an off-page holder leaves it counted and disclosed.
  Older daemons ignore a newer money-rule version; layout 8 already requires
  a forward update for readers predating the accepted-request store.
  Subagent path-twin homes sharing census ids are both selected once, for
  all-copy and prefix copies. The selector and mid-page holder lookup record
  elapsed milliseconds; holder pulls also record a scalar count.
  A subagent twin keeps skips held by an earlier same-session fold before
  its first own response, regardless of the subagent cutoff or file birth.
  Unmatched responses are own turns, including those before birth. Shared
  responses after the first own turn keep the existing cutoff decision.
  Same-session main files with no copied requests at parse time on one page
  drop timed, nonzero duplicate requests by usage dominance and equal native
  accounts, with equal usage tied by birth and location. Zero, ambiguous and
  untimed occurrences never drop.
  Marker disagreements or incomparable usage keep every occurrence and disclose
  once per request id as `twin_overcount_kept`. This is drop-only, without a
  cutoff or persisted decision; restoring copies never makes a file eligible.
  Accepted residuals: an absent complete twin can be deemed redundant by id
  inclusion in a partial twin, and equal native accounts can later carry
  different telemetry accounts; the keeper's placement
  follows the existing reconciliation policy.

- **Confirmed transcript folders.** The trusted companion lists, adds and
  removes Claude Code and Codex folders through protocol 16. The daemon owns
  `transcript-folders.json` in its support directory. The schema 1 registry
  holds the source, random id, path, device and inode of each registration.
  Writers take the sync turn and discard the retained Codex continuation.
  The saved directory identity prevents duplicate admission after a rename.
  A replacement at the saved path can qualify under the same id after validation.
  An absent registry means empty. An unreadable registry defers both sources
  and keeps their previous watches. A missing or invalid required tree prevents
  a complete census. Only validated trees enter discovery and watch lists.
  The memory inventory and Codex prelude check ids and paths again before
  sending. Composition checks the registration list at publication and before
  each post. Session-day rows keep default and account-slot labels only, so a
  delayed retry cannot assign a new registration id to an older session.
  Composition and the tool catalog keep their existing permissions.
  Folder selection grants no account, launch or quota authority.
- **Removing a registration.** Only an absent home can be removed. The daemon
  checks the saved path without following its last component. A dangling link
  still occupies the path. Removal forgets the registration and the usual
  deleted-root reconciliation applies. An independent process sighting can
  still admit a Codex home. Adding a home again gives it a fresh id.
- **Config folder labels.** For Claude Code and Codex, the live activity hint's
  `config_root_sources` opts each source into `config_root_id`. A page combines
  transcript roots by session, including indexed Claude twins on other pages.
  Only one proven registered home qualifies. Process sightings alone provide no
  label. Missing or changed registrations suppress labels. The existing Claude
  scan scope check still governs acquisition independently.
  Projection happens after packing and yields to the item and request limits.
  The label is absent from saved state, account binding, hashes and ACKs.
- **Upload.** A session is uploaded as a whole-session replacement, idempotent at the receiver. It
  settles only on an exact acknowledgement of the exact bytes sent to that destination. A local
  receipt never counts as an acknowledgement; refused, not-stored and partial answers are not
  accepted, and parts the server did accept stay recorded. An enabled response without the
  entity acknowledgement contract fails the page and leaves its bodies eligible for the next
  cycle. A revision-only move can carry a
  file's receipt when its final entities and bodies are unchanged and every entity has an
  exact stamp under the active upload context. Claude records those stamps under its resumed
  mode while unaffected file receipts use the base context. A copy-capability change therefore
  conservatively re-sends unchanged files once.

Snapshot envelopes send only the `snapshot_revision:v2` witness. The receiver already
accepts bodies without the v1 revision fields. ACK matching, unchanged skips and receipt
carry use their existing content and body proofs. Local snapshot audits use schema v5,
with revision keys blinded from the v2 hash and explicit census and oversize evidence.
The identity size budget retains 134 bytes of headroom so the smaller envelope does
not change admission or account tagging at the byte cap.

Telemetry-only Claude uploads require the advertised head-CAS capability and the
exact telemetry contract and pairing window. They declare head CAS in isolated
requests, without cache patches or cache-state ACK negotiation. Growth carries
the saved ACK head etag; an owed conflict challenge replaces that base in the
semantic envelope after the ordinary evidence chunk rebuilds the telemetry body.
Normal source requests retain their existing batch classes and ACK contracts.

**Claude Code compactions.** After pairing legacy summaries, the provisional and
owned counts and totals use the first boundary in each file with a given exact
timestamp string, pre and post token counts, cumulative dropped tokens and
duration. These fields survive Tail reads. Two genuine boundaries with identical
values count once. Untimed boundaries count separately. Pairing, event positions
and cache observations still use every marker.

**Compaction lists.** A session item carries the newest 256 compactions with their sizes, for Claude
Code and Codex, and `compaction_count` counts all of them. The saved Codex state holds the same 256
sizes. A state saved by a version before this limit holds the newest 64 sizes: that session's older
compactions go out with their time and no sizes, which means unknown, never zero. The local Sessions
list shows the newest 64.

Rollback floor for a saved Codex state with more than 64 sizes: 0.1.319. Don't downgrade below
0.1.319: an earlier version does not send such a session, and its scan fails at the session's next
compaction, which can stop the sync of other sessions too.

**Active time.** An admitted Claude Code session can carry `active_seconds` on its
next ordinary upload, outside the fingerprint and body witness. The complete
response book supplies the input before the first counted reply, each counted
reply's end and the last input before a reply following tool use. Earlier events
add nothing. Each gap contributes at most five minutes, with the sum rounded
down to seconds. A copied or unresolved reply or missing event time withholds
the duration. No clock is saved for Claude Code.

Codex starts at the first owned user message and advances on native usage
records and tool results. The duration requires a complete owned native
request stream from the start of the file. Independent branch joins omit it.
Codex session fact 9 (version 1) saves the first and latest event times and
the capped total, including the empty clock before the first prompt. The
head commits the page with the read position. A missing fact or invalid
clock payload leaves time unknown on continuation. The store still verifies
the page membership and digest. Updating the clock replaces only integers,
so it does not schedule private text erasure. A reader that does not
recognize the fact can inventory the revision 2 head and holds the file
when it checks the fact tags.

**Cache pause counts.** For an owned Claude Code transcript file, the session item carries an
optional `cache_pause_counts` list (`snapshots/usage/cache_pause_counts.rs`). It is computed each
time the item is built, from the requests the cache detector already reads (a response with no
tokens is never one), less a copy the money fold set aside; each request is keyed by its money hour,
model and context bucket. A cell sums the requests and tokens of one hour, model, context bucket,
cache lifetime (from the request's own cache writes, carried forward when it wrote none, unknown
before the first write or when it wrote both buckets), pause since the previous counted request
(first, under 5 minutes, 5 to 60 minutes, over 60 minutes), outcome (warm, rebuilt, or other by
the detector's boundary rule) and lifetime switch. A pause of 5 minutes or more also carries the
previous request's size in 100K-token bands. Subagent files add the provider's built-in flag.
The list follows the admission of the file's context numbers: a family file outside the batch,
read on from its saved place, does not withhold it. A request the money fold sets aside is left
out, also when its owner is outside the batch. Nothing is stored. The list sits outside the
session fingerprint and the body witness, so it
travels with the session's next upload that changes usage. Coverage is complete or partial, never
silent, and the schema version changes with any counting rule. Two responses with one request id,
or a response without an id, make it partial. A response without an id whose counters are all
present and 0 (Claude Code's own message after a stopped or failed turn) does not: it has nothing
to count.

**Context size counts.** For an admitted Claude Code file with a timed own response,
the optional session member `context_size_counts` covers every billed transcript reply,
including those earlier than the cache and pause window (60 seconds before the first
own response). Copies set aside by the money fold are excluded. The list requires
complete coverage with unambiguous request IDs and no resolver conflicts. When the
cache window omits a billed reply, every billed reply must name its model in the
transcript. Busts compare the same billed replies in transcript order.
Each reply contributes once at its largest single prompt, with its
billed prefix, reads, writes by lifetime and output summed by hour, model, price bucket
and 100K-token band. Unknown sizes have no band. A counted reply with an advisor part
omits the member: those tokens are billed under another model and prompt. Codex requires a single file with
one unique timed slot per fully admitted native request, no pending or published UI
fallback (a totals line written again with nothing new is none), one emitted model and price bucket per hour and exact agreement with each
hour's usage. Its prompt includes cached tokens and the billing column implies no
cache lifetime. Joined files omit the member.

The optional session bust count compares consecutive requests across hours and models.
A read below 90 percent of the previous read plus writes, down at least 2,000 tokens,
counts once. The first request and the first after a compaction start new comparisons.
Uncertain order, inconsistent or missing counters and unpositioned compactions omit
the count. Both lists rebuild from the existing saved reductions and travel outside
the fingerprint and body witness.

Stale-older refusals from current servers mean the server already holds the
newer usage. Earlier refusals stay counted as owed, with their dispositions
unchanged. Owed entities never grant an automatic rebuild or re-offer. For
stale-body debt, retries use retained bodies and the scanner reads transcripts
again only when the input changes. Unknown non-permanent reasons hold their
entity without invalidating sibling ACKs.
Ordinary quarantine retries use the saved failure count, deadline and witness.
Eligible superseded quarantines that become current again resume their remaining
retry budget. Preparation saves progress before leasing an indexed owning file,
and an exact ACK in progress supersedes older index retry debt.
After `ingest_busy` a held body that was sent again waits the backend's own
`Retry-After` instead of the ordinary 6 to 12 hours, because the backend refused
before it started on the body. A longer wait set by another answer stays, and the
growing pause of the whole source stays the brake. A cache-head probe does not
start that pause, so it keeps the ordinary wait.
Older quarantine records open with their refusal evidence intact. An ordinary
save omits the retired reconstruction version and acquisition budget.

**Refusal custody.** A fresh permanent `accepted_log_stale_older_upload` refusal
follows the existing dominated, terminal residue path and never becomes an
accepted-body ACK. Its exact covered body can earn its file's upload-context
receipt, retiring that file revision's freshness debt while the refusal stays recorded.
For a held cache-head probe, the file and candidate witnesses track the cache-free
probe actually offered; the same exact-coverage receipt gates still apply.
On the first preparation per source in a process, files with complete covered stale
terminal membership and a mismatched body digest are selected once for parsing.
Their source witness stays intact; aligned files need no further parse. A runtime
hold or incomplete parse can leave the digest unaligned until the next process.
An optional per-record `exposure` observation, written only
when a fresh permanent refusal is recorded, separates those records from legacy
ones; a missing or malformed observation keeps a stale record owed, and legacy
dispositions never change. The refusal owner keeps exact body witnesses for owed
revisions and suppresses identical owed bytes; changed input gets its own offer
and exact acknowledgement. Unknown non-permanent reasons, including
`accepted_log_stale_older_mixed`, use ordinary RetryPending custody for that
entity only. A body witness is not a stored body: missing body custody never
triggers transcript reconstruction, and legacy owed entities never ride
quarantine, re-offer, audit or revision-triggered reconstruction. Diagnostics add
scalar owed/held counts to the existing refusal records; only a rising owed count
raises the refusal alarm. Claude, Codex and Pi share this machinery. A pass whose
only holds are validated ordinary retryable refusals, validated ACK conflicts or
named HTTP-503 identity deferrals with a server retry deadline finishes successfully
while each exact body remains owed in RetryPending custody. Validation, body-witness
and usage-decrease review holds and named HTTP-429 identity deferrals still defer
the pass, including beside an isolated hold. Uploads, acknowledgements, custody,
retry clocks, totals and placement are
unchanged. Held cache-head probes and quarantine origins use structured diagnostics
with fingerprint and body-witness hash8 values only, plus source and saved-head
presence for probes.

Claude Desktop title sweeps keep compact parsed session facts in the shared RAM
cache while each regular file's device, inode, length and nanosecond mtime match.
Every eligible sweep still lists the store, evicts unlisted facts and reconstructs
account and original identity from the current path. Failed loads are never kept;
loading holds no cache lock. Census, refusal, pruning and retry rules are unchanged,
and callers without a shared cache load cold. The status lane keeps its separate
Desktop metadata cache.

Claude Code's first instructions attachment lists files in load order,
including repeats. These belong to the owned session start, separate from
files opened in requests two and three. Codex supplies combined text.
The working directory does not prove checkout containment for an attachment.
Only exact product file names can accompany roles, even with labels on.
An empty key in the opening file map holds the list with zero reads. A real
file always has a nonempty key. Older readers skip the row when choosing
files to send. On size refusal the whole list goes first.

The owned-line fold records session-start MCP evidence for Claude Code and
Codex. A separate per-file fact keeps deduplication across Tail checkpoints.
Upload policy groups opaque names, ranks readable rows and omits the roster
when Readable labels is off. The method and the list travel together. An empty
list is sent only when request 1 was measured with no MCP tool names or
instructions, the roster saw a tool list (the measured request shape for Claude
Code, a world-state tool section for Codex), never overflowed, and has no row.
Otherwise an empty roster sends neither key. Item-size shedding drops the empty
pair like any roster. Two cases still read as empty because the roster fact
keeps no bit for them: a Codex tool section first seen after the opening, and a
Claude MCP tool sent only as a deferred entry of the request shape with no
deferred-tools text, tool addition or attachment. Claude Code's full tool
rows come from a matching request-1 shape when every tail blob is present,
none is an assistant message, and the request has no base. An image or
document block in a user blob does not stop that measurement: its blob's
text is measured as usual, `start_chars_prompt` counts only text, and
`start_prompt_media_blocks` counts request 1's image and document blocks
(sent beside `start_parts_method`, only when above 0). A Codex row also carries
`deferred_tokens`: the tokens of the start's one count of its request-1
deferred block that lie wholly inside the row's namespace line (the line
`deferred_chars` counts), sent only beside `start_tokens_mcp_names`; a token
across a line edge is in no row. A Codex full row can also carry
`full_tokens` when the rendered request-1 tools, metered text parts and
framing reconcile with the paired input usage to within 3 tokens. One
built-in Codex tool description meters a few tokens off its logged text,
partly on the provider side. The MCP namespace counts matched the meter on
every checked start but one, which the band still refuses. The band bounds
the whole-request gap, not each server: an MCP-side error offset by an
opposite built-in miss can leave one server more than 3 tokens off (an MCP
error of -7 with a built-in miss of +4 passes at -3). No wrong count was
observed among accepted openings. The renderer keeps the transcript's
property order and adds five tokens to the first MCP namespace in list order.
A split across several MCP namespaces requires calibrated schema forms in
every namespace. A sole MCP namespace can try a
rendering outside those forms. Its count must still reconcile, and each
builtin section must use calibrated forms. The row and grouped counts must
fit the receiver's signed integer range. The whole-input proof still requires
both usage halves. An eligible opening's v4 roster carries its input message
count from the header across Tail and restart, and its provisional tool counts
once the tool list is counted. Contradictory repeated opening metadata clears
that evidence. A v3 roster carries proved counts after the seal. Both versions
require a binding to the matching restored opening.
Local source-pass diagnostics count unavailable renderings, exact matches,
matches inside the band, drift beyond it and restored binding mismatches
without logging tool definitions. A Full re-read whose meter fails and that
re-sends the stored group sends no row tokens: they come only from a count of
the block on that read. Under item-size pressure an oversize item
sheds the whole instruction list first, then the roster, then chart positions,
and is held if it is still
too large. The Codex start-token group is never shed. The roster fact is written, empty if need be, for every Claude
Code and Codex file read from byte zero. An earlier build that can read and
skip this page keeps collecting. When it next writes a file's checkpoint, it
drops the roster page and keeps every other page as stored. After upgrading
again, that file continues from its checkpoint with no re-read, and its
roster is unknown until the file is read from byte zero. Files whose
checkpoints were left untouched keep their rosters. Builds older than that
hold each file that carries the page when it changes, including files with
no MCP servers. They keep its checkpoint and facts as stored and update only
its upload-debt record, as for any held file. After upgrading again, a held
file continues from its checkpoint and collects what was deferred.

[Claude connection notices](../../docs/claude-mcp-notices.md) use the same
owned lines, roster and label filter. Catalog replay ignores the notices.
Claude roster fact kind 6 version 5 appends one tag per v1 row, with
optional whole-session notice count and opening size varints. A trailing
length-prefixed pair holds candidate block sizes and hashed blob keys
until the first request selects its tail. A missing or unselected blob
leaves the estimate in place. The local
change digest includes this extension. Only files with notice evidence
need v5. Its first writer is the rollback floor for those files. Older
readers hold them until upgrade. Legacy facts still decode without replay.

The MCP tool-name catalog (`mcp_inventory/tool_catalog.rs`) runs in the 6-hour
inventory job. Under a permit from one owner (fresh hint with its contract,
Readable labels, MCP harvesting, local uploads; Claude source on, kill switch
absent) it reads each new Claude transcript's opening once, from byte 0 to the
first response, through the scan's parser into a fresh accumulator
(`snapshots/session_start/catalog_replay.rs`). A thread-local sink in the roster
captures the names behind each row's `deferred_count`/`deferred_chars` during
that read only. Consent and the cursor live in memory for one daemon run: the
run's first On hint starts consent, any Off hint, gate refusal or local stop
ends it. The cursor is the file birth: a tick lists files born in
`[cursor, now - 10 min)`, moves the cursor to the end, then reads them, so no
file is read twice except for one pass after a server epoch change in the same
run. Lists not yet settled stay in memory; the record on disk holds the
destination hash, the epoch and the accepted and refused list hashes only. Only
the daemon owns the catalog: worker processes (context composition) turn it off
for themselves and never observe a hint or write the record. Each POST's last
permit check and the POST hold one dispatch lock that every local stop waits
on; logout, forget and account change hold permits off until the new
credentials are in.

MCP project settings and plugin declarations have a 1 MiB raw input limit.
An MCP server's selected Claude account file has a separate 16 MiB limit.
These reads check the resolved target before opening and the descriptor before
reading. Paths a workspace supplies and the user's own settings (home and
managed) each have two workers, so stalled workspace reads cannot block the
user's defaults. Each read has one two-second deadline, which includes any
wait for a worker. A stalled read keeps its slot; a timeout, or a pool whose
workers all hold stalled reads, refuses the read. The harvest logs refusals
by reason without paths or config contents.

One harvest reads each project config path once. Approval, cross-project
vetoes, managed policy and loading mode share that outcome. A refused
project settings file, or an MCP file whose read timed out, found no worker
or failed, leaves the harvest's config unknown, even when no server was
found: the harvest starts no server and preserves its last published
inventory. A refused settings file also never approves that project's
`.mcp.json` servers. A refused loading-only override yields an unknown mode.
I/O errors resolving a Codex plugin's declared MCP file defer publication.
Missing files and files outside the plugin root declare nothing.

The daemon builds its `rev-parse`, cached `ls-files` and `worktree list` probes with
`context_footprint::git_command`. It disables hooks, fsmonitor, credential
helpers, prompts and lazy fetching where supported. A random protocol
allowlist restricts transports even when Git starts a lazy fetch child.
Review new commands separately. For example, `status` and `diff` can run
repository-defined filters that the helper leaves in place.

Exact counting supports request-1 models `gpt-6.2-sol`, `gpt-6.1-sol`,
`gpt-6-sol`, `gpt-6-luna`, `gpt-6-astra`, `gpt-5.6-sol`, `gpt-5.6-luna`
and `gpt-6.2-astra` when the other gates pass. An older build treats an
unfamiliar model index in an open start fact as unsupported.
The originator must be `codex_exec` or `Codex Desktop`. A Desktop start needs
a logged System copy. Tested `codex_exec` versions may fall back to the
System text in session metadata.

## Claude entrypoint inheritance

The first owned row with an entrypoint supplies both the raw launcher and
any affirmative `entrypointInherited` evidence. Copied fork history cannot
set either. An inherited launcher supplies no surface or execution mode.
Other signals such as the background marker still apply. Account placement
continues to use the raw entrypoint.

Claude stores affirmative evidence as session fact kind 7, version 1. The
tag alone records presence. Shared positional heads keep their layout.
An older head has no observation, even if later rows carry the flag. An
older daemon holds files with the unfamiliar fact until upgraded.

Only a live `entrypoint_inherited_supported: true` hint permits
`origin.entrypoint_inherited: true` in an upload. This qualifies the raw
origin independently of optional attribution facts. The upload filter
removes unsupported evidence before final hashing on each pass.

## T3 Code sender evidence

Only a live activity hint enabling attribution and advertising host dispatch
allows a read of T3 Code's production store. The guarded SQLite reader verifies
the main file and WAL stamps. One query scans attempts across all threads.
An orphan attempt can invalidate a binding. A read that exceeds the one-second
deadline counts as a missing map and publishes no partial evidence.
The shared map stores one sorted entry per provider and native session pair.
It retains no T3 record ids. A paused Codex job keeps its owner
and filename candidates from the page. Selection and Tail storage are
independent of the map. A busy store or a late turn can leave a quiet session
without sender evidence until the next transcript read.

For T3-launched Claude and Codex roots, an attempt binds by provider and native
session id. A started attempt needs a provider turn. The provider thread's
first run can establish an opening only on a fresh session. Restart steering
makes that run's sender unknown. Missing records or deleted threads suppress
the member. Only sender classes enter the optional attribution component.
Size pressure drops them before identity evidence.

## Conductor sender evidence

The same live attribution and receiver gates enable Conductor detection.
The accepted namespaces are exactly `mcp__conductor` and `mcp__conductor_app`.
Claude needs a nonterminal entrypoint and at least one local marker tool
in the stored roster. Markers from both namespaces together are ambiguous.
Codex needs the TypeScript SDK, either namespace in the opening roster
and a first-header directory below the default workspaces root.
Pi has no matching host signal. A custom Codex workspace stays unclassified.

Owned Claude tool calls pair with a single successful result by caller and
tool id. Claude targets bind by session id. Codex targets have different
native ids, so a unique message and timestamp match is required in both
directions within a minute. The opening can have prefixed context. Later
messages must match exactly. The cache keeps process-salted SHA-256
digests of complete messages and no message text. To recognize a call
that arrives after its target, an opening also indexes one 32-byte digest
per proper nonempty suffix. Hashing in reverse Unicode scalar order lets
one pass produce every suffix without splitting a character. Calls and
follow-ups need only the complete digest. All slots, including Claude
bindings and the suffix index, expire after ten minutes of scan time,
checked on access and at scan boundaries. Space scales with live calls,
items, bindings and opening characters. The cache clears when support
or consent is disabled. Restart, expiry or late evidence can leave the
sender unknown until another normal read.
No additional file is selected. Only the app and proved sender classes
enter the existing optional member.

## Local host app activity

Active-session reconciliation folds a native T3 Code launcher or existing
host marker and the session start into two optional latest starts per source in its local JSON file.
A quiet pass keeps those observations independently of the active window.
The stamped status view shares the reconciliation so an account request
can read the starts without cloning sessions or retaining watermarks.
Old files start without these observations. A downgrade can forget them
on the next write. No transcript is selected to populate this display.

Authenticated Claude account replies combine these observations across
enabled sources. Settings and provider labels are read separately on demand.
The two latest starts per source are never added to an upload. From T3
Code's settings, the Context scan uploads only the distinct idle compaction
modes in effect for Claude providers enabled on the Mac or in a project.

## Codex sidecar facts

The process-owned transcript cache retains complete Codex home facts in RAM,
using the shared file stamp for the resolved SQLite main file and its WAL.
Only the active cycle scope's facts are kept; returning facts discard idle
entries from previous scopes. Cycle serialization excludes overlapping loads.
Every pass lists the homes and rebuilds metadata merges, ownership conflicts,
completeness and path fingerprints. A home whose stamps match is reused; only
changed or added homes reload, and an unstamped or incomplete home is not kept.
A pass that reuses a home and ends with an identity conflict, or with changed
merged title inputs for a reused home's ids, reloads every home cold once.
Changed thread databases use one
streaming census with independent staging for title, usage and created rows.
Raw title equality uses an optional digest; a SHA midstate preserves the exact
existing fingerprint bytes after the merged title prefix is known.

Rollout thread settings supply requested Fast and Flex estimates at any date.
Explicit tiers and protected applied tiers take precedence. Codex logs are
not read. A row an earlier build priced from logs keeps that tier through its
protected tier receipt. Sidecar facts are never persisted; a restart fully
loads them.
Terminal scan diagnostics include reuse/reload counts for state, history and
session index facts, plus absent roots.

## CLI status metadata

Codex login state and bundled model metadata are cached in RAM per home while the
canonical CLI binary, `auth.json` and `config.toml` file stamps match, for at most
60 minutes. Stamp capture uses metadata only. Missing auth, nonregular inputs,
failed commands and inputs changed during loading are never kept. Setup reads
bypass reuse and refresh successful facts. Only the full status listing evicts
removed homes; account-screen reads never evict other homes.

Login is reused only when this pass's fresh auth read supplies email, plan,
subscription product and billing channel. Otherwise CLI account fields are read
fresh and merged exactly as before. The cache retains only the login enum.
Cached login facts contain no account, email, plan or identity. Auth-file and
provider identity reads and config-model application keep their ordinary freshness.
Claude version detection uses the same helper with only its binary stamp. Pi
model listings remain uncached because their output depends on Pi config/auth.
The allowlisted zsh login-shell provider environment is shared in process memory
for 30 minutes per effective HOME, including failed imports. Concurrent callers
share one bounded import; current process values are merged afresh and win.
Explicit status refresh re-imports and repopulates it.
Environment values are never logged or persisted.

The status read of each source's active-session reconciliation uses the same
helper, keyed by its cache file. Every local request builds status, so the
parsed reconciliation is reused while the file stamp is unchanged; a reconcile
always replaces the file, and the next read parses it again. Its optional
`last_activity_at` carries the maximum parsed session activity time per source,
including sessions without usage rows. Each new observation is filtered to at
most five minutes after reconciliation before taking the maximum. Empty scans,
rescans and policy-stop clears preserve it. Older caches seed it from existing
ceiling-filtered watermarks as best-effort history: a legacy future timestamp
can surface after the clock passes it. A rollback can drop the field and cause
re-seeding on upgrade. This local status fact is independent of uploads.

Each source's optional `collection` status is a RAM-only pulse in its existing cadence state.
Absence means unknown: no collection offered this run, missing installation/grant, paused,
admin-disabled or policy-stopped. Pause, grant loss and either policy stop clear the pulse;
a new eligible collection attempt starts its awake clock again. The shared active-session
reconciliation path stamps completion, including empty scans and failed cache writes, before
upload work. Status reports `collecting`, `server_backoff`, `offline` or `stalled`, with the
last completed scan's `last_scan_at` when known. A transport prepare error is offline until a
completion or non-transport outcome. Stalled takes precedence after more than the larger of
60 awake minutes or the current planned interval (including the failure ladder) plus 30 minutes.
Honoured sheds latch the effective deadline at its setter, after releasing the deadline lock.
Scan completion preserves any unexpired deadline from an independent upload lane.
That deadline also extends the pulse baseline; `until` is emitted only during server backoff,
projected from wall time plus the remaining awake duration. All elapsed decisions use
`scan_clock::now()`, so sleep does not age the pulse. This observation never changes cadence,
canonical health, upload decisions or persisted state.

The same pulse keeps when the source last had nothing left to send, and the status answers the
oldest of these over the sources that are on as `all_sent_at`. A pass sets it at its end, an idle
pass included; a round that skips the pass because the cadence is not due renews it while no file
changed. A failed, shed or offline round, an entity refused for now, a page or file cut at its
budget and a first import that can go on leave it where it was. A permanent refusal or a local
hold does not: the entity waits on something other than the next round. An entity refused for now
counts only in the round that offered it; its own retry clock may run through clean rounds. So
does a changed body retained under a permanent refusal, whose next offer can be a day away.
Nor does what a later round picks up by itself on an established source: the rest of a routine
walk, a paused group, a member found late, context catch-up bodies. Absent means unknown: after a start until each source that is on ended such a round.

Existing resource records carry fixed command classes, child starts and per-PID
child CPU totals; arguments, paths and command output are never included.

## Stores

**First-read recency tiers.** A destination's first census anchor starts its tier
at 1 day in `BackfillState.first_read_tiers`; the tiers are 1, 3, 7, 14, 30, then
the 60-day first-read window, and a tier's bound is the source's anchor minus its
days (1 day is 24 hours). An absent entry is the final tier, so a daemon upgraded
mid-import keeps its untiered order and pacing. Claude, Codex and Pi are tiered.
The participants are the sources rotation runs (`enabled_snapshot_sources_in`:
granted and without a local disable marker) whose import for the destination is
not complete and that are not in the tier's `stopped` set, anchored or not: a
source that has not anchored yet holds the tier until its first prepare, which
anchors it or, when it may not anchor (an existing index, a completed or
unverified history), puts it in `stopped`. A policy stop (disabled by an admin, a
zero receipt window) or a failed prepare also puts the source in `stopped`, so it
never holds its siblings' tier; its work stays owed and its next anchored prepare
rejoins. Prepare sets the runtime `first_read_tier_cutoff`. `TierGate` looks at the
queue once per selection: a queued file never read (no index entry, confirmed
empty, account hold or a Tail head with a reduction; the census's metadata-only
head for an owed file is no read) older than the bound sits out page selection; it
stays queued, so the census, freshness debt, disappearance diagnostics and
completion keep owing it, and it never asks for a paced pass. A Codex join group is
read whole once any member is selected, so it takes its newest member's tier;
within a tier the newest-first order is unchanged.

Claude admits a path family (root, subagents, path twins) whole once any member is
read or in the tier. A copied or forked file's holder is known only from the request
census after a read, so no tier holds a child for its holder: whenever the holder
is older than the bound, the child is read first, counts its unproven prefix and is
marked `DISCLOSED`. Every main in that copy's folder is then pulled into the current
tier with its family, and the page that reads a pulled main also re-reads the
folder's `DISCLOSED` copies, so the copy decision proves the holder in that page and
both corrected bodies are uploaded together; the server never holds the holder
beside an uncorrected copy. The copy's first body still differs from an untiered
read that reads the holder and the copy in one page: it counts and discloses the
prefix until the holder's page. The existing save-time re-decide
(`CopyOwnership::reconcile`, changed copy decisions, settled counted copies) still
settles a holder in another folder, so the final state matches an untiered read.
Chains follow one read at a time. A folder whose copy never finds its holder
re-reads that copy on each tier page that reads one of its pulled mains. Under an
account-switch claim cutoff, a holder whose session ended before the cutoff is
the previous owner's history: finish never uploads it, yet it still owns the
requests its copies hold, so a copied prefix from before the cutoff counts
nowhere at the new destination, whatever the page placement or read order. It
proves them, in its page or once finish has emptied it (`confirmed_empty_files`),
only with positive local facts: its file was last written before the cutoff
(the census record's mtime; a file emptied for another reason, such as a parse
with no positive usage, may be newer), the birth store records this location
as its session's only one (a path twin may carry its requests in a body that is
refused; no observation proves nothing), and its current
census holds the request. The named-parent fallback never uses it. Otherwise,
and for a deleted holder, its copies count the prefix and disclose it. The older paths a page selected through a family pull
and through a folder pull are counted on `source_finish` for diagnostics only.

Finish records a participant's tier done when its walk ended (or its census
completed, which an empty history does on its first pass), no selectable census
member is left, no terminal retry is held and its upload settled. A tier waits only
for work in flight inside the import: a queued file under a Claude account hold, or
an unchanged file (same listing stamp) whose every current entity has a permanent
refusal (the upload ledger's or an `UnprovenTerminal` quarantine) whose refused body
witnesses rebuild the file's stored body digest, stays
owed, retried and disclosed as before but does not hold the tier, and a
transport-settled pass whose only holds are account deferrals settles it. A pending
retry, shed, transport failure, lost ACK or conflict in retry still holds it. Under
the backfill-state lock the tier advances once every participant is done; the saved
advance returns the participants, and finish asks each for a paced pass. The census
cannot complete while deferred files are queued, so bootstrap completion follows the
final tier. While the destination is in the final tier, paced requests carry
`first_import = false`: those passes run at background QoS at the unchanged
first-import pace, while tiers 1 to 30 keep first-import QoS on AC.
`first_read_cutoff` keeps meaning 60 days; `tier_ready_cutoff` reports the highest
completed tier that the source also finished on its own pass (`finished`, which a
stop forgets), so a late, resumed or recovered source claims nothing until it
finishes a tier itself. The field is omitted otherwise, and the receiver keeps its
last stored value. The terminal report reads both from one backfill-state load.

Terminal scan status optionally reports `first_read_cutoff`, the destination/source's
first census end minus the fixed 60-day first-read window, as UTC milliseconds.
The first census end is saved once in `BackfillState.first_census_ends` before
collection, only for a missing index without prior completion. Generation-zero
restart uses that saved end for admission. Completion, replay and wider upload
windows preserve it. Existing stores without an anchor omit the field; check-ins
always omit it. Older builds ignore this optional map and drop it on their next
backfill-state save, so re-upgrade omits the cutoff for existing destinations.

- **Scan index** (`snapshots/scan_index_*`): per source, the bookkeeping of what was read and
  accepted: per-file progress and fingerprints, full-scan state, account and usage evidence. It is
  saved atomically under the state directory's single-writer lock.
- **Account history.** Ordinary Claude state-v2 saves compact stored account-window
  runs after custody merge and retirement, using the same checked summary as resident
  retention. Families go in key order and work stops between whole families once
  the archive-read allowance is spent; a refused family waits for the next load.
  Queued rollovers and opaque decode holds defer compaction. Row deletion and exact cold
  metadata publish together; loading stays read-only and idle maintenance owns reclaim.
- **Claude, Codex and Pi continuation** (`snapshots/tail_source/`, `durable_tail_codec.rs`): a completed read stages
  its running reduction into the state database; the pass's save commits it with the index. A later
  read loads the committed head, checks identity and the file certificate, and streams the pages,
  session facts (title, first prompt, workspace, opening settings; Codex also stores its agent
  label and prelude) among them: no transcript byte is
  read back for content. Corrupt saved state triggers a counted Full. A newer head
  format or unknown session-fact kind or version holds the file. This build decodes the
  MCP start-server roster as fact kind 6 version 1, or version 2: version 1 followed by one
  varint per row holding its Codex `deferred_tokens` (0 none, else tokens + 1), written only
  while a row holds them (an open Codex start whose deferred block was counted, or one sealed
  with its token group; a start sealed with a reason drops them). Rollback floor for version 2:
  0.1.279 (the first build that writes and reads it); an older build holds a file whose roster fact is
  version 2 like any newer fact, and continues from its checkpoint after upgrading again.
  Version 3 adds the proof flag, a 32-byte binding to the sealed opening, and one
  full-token varint per row after the base roster and deferred-token slots. A
  missing or mismatched opening drops the full-token counts after all fact
  pages load. Malformed proof flags and full-token slots are corrupt.
  V1 and v2 contain no full-token proof. A reader that supports only v1 and v2
  holds v3 or v4 files through the same future-fact path when it checks
  their tags. In 0.1.281 this covers singletons, first group members and
  independent members. A v3 or v4 first member of a continuous Codex group
  makes group boot return unavailable, so the census can stay pending until
  re-upgrade. A future fact on a later continuous member alone does not hold
  the group.
  Version 4 uses the same slots with message and rendered tool-token totals
  in place of the proof flag. Zero tool tokens and empty full slots mark an
  eligible opening before the list. The binding covers the session identity,
  open block and metadata witnesses, and the tool-list digest once counted.
  A mismatch drops the provisional evidence. A proven seal replaces it with
  v3, and an unproven seal drops it. V4 adds at most 3,892 bytes to the base
  roster. The counted prelude extension adds 32 payload bytes and at most
  33 encoded bytes including the length prefix. Rollback floor for v3 and v4:
  0.1.282. Don't downgrade below 0.1.282. The Codex prelude fact is v1, or v2
  (v1 followed by one length-prefixed extension). This build writes v2 for every start it reads from its first owned header:
  layout 1 holds its token state, open (`0,0,0`) or sealed (`1,1,1` with the request-1
  breakdown, or `1,2,0` with none), then the sealed group or reason and the opening proof.
  Layout 2 carries the same open state followed by the 32-byte digest of the
  counted tool-list row. It is written only with a counted v4 roster.
  Pre-floor readers would drop layout 2 as a later provisional extension.
  When they check the roster tag, v4 already holds the file.
  A start a non-counting build began stays v1, sends today's breakdown and
  `counted_before_update`. A later layout's sealed extension is kept opaque, byte for byte,
  with its breakdown; a later provisional one is dropped. A Full read learns the stored
  start first (`seed_full_job_template`) and never reconsiders a sent outcome: an equal
  opening proof re-sends it if the meter fails, and a v1-begun start keeps its breakdown.
  Rollback floor 0.1.265 (the first build that reads v2): rolling back to it or later holds
  nothing for this fact and sends the same breakdown. The MCP roster fact has its own
  rollback rule, stated with the roster above: an older build that cannot skip it holds the file. `codex_start_fact` counts staged v1 and v2 facts. An equal-size mtime move at or before the indexed read's nonzero ctime can
  restore from that read's certificate when size and stored mtime bind it to the entry,
  births are known and equal, and both bounded sample digests match. This removes a
  whole-file read for retention touches; ordinary later writes still read Full. A first
  touch after a long gap can still read Full; steady reuse depends on the lease cadence
  remaining within its backdate interval. A same-size mtime move outside that bound,
  forward or back, continues from stored state only when the file's write
  generation count proves it a touch: macOS APFS counts every data write, the same
  bytes rewritten included, and never a metadata change such as setting the mtime.
  The count is read with `fgetattrlist` on the held descriptor, before the samples,
  and is kept only when it is nonzero, the file system returned it and the volume
  is APFS (`fstatfs`, kept per device). A read keeps it only when the held
  descriptor reports the same count at commit and the read sealed the whole
  opening length; it is stored beside the certificate in the Tail head (envelope 2,
  writer capability 7) and compared only under the same inode and the same known
  birth. A proven touch reads both samples (the
  retained checkpoint's, or the restore's) and then continues as an unchanged
  file does: it carries the certificate's verification, earns
  no Full credit, and never enters `same_content`/`unchanged`, so an exact-stamp
  seal and Full-verification credit ignore the count. Without a count (another
  platform or file system, a zero count, a head written before counts, a file set
  aside) the rule above is unchanged. Freshness debt lists a proven touch at its
  indexed mtime, so the walk owes what it owed before the touch. Rolling back
  below the release that writes envelope 2 holds collection until roll-forward.
  Source fingerprints include metadata and
  bounded content samples, rather than a whole-file digest. Freshness debt clears only
  through the existing receipt proof on a later listing.
  Codex checks its ownership-affecting sidecar binding before reusing a head; changed
  ownership evidence reconstructs through the counted Full path. Pi stores its usage ledger,
  totals and fork state on the same Tail seam. The retired restart-record
  directory remains part of source erasure.
- **Workspace observations.** Native completion records a resolved repository binding in the
  session's Workspace fact before staging Tail state. The binding survives restart and directory
  removal; unsuccessful lookups remain unbound and can resolve on later ordinary selected work. Git
  worktrees keep the shared common-directory identity. Explicit non-Git and unknown folders can
  carry a sanitized directory basename under the workspace-label upload policy; labels never
  determine identity. Path-only Workspace v1 facts remain readable; only bound Workspace facts
  write v2. OpeningSettings has its own v2: the v1 payload followed by the request-1 MCP schema
  count, written only when that count is present (a measured zero included); without it the
  fact stays v1. Its v3 is v2 followed by request 1's image and document count, written only
  when that count is above 0 (so only for a measured request 1). Other fact kinds stay v1. An
  older reader holds a file with any fact version it cannot read. The per-file hold keeps the checkpoint and changes no money. Even if the file
  changed or was pulled as a forced family member (twin or native), it never reads Full. Such
  a member is unknown for copy ownership, so copies that depend on it are withheld for that
  pass. Builds released before this protection could read such a
  file once in full and keep only the facts they knew. No historical sessions are selected just
  to enrich metadata.
- Claude Desktop store discovery reads ordinary directories at any depth, retaining
  symlink rejection and the per-scan entry budget. Its identity census token enters a
  session fingerprint only when that session carries original Desktop identity evidence.
  Titles, account evidence and spawn lineage keep their independent fingerprint inputs.
  A census restart records the discarded checkpoint before starting a replacement walk.
- A clean census completion arms the next routine walk in process memory only.
  Routine walk pages use ordinary cadence when only their file allowance is full;
  resident-charge deferrals still request paced pages. A process restart, sidecar
  restart, changed traversal context, unhealthy retry or clean follow-up keeps pacing.
- Claude's identity-incomplete request census keeps source verification through a complete,
  loss-free Tail bound to the verified predecessor entry and head. This does not supply missing
  request identities, complete-negative evidence, Full credit or upload acceptance. An
  unverified one, which holds its root, gets one queued Full re-read (`census_verify`) per
  file state before save (RAM only; a changed file waits six hours after its last attempt),
  which growth after the queueing does not replace and which takes no growth claim; a
  loss-free Full releases the root, and one that stays unverified is not retried. Each attempt
  is counted by outcome in the `census_hold_release_full` process totals on the local census line.
- The Tail is one more kind in the same state database, committed in the same save as the index.
- Proven Codex compression and same-object relocation carry the existing logical state,
  fingerprints, exact ACK/context facts and debt without reading or uploading. Compression
  proof is an absent plaintext predecessor and its exact same-directory `.zst` sibling with
  the same session identity; a relocation requires physical object/content equality. The old
  and new graph closures, Tail keys, fragments and head binding move in one rollback unit of
  the ordinary save. A failed save exposes the complete old or complete new state.
  A provider-written new plaintext object follows the existing replaced-file path: one counted
  Full and one whole-session replacement. Returning the original object retains ordinary Tail
  continuation. The old archive catalogue entries remain readable by key and keep their field and
  cause ordinals. The generic retirement path deletes their rows on the next committed graph save.
- A parser or scan-identity version bump invalidates every saved record. A change that bumps one
  also migrates saved state forward, or it explicitly accepts the full re-read.

## Returning to an account

Claims record exact owner/API/machine/installation/OS-scope namespaces in trusted
owner-only history. Returning claims require live hardware and surviving custody;
same-owner rotation keeps the existing prior-credential policy. No orphan discovery.
Logout seeds proven outgoing history best effort; history I/O failures count a
skipped seed and allow logout/reset. Claim-time Unknown history still holds.
Forget invalidates old installation rows.
History-bearing journals use v3, rejected by released v2 readers. The selected
cutoff precedes activation; history is synced/read back before pending clear.
Existing aliases, loaders and exact destination ACKs retain all source custody.
Completion belongs to settled delivery, per destination/replay revision. Older
writers may drop that map, causing one bounded re-walk after upgrade. Quiet return
reads no bodies or parser bytes and sends no historical bodies; identity samples
follow uninterrupted census behavior. Server cutoffs still exclude pre-cutoff debt.
Deleted custody selects fresh, under existing first-read/cutoff gates, with no ACKs.

### Session-day counts

After 15 minutes of uptime, or at the first import step on a Mac with no
saved run, the context reader checks hourly for a run in
the current 8-hour UTC slot. Unless a first-install follow-up is pending,
a different or missing build on the last run in that slot allows one more
run with the day's remaining full-read budget.

For Codex, the plain rollout wins over its compressed copy. On the first
pass, the reader pins archives written in the last 30 days at their decoded
length. Import steps read those files after the opening answer arrives.
A later archive without a pin needs a first line dated within 30 days and
after installation or reset, plus the opening answer. A longer archive
resumes only when its decoded prefix matches the checkpoint. Both encodings
share the plain name, the last complete line offset and its samples.
A compressed read must reach the end of the frame on the same unchanged
file before any counts commit. An interrupted read retries from the start
of the frame without a repair grant.

Each source pass logs one `session_days` line. Compare `feature_bytes` with
`state_bytes`, the bytes from successful tracked state saves for that source.
A later verification failure leaves those writes counted. For each ordinary
shard save the estimate includes only `counts_shared_uncompressed`, the
JSON length of its nonempty counts arrays. For each sender settlement,
masking or consent rewrite it includes only the packed shard size in
`session_shards`. It also
includes `receipts_uncompressed` (the JSON in the acknowledgement's windows
map), plus install and clock file lengths. `frozen_uncompressed` stays zero
because projected pieces live only in memory. Shared zstd frames have no
compressed field boundaries.
`counts_all_uncompressed` includes counts in both kinds of shard saves and
`ack_packed` covers whole compressed acknowledgements containing windows.
Both are diagnostics outside the sum.

`upload_cpu_ms` covers the sender through its final receipt save.
`counted_bytes` measures the forward byte range on reads that fed the
counter, including any prefix before the window opened. `read_cpu_ms_est`
estimates read CPU at 0.5 ms per MB of that range.

Counting off can still charge an install, reset or settings change and
ordinary saves carrying earlier counts or receipts. The first source reached
takes the slot's initial clock write. Each source takes its own hint and
gate samples. If no source takes the initial sample, the worker logs any
pending clock bytes and errors once under `source=none`, outside product ratios.

Without a settings answer at the start of a pass nothing is sent in it, also when a later request
is answered.

For Codex, incoming text shares measured growth by estimated token count
where available. The first counted group in a user or developer message
includes an allowance of six or four tokens respectively. A nonempty tool
result includes ten tokens once. For whole cells, a single encoding of the
visible result counts tokens wholly inside each matched inner output.
These counts divide the result weight in item order. Without usable spans
the existing proportions apply. Images keep their original estimates.
Unsupported or uncountable text keeps its length with no allowance. This
changes attribution only. Lengths, measured totals and the evidence for
whole cells stay the same.

Each key also gets its tokens by how the provider charged them: cache read,
cache write (1 hour), cache write (5 minutes), input and output. An open
window keeps the order of what its prompt holds (`context_counter/order.rs`):
a list of key and tokens, appended where tokens are placed and deleted with
the window. Each admitted request is walked from the front of
that order, in the order a provider charges a prompt, so for one request the
keys of a type add up to the record's number. One charge waits on the
window until the next request, a compaction or settlement. At the end of a
pass a finished reply with an item or only thinking can settle immediately.
Usage lines of a pending reply can raise its numbers. They are compared in
the order of their own times, as the cost reader compares them: a lower line
written again at the charge's time or before it changes nothing. A decrease
at a later time, a higher line dated before the charge, or two lines of one
time that disagree cancel the charge. Without both times the written order
decides. Only the charge's latest numbers and time are kept, so a line is
compared with those alone and not with every earlier line, as the cost reader
compares it. A cancelled charge stays cancelled, and a line read after the
charge has landed changes nothing. The line with the latest time supplies
the day. Ordinary counts still
use the original request day and include requests declined for type totals.

Claude Code uses the cost reader's reply key and usage fields. Each file
keeps the last charged key's hash and the newest charged usage time. Another
key needs a later time at or after file birth. The ordinary copy allowance
of one minute does not apply. A reply dated before file birth is charged
by the file it was copied from. If that file is gone before counting,
the day's type totals can fall below cost. If two folders store the same
session under the same name, replies written after the later file's
creation can count twice, once in each file. So can a copied reply in a file
created while a pass is already running: when the file's creation falls in a
later second than the pass's start, the start is used instead, so a reply
written between the two looks like the file's own. The pass log's
`replies_before_birth` counts only declined replies dated within 60 seconds
before file creation because the reader treats older lines as copies.
`reply_lines_older_than_file` counts those older reply lines as a pass
reads them: lines, not replies, so it is high at a file's first read.
A forked agent's file opens with a `fork-context-ref` line that names its
parent, then repeats the parent's reply that launched the agent. The reader
treats that reply as a copy when it is the file's first, follows no other
counted line and is dated before the file. To know the opening line after a
resume it reads the file's first bytes again, only when the rest holds. A
copy that does not match counts as a request, like any recent copy without
a marker. When the parent's reply was written on several lines, this check
skips the first. Recent later lines without a marker add no request, no charge
and no opening, but their lengths and a cache change they report can count in
the agent's day.
If the line is ever renamed, `replies_before_birth` rises.
The replay age check remains a diagnostic and guards the first charge.
A record summing several prompts cannot supply one order.

Codex uses native records and the thread counter
intervals from the cost reader. The file retains the current interval,
open turn, highest closed UUIDv7 turn id and last closed id of any other
kind. A new UUIDv7 id must exceed the saved one. Other ids are checked
for an exact reopen. A mid-file read can begin inside a turn. Counting
from byte zero requires a turn start. In that case, Codex state first
created mid-turn starts closed, so the rest of that turn gets no type
totals.
A restatement, partial overlap or out-of-turn record gets no charge.
Declined requests leave the order alone. If their ordinary measurements
put growth out of step with the order, missing growth goes to `not_placed`.
A Codex reply cut off before its usage was written, at the very end of a
session that then stays idle, is counted as a request. It is marked as
unmeasured only if a later pass saves its shard after the file has been idle
for more than two days.
A compaction size can add ordinary unplaced growth without a type charge.
When a prompt gets smaller and nothing says what left, two parts keep their
keys: what the request read from the cache, and the window's start, up to the
size of the request. The rest goes to the key `not_placed`, as does growth no
item explains. Claude Code's requests after a change of model still hold the
start, though nothing of it is cached and earlier thinking is gone. For other
smaller requests this is concluded from their sizes. The start keeps the size
it was counted at, so thinking that left the conversation kept in it, or a
tool taken away, stays counted until the next compaction. A request smaller
than the start cuts it to that request, and it does not grow back.
Output is credited once to its own request: thinking takes the provider's
count and the reply's items share the rest.
A day also keeps how its requests cut each window's start (`starts`: one
entry per distinct cut, with the start's length, where each cache type ended
inside it and a request count), which is what dividing a start into parts
needs.
The rules above carry a number (`TYPE_RULES`). Raise it when numbers counted
under both rules would be wrong together: a changed request check, type, day
or model. A change of names only is not one; saved rows keep their names. Nor is it
one to give part of an item a key of its own, as in the release after
0.1.310, which took the app's reminders in front of a Claude Code message
from the message: every total stays. The next raise covers both. A
window open across such a change can hold a command's tokens under an old and
a new name, order rows around a cache boundary differently, and share and
round differently by row, until its next compaction. A raise has a price: a
day that loses its split by type can drop out of the complete days until it
leaves the period, for every Mac of the account. Whoever proposes a raise shows
how many days and tokens it leaves without types on a real Mac, and it goes out
together with any other planned raise.
A day keeps the number its requests were counted under, and zero when they
differ or a build without these rules counted one. A window records the number
at its first request because a charge can arrive before the ordinary prompt
size. An open window with missing or different rules drops its order, number
and waiting charge. Until compaction it adds no type totals and marks every
day it credits zero.
Rules 2 use the request checks above. Two items entering on the same request can
share a cache boundary in either order. Claude Code's string stop reason
marks a finished reply. A later replay cannot revise a settled charge.

For Claude Code and Codex, the activity hint's `session_days_token_types_ok`
is the lowest `TYPE_RULES` the server accepts. A fresh whole number from
one through this build's rule number selects columns for the entire pass.
Otherwise the original body stays byte for byte the same, with no `names`
and only rows with nonzero ordinary counts, 16 cells plus images when nonzero.
Shared cases and by-row bodies keep `counting_version` 1, while a by-column
body carries the rule number of its typed days (`TYPE_RULES`, currently 2).

Each table by column is `[row count, column, ...]`. Equal cells share one
value, other columns list one cell per row and an empty table is `[0]`.
Pieces are split and packed with text inline. At assembly the sender
replaces text cells with positions in one `names` list per body.
Item tables always include exact tokens and images, giving 17 columns.
Days counted under this build's rules have 22, adding the five totals
in the order above. A day with requests or a compaction, no unmeasured
request and no credited token of any type is sent with 17 and without
`wake_ups` or a start table, because a zero would read as a count. After masking
and merging, rows join on window start, key and model. Either set of counts can keep a row, including `not_placed`
and output no later request carried. Missing counts are zero.
A reply crossing midnight can leave only type totals on its last day.
Layouts that omit those totals skip the empty unit. A later hint can
release it if the day was counted under this build's rules.

The first piece of such a day also carries `start_parts` (below), `[0]`
when no start in it could be divided. It is left out only when it is too
long for the piece, or would leave the first piece without a row; the starts
then stay whole. The receiver takes the table only beside rows of its own
piece.

A server's name in that table is one label, or the two labels its first
double underscore or its slash separates (`codex_apps__github` is sent as
`codex_apps/github`). A name of any other form goes unsent, because a name
the receiver refuses costs the whole unit. The names each kind can carry are
listed in `fixtures/context_counter/start_part_names.json`, which a test
here and the receiver's own name rule are both held to; each side pins the
file's SHA-256. An instruction file's path goes unsent when it holds a
character the receiver does not print (a control, format or private use
character), such as the joiner inside some emoji.

A tool, server, agent or skill name the name rule refuses goes unsent: its
tokens stay under the general label, or its start part under no name. Each
such use adds one to `names_refused` on the source's
`context_composition_v2_metrics` line, or to `server_names_ambiguous` when
the reason is a server whose own name holds a double underscore (the tools
of such a connector go by the general label today). The counts are per pass
and are neither saved nor sent. A path of an instruction file inside the
repository that goes unsent for its form counts in `names_refused` too.

A nonempty day with 22 columns can also carry `wake_ups` on piece zero.
Each row groups requests by reason and checked model. It counts requests
whose last accepted usage time is more than one hour after the previous
charged request in this file and sums their four input counts. The same
charge supplies the item totals and these counts when it lands. The first
request sets the clock. A compaction keeps it and any arrivals waiting
for the next request. Old saves without the clock, a dropped window or an
uncertain interval leave the affected day's field absent. A lost interval
affects the day of the next charged request, so an earlier day with no
more charges keeps its count. A measured day without a long pause sends `[0]`.
Claude Code uses explicit human and peer markers and command completion
notices. Several distinct arrivals count once under `several`. With no
proven arrival the reason is `unknown`, including every Codex request.

Piece zero of a day sent by column can carry `file_reads`. The live hint's
`session_days_file_reads_ok` permits path, file type, reads and estimated
tokens. At most 200 repository paths with at least 300 estimated tokens
each are listed in this form. Other reads count by type. A path needs
permission on the result and its call, including every command in a cell.
A failed or refused Claude Code call supplies no path. The reader resolves
`..` in the text before checking the file in the session's repository.

With `session_days_file_costs_ok`, labels and path permission, a typed day
can send 16 columns. Each row identifies a file or group, its type and
its parent model, part, tool and command. The two repository cells are filled
only for a file of another repository. A file of the session's own repository
has its path inside it. Others
go as `agent`, `temporary` or `outside`; one that is gone when its line is
first read has neither, except in the agent and temporary folders. In a session
with a repository, a file of another one goes with place `repository`, that
repository's id, its name and the path inside it. The name is the folder name of
the main checkout, or of the file's own checkout when the shared git folder is
not called `.git`; the place checked below is then that git folder itself.
In a checkout as git lays it out, id and name equal those of
`resolve_repository_identity`. Git's config file is not read, so a folder named
by `core.worktree` is not seen, and a repository that git cannot open is named
by its folder. Id and name come from the folders and the small
files git keeps in a checkout, never from a remote address. Git is not run, and
the disk is asked about the same paths as for a file of the session's own
repository, once a scan for each path a file or checkout is named by. It stays
`outside` where the checkout, or its main one, is the home folder of any account
or above it, is inside another account's folder, also on another disk, or inside
an agent's own folder, or is the top folder of a disk or a cloud drive, where the
checkout, its main one, its own git folder or the shared one belongs to another
account than the service, and where the name or path may not go out. In a session
without a repository it stays `outside` too. A day keeps a named one as `outside`
with the three texts in the path's cell, colons between: a version without this
place refuses that text as a path and counts the file by type.
A file in no repository has its path from the home folder on, in a session with
or without a repository. It is a real file, every folder above it is a real
folder, none of them a checkout, and it has the home folder's disk and owner: the
walk that looks for a repository proves this. In a session without a repository
the walk is made for such a path only, and opens nothing. It stays `outside` when
the first folder is `Library`, when the name of the home folder or of the account
stands anywhere in the path or is not known (the system names the account, not
`USER`), and when the path may not go out. A day keeps the
path after a colon, which a version without this place refuses too. It is sent
as `home` when the hint's `session_days_home_files_ok` is true, else in the
group `outside` with its cost. Reads
and size belong to the request before the result. The input counts follow
the charge through the prompt: a result's text earns each of its files the
increase in a rounded-down share per paying day and model. An image, or a
file with no name, keeps its weight and earns nothing here.
In a command that also does something else, the files earn the whole output.
The reader of the table applies the command's file part once.
A file that has a name of its own takes more of the limits below than one in a
group. Turning labels off removes waiting and live names and keeps reads by type.

A window allows 256 KiB of file detail. Results beyond it keep their
weight in the parent. The saved day groups up to 2,000 rows by name.
Above that, the lightest names join a group until at most 1,000 rows
remain, or all names have joined: `outside` for a file of the home folder,
else `smaller`. A day still above 2,000 keeps reads
by type. A previous list contributes reads without a parent or payment.
A previous reader ignores the new fields and loses that day's list on save.

At send time the groups `agent`, `temporary` and `outside` keep their rows and
take no part in the cut. Paths follow in descending weight until at least 80
percent of the weight of all paths, `smaller` included, is covered, or 200
names. Cache reads weigh one and the other input types ten. Remaining names
join the same groups by type and parent. The sender folds further to fit 1,000 rows
and the space left in piece zero after starts and items.
Every other read, without a name or a group or with a path that may not go
out, is in one `unknown` row per file type: reads and size, no parent, no
payment. So reads and size by type equal those of the shorter form. These
rows take no part in the 80 percent and always stay in the table.
If needed it sends the shorter form when permitted, then omits the table.
This selection changes no saved counts.

When the activity hint's `session_days_large_outputs_ok` is true, the rows of a
22-column day carry two more columns, the last: how many of the row's tool
results were above 5,000 tokens, and their tokens. The output of a command line
is tested as a whole: the count is on the main program's row, and each row has
its own tokens. A size is the reader's estimate when
the result arrives, and it is credited to the request that carries the result.
A day partly counted by an earlier build goes without the two columns.

A command line has a row for each kind of work and program. The programs share
its output by the lines each can print (`head -20`, `sed -n '1,60p'`); those
without a limit share the rest. The main program has the largest limit, 20
lines without one, and the first in the line when equal. The call, its status
and an image are on its row. Loops, groups and `$( )` have equal parts and one
row for each kind. When the hint's `session_days_extra_calls_ok` is true too, a
last column counts the commands in which a row's program ran beside the main
one. A day partly counted by an earlier build goes without it.

For `git show <version>:<path>` the path is checked below the root of the
checkout that holds the folder git ran in, and `~/` is the home folder. The
version never goes into a name. There is no name when that folder is not known,
or when the command leaves open which folder applies: a `cd` after `||`, in a
branch or a loop, or in brackets that ended before git. Other commands
have a name for a relative path below the home folder only when the command line
starts with a plain `cd ~` or `cd ~/folder` and `&&`, `;` or a new line. That
ends with the next change of folder or an `&`, and a path with `..` has no name.

A piece holds at most 5,000 rows and 2 MiB. A day over either goes in
several pieces, and one whose first tables alone are over it waits, as before. The pass line counts `days_dropped_unsent`, days dropped at 14
days old without an answer, when their shard is next committed, and
`days_given_up`, days this build stops sending after a refusal. A pass that
cannot save can count a day again, and a label change after those 14 days can
count an answered one as dropped.

The run report carries two counts for each app. `session_days_not_sent` is the
sum of the pass line's `oversize`, `days_held_for_size` and `days_given_up`, so
a day counts each time a run finds it too large.
`session_days_oldest_unsent_days` is the age in UTC days of the oldest day that
was ready to send and got no answer. 0 means that the send went through every
folder and left no older day. When the send could not start, or stopped early
with no older day left so far, the age is not in the report. The count of
dropped days stays in the log.

When a shard is visited, a file idle for more than two days, with no
pending or current read, settles its last reply, lengths and calls. Its
window and prompt order stay available until more than fourteen idle
days have passed. A quiet shard keeps its windows until it is loaded, so
fourteen days is when a window may go, not when it goes. A session resumed
after up to fourteen idle days continues the same window, so ordinary
counts also grow where counting previously stopped until the next
compaction. If only settled keys remain, they share growth equally. A restart that skips bytes drops the window
immediately. Neither settlement nor closing reads the transcript.

Only a day counted under this build's rules waits for its open reply to
settle, whichever width it would be sent in.
For a pending charge on day D, the sender holds the day through server
day D+2 in UTC. From D+3 it tries to settle the counts in an already
selected checkpoint, even on a late first visit or after a recent touch.
This uses the same settlement as an idle read and leaves the window and
repair data intact. Before posting, the sender verifies and publishes the
replacement shards together with any masking changes under the account
and label fence.

If a save or verification fails after settlement starts, the sender
prepares the scope once more from disk with settlement disabled. This
second preparation holds only days with a still-pending charge through
D+5. From D+6 those days can go out with the charge still pending.
Other days follow the usual delivery rules. If preparation fails again,
the sender skips the scope for this pass. An account or label fence
failure stops publication and delivery for that scope.

Settlement needs a matching, caught-up pin and checkpoint. A file selected
for reading, awaiting repair or restart, quarantined or with a failed read
normally sends its day after the two-day hold with the charge still pending.
A later visit to the shard by the reader can still settle an idle
quarantined file. The reader skips a pending charge with unread data,
a failed read this pass or a pending repair or restart.
`charge_left_waiting` counts a typed day once when the sender saves
acceptance of all its pieces with the charge still pending. Later
settlement can send a revised day.
`charge_days_held` counts the days a pass held past the two-day hold
because the save of a settled charge failed. It counts per pass, so a day
held on three passes counts three times.
`unmeasured_capped` counts the unmeasured requests left out of a day sent
with fewer requests than that, because the receiver refuses such a day.
It counts each time a day is prepared for sending.

The receipt keeps the layout for all pieces, including those rebuilt from
the shard. A later attempt chooses again under a higher wire revision.
Changing the hint alone does not reopen an answered revision. After an
invalid answer the same build retries only when the layout changes.
A unit answered `not_applied` stays owed and is sent again on the next pass
while the other units in the body keep their answers. Resending has an end:
after three such answers in a row the build leaves the unit as it leaves an
invalid one. An accepted answer clears the count.

The Codex reader weighs owned input items from the outer header or a
verified replacement history until the first measured request. A file's
count record keeps the pending weights, checked labels and local digests
for matching base instructions and the preceding usage record across reads.
A complete start that fits the measurement keeps ordered end positions once
per window. Its first drained tally fixes its day after the receipt floor.
Closing a window drops pending evidence. Places remain while that window
is open or a retained day still names it. Label withdrawal masks names in
both pending and fitted parts.

The Claude Code reader instead indexes the client's own log of a request:
its shape (system text and tools), each message body and the request that
names them. The file's count record keeps, by hash, only their places in the
file, and only while a window waits for its first reply; shapes stay for the
file, because a request after a compaction can use an earlier one. The first
measured reply reads that one request's lines again by place, weighs them
and drops the index. Neither the index nor a checkpoint holds text.

Within the composition pass, the lent meter can also reuse successful cuts of
tool lists, system sections and rendered attachments. It keeps at most 512
digests and 8,192 weighted parts (219,136 bytes of array storage inside the
meter allowance). Names are byte ranges into the current inputs. Each cut
depends on the exact text and fields, the kind, label permission and whether
the window follows a compaction. Repository paths and connector ids are
resolved on every use.
The reader still verifies the indexed lines and fits each measurement anew.
A full table or an unrepresentable name just means doing the cut again.

Dividing happens on a unit's sums when its rows are made for sending
(`window_start/unit.rs`). Each start's `opening` row becomes one row per
group (`start_*` for a file's first window, `restart_*` after a compaction)
and `by_you` for a first typed message, and the parts of a group add up to
its row for each token type. A start whose request is not in the file, that
holds a block with no known weight, or whose parts miss the measured size by
10% or more keeps its one `opening` row and sends no parts. After a
compaction, a request can keep the first messages of another one logged
since. The reader takes them from there when that one is whole and has the
same system text and tools; it follows one such step and no more.

A Claude Code part takes a name only from a line whose own time allows it. A
body has no time in the log and goes by the last line with one. A line that
is skipped or cannot be read withdraws that permission until the next line
with a time. An instruction file is named only when its path is provably
plain: real folders from the checkout root down, no link at any step, no
`..`, no other checkout on the way and a real file at the end. Anything else
is counted without a name. A checked path is kept for the scan, up to 4,096
of them before the cache starts again, and nothing is saved. A checkout that
appears while a scan runs can be seen only by the next one.

A tool call kept after a compaction goes by its tool's name. Its result takes
the name of the call with its id in the same request, when both lines allow
names. The walk holds the ids only until it ends.

The Claude app logs a claude.ai connector by id and writes the connector's name
beside that id in an instruction update (`names::connector_server`). The name
takes the form a terminal session gives that server (`claude_ai_<Name>`, one `_`
for each run of other characters). An update from a client older than that
sentence names nothing, because there the same words would be the connector's
own. An id with two names has none.

Names come from two places. A start takes those of the instruction updates its
request shows, then those of the file. The file's own updates, on lines that may
give a name, fill a table in its counting record (`v2/connectors.rs`). A call
logged under an id is read as the same tool of that named server, so its call,
its result and its definition count like those of a terminal session, under
the same name. The name is fixed at the call. A
definition keeps its first name until a compaction. Two ids with one name are
one server. Without a name, with one that cannot be sent, or with a tool whose
name reads as a public product's, the row keeps the words it has for an id. The
table stays on this Mac. The next sweep of the folder empties it after labels
are turned off or the first day that may be named moves past a line that gave a
name, also when the folder has no session day (`Index::window_masks`). A new
count starts without one. No id is sent: a start holds it only until the walk
ends, where every part takes its name or none (`Walk::name_parts`). A skill
that a connector serves has no name.

For Claude Code, visible text shares measured growth by an estimated count
from the ctok port (`start_token_meter/ctok`). There is one vocabulary, the
newest, and every model uses it, also one whose name is new or unknown: only
the split of a measured total depends on it. Each text block is counted
alone. A tool result adds five tokens once, a prompt or a rendered addition
four. The counter runs offline and its estimate only sets a split weight, in
the same length unit images use. Text and method are never saved or sent. An
open step saves that weight, as before, and uploads carry the shares made
from it.
Rebuilt attachment fields, documents, tool references, ToolSearch results
and items with a text block over 2 MiB keep their previous weights. Replies still split by
length. Window starts use the same counter to size their parts, never the whole.
New vocabularies come only from public ctok releases.

An item enters with its length weight and its text is held in memory, at
most 256 KiB per window with its entries, and as much for the item being
read. `Window::split` counts held text when the step it divides landed on
several rows. A step on one row gives that row everything, and a window's
opening is never divided, so neither needs a count and no share changes.
Text over the bound, and what a read still holds when it returns, is counted
at once: held text is never saved. The rule for what is a row lives only in
`split`. While counting, the lent slot holds the counts of up to 32K words
and texts between words (1 MiB), and of up to 8K sections of 64 bytes or more
(128 KiB, by length and a hash seeded anew each pass, no text), for one pass.
A section ends after a line break that an ASCII letter follows. Longer words,
and any that find no free place, are counted each time. A 2 MiB block that needs
Unicode normalization can take up to 30 MiB of scratch until its count ends.

Each product keeps the last confirmed counting settings in its composition
install record. Both logout and account switch advance the epoch before
replacing credentials. The counts of earlier epochs stay and are sent only to
their own destination. An erase boundary saved by an earlier version applies. The daemon and its composition child process cache
handles to `window-send.lock` at the support root. Uninstall keeps this
empty lock file alongside the service lock. Under the composition directory
lock, each process checks the handle's device and inode against the path.
Replacement fences that upload and refreshes the handle. Each logout or
switch fence drains the current and all displaced files within one deadline.
A displaced handle stays cached until an exclusive drain succeeds, so the
next fence retries it after a timeout or error. Uninstall preserves the
admission file at the configured support root, including a legacy root.
The sender takes a shared lock under the directory lock
before checking the epoch and account. It releases the directory lock
before the network call and holds admission through the final response.
A transport failure permits one retry of the same compressed bytes.
The HTTP client uses fresh connections and follows no redirects. The
sender releases admission before taking the directory lock to settle.
Logout and switch take admission exclusively after advancing the epoch,
while still holding the directory lock. No upload is in flight once they
acquire admission. A lock error or a wait beyond 31 seconds (two 15-second
attempts plus one second) counts as `admission_failed`. The credential
change proceeds and a previously admitted upload can still send afterwards.

A reset preserves the gate under the state directory lock. Recovery after
loss of the install record creates a random era and rejects all counts from
other eras. When only the record is lost, the next answer that allows
counting makes a new one (`record_remade`). Each open file goes on from its
end at its next read, and no history is imported. A changed era or epoch at commit restores only the previous
counts from immutable shards and applies erasures. A local settings or
binding read failure skips the source pass. The install gate and each
record keep the server's `window_labels_on_since` and the Mac's first
confirmation of that value for the destination in UTC nanoseconds.
Both products share one wall-clock high-water mark in `v2/wall-clock.json`.
At each due pass start, around each hint fetch and before confirmation, the
worker samples the Mac's clock. Under the composition directory lock, it
saves each rise immediately by syncing a temporary file, renaming it
and syncing the directory. The stored mark never decreases. When counting
begins for a destination, the worker caps the mark in memory at the hint's
server time plus 24 hours; an unknown or unreadable mark counts as that limit.
Counting begins at the later of this value and the Mac's current time. Where a
file's birth time decides whether it counts from its first line, that time must
not be before this beginning or after the clock at the first read. Legacy install
and run marks are ignored. With no mark or temporary file, the worker
checks both products' install records and indexes for counting history
under the same lock. A counting era in either index rules out first use.
If an index or install record is missing,
any remaining scope files for that product also rule it out.
On first use, the worker immediately saves the local sample and counts
`clock_first_install`, even at pass start before fetching a hint.
A missing mark with prior or uncertain history, a corrupt mark or a
leftover temporary file requires recovery. The worker waits for usable
server time, counts `clock_recovered` and raises the mark to at least that
time plus 24 hours before removing leftover files and syncing the directory.

Each failed clock sample counts `clock_unreadable`, including lock, scan,
read, write, cleanup and sync errors. An unreadable mark stays untouched.
Ordinary composition and sampling continue. For the rest of the run, even
if a later sample succeeds, both products defer new label confirmations
and mask custom names on session-day reads and uploads.
Before sending under an unreadable clock, the sender persists the mask in
the affected checkpoints so a lost response cannot expose names on retry.
The installation keeps its confirmation times.

At first confirmation, the worker caps the mark in memory at the confirming
hint's server time plus 24 hours after checking the source, binding and gate.
It saves the later of that bound and the Mac's current time as the confirmation.
A legacy gate loaded without a fresh hint uses the full known mark.
A backward clock correction between a line's write and the next sample
can still expose that line's tool name on a deferred first read.
A crash or storage failure between a clock sample and its durable save,
followed by a backward clock step, can also expose that one line's tool
name on a deferred first read. With the clock more than a day fast, a line
dated beyond the confirmation cap can become readable after correction.

A line may contribute custom tool names only while labels are on and
confirmed, and only if dated no later than the Mac's time at read. With
names for every day it may have any earlier date. With a first day for
names it must be dated from that day on and at or after the moment counting
began here. Missing or invalid times mask
the line. Open calls and Codex inner items save their
line's label permission separately from composition classification. A result
can use a custom name only if the call, any contributing inner item and the
result all qualify. Missing checkpoint permissions default to masked.
Before reading or freezing a projection, a change or missing value in
either timestamp, or a first day that no longer allows the earliest named
line, permanently masks those names in accumulated
counts and open windows. Listed connectors retain a public provider ID
when masked. Each open window keeps a local 64-bit hash of each raw tool
name alongside its displayed name, latest definition size and load flag.
Only displayed names and their summed sizes and loads enter daily counts.
A request credits each new definition once. Compaction clears the hashes.
A Codex completion on `codex_apps` with app or connector ID
`connector_openai_search_service` counts as web search. Its result keeps
the same output matching and image attribution as other calls in a cell.
Completions attach to the last open call and share its result's tokens. The
item ID does not change that. An item with an ID of its own (`exec-`) ran inside
a code cell. Its call counts when its line is read, on its own row, with or
without an open call or a result. Such calls are kept apart from the window's
rows, whose order decides where a rounded token lands. A command a person ran
and input to a running command (`user_shell`, `unified_exec_interaction`) are no
calls. The result adds one call for a direct call, and for a cell in which no
item counted. What was cut or hidden and the images stay with the first share. An
image opened inside a cell has the result's call. A
cell that returns before the command in its text ended is a call without a
command name. The item ID also determines
whether to read a surface tag. It must match that call unless the call
is an open code cell or its wait. The checkpoint keeps that tag until
output arrives. Tagged results use the provider ID even with labels on.
Earlier call text keeps its original classification. Command names always
use the same closed list, regardless of readable labels. A command line has
one name, from the first program of each pipe that prints, or from the one
`xargs` runs in the same pipe, outside a group or a line that ends in a pipe.
Of several names it keeps the listed one with the largest line limit, where no
limit ranks as 20 lines and the first wins a tie, with `other`, or one of the
fixed pairs. A program that usually prints one line gives way to a listed one
that prints more.
Counting continues at the same offset and generation. The sender publishes changed checkpoint
shards through the existing manifest before saving the projection, keeping the
generation even when the source file is absent. Each generation also has a
totals file that holds nothing; a build that sends daily totals needs it.
A withheld receipt from an older writer invalidates the record's label
confirmation before counting or sending, including on subsequent days.
Before staging replacements under the worker lease, it removes unpublished
shards newer than every generation referenced by the current manifest.

The discovery index tracks scopes with outstanding units, including absent
files. A manifest ahead of the index rebuilds this obligation. Only a proven
first read from byte zero after consent can replace lower generations. Other
generations start at a positive boundary and join at an owned compaction.

Each publication adds changed session-day shards to the scope's outstanding
set. The sender loads the manifest and reads only those
shards. A missing, empty or invalid set, a generation or label mismatch,
or an unknown or conflicting receipt owner triggers a scan of every shard
in that scope and increments `full_scan` once. The label check includes
the destination and both confirmation timestamps. A change also brings
settled scopes back for masking.
In the same pass the commit keeps each changed shard it saved, decoded, up
to 16 MiB, and the sender uses that copy instead of reading the file while
the manifest still names the same generation and hash; each use counts in
`shard_handed`. Any other shard, or one rewritten since, is read from disk.

Receipts in unvisited shards survive a partial scan. Unresolved receipts
keep their owning shards in the next set. The sender narrows the set only
after saving any receipt changes. It skips revisions outside the positive
signed 64-bit range and every copy of a duplicate day key. Each skipped key
counts once in `bad_day` per visit. Its receipt retains withholding and wire
history without scheduling another visit.

Before the first POST, the sender removes any legacy cached pieces from the
saved acknowledgement and reserves the highest outgoing revision in the
scope's committed marker. Each new attempt uses a fresh hint and rebuilds
every piece above the marker and all saved wire revisions.
Transport retries within a POST reuse the same bytes. A POST closes
before its pieces charge more than 512,000 in all. A piece charges its bytes with
names inline, but at least 100 a row: the server's own limit counts a cell that
repeats in a whole column once per row. One piece always goes, however large.
A POST the server refuses for its size (413) leaves its days owed, counted in
`days_held_for_size`, and the POSTs behind it still go. Each later pass packs the
owed days again until they are 14 days old.
`days_file_costs` and `days_file_reads` count the days sent with a file list that
has costs and with one that has none. A day sent again counts again; an empty
list counts in neither.
Receipts settle only when every piece has a final answer. A wholly stale
day is final. If any piece is stale and another is accepted, the pass
counts `stale_mixed` once and the next pass resends the whole day at a
higher revision; an invalid piece still holds the day for this build.
A pending reply
keeps its request day available for later measurement or close. Seven-day detail
lists stop on the next pass after a complete accepted revision.

Ordinary pins and upload debt recover even if creating the first marker
fails. `markers_created` counts successful first writes. The sender waits
for a marker, and recovery checks for prior uploads before creating one.
A failed first-marker check or write on an indexed scope is recorded before
publishing new counts. The next pass retries without rebuilding matching pins.
With a valid index, an isolated directory entry error allows pinned files and
new files resolved to known scopes to proceed. Files with uncertain ownership
count in `files_deferred` and the discovery boundary stays in place.
An incomplete directory listing cannot establish a first install or reset.
During session-day upload, an unreadable shard increments `shard_failed`
and stays owed with its receipts intact. Eligible days in readable shards
still send. If a readable shard claims a key owned by the unreadable shard,
that key waits until both copies can be checked.

## Hot and cold state

Resident state stays small: what is needed to decide what to do with a file (identity, offset,
totals, revisions, acknowledgement references) and per-session-group summaries (current account,
flags, counts, cursors). Per-request evidence is read for the session group a decision affects and
released afterwards; whole-state copies are avoided because the allocator keeps freed memory.

- Reads are typed **Present / Absent / Unknown**. Unknown is never treated as absent, zero or
  proof; the dependent decision is held, counted and retried.
- Any lookup, index or filter that answers "not present" must be complete for its source and
  scope, updated together with the data it summarizes, and rebuilt when it can't be trusted.
  Otherwise its answer is Unknown.
- Memory is measured as `phys_footprint` for the whole process (see the resource fields in
  [docs/diagnostics.md](../../docs/diagnostics.md)).

Native pages also use a soft 230 MiB resident charge target. A completion charges the larger
of loaded Tail bytes and full encoded reduction pages, plus a per-file estimate. Files, path
twins, forced families and Codex join groups finish as indivisible units; an oversize first
unit always progresses. Remaining selected work returns to the saved traversal with its original
flags. This paces work without dropping data or claiming a hard process-memory bound. A saved
resident deferral, or a selection that filled its file allowance while source work remains queued,
requests another ordinary pass after 30 seconds on AC or 180 seconds on battery with Low Power
Mode off. While a first import is owed, the battery gap is 30 seconds until the seven-day
tier is read, then 90. Unknown power and Low Power Mode retain ordinary cadence.
A same-process re-walk after completion or a clean-follow-up retirement keeps routine
cadence. A terminal-unhealthy retry also runs at routine cadence when its problems are
file-level only: no namespace loss, directory cap, rejected symlink or watcher overflow.
Retry arming needs no same-process evidence: after a restart or upgrade, a kept
terminal-unhealthy traversal's first eligible retry walk is routine under those conditions.
The active routine marker is process-local and binds the scan context and census window;
resuming an unfinished walk after restart does not restore it. Resident deferral can still
request pacing.
Prepare, finish, server minima, upload backoff and background QoS still apply.
During a first backfill (not a replay revision bump), a Codex page that spent a byte budget with
work still queued also requests a paced pass.
While destination bootstrap is pending, runnable bounded-walk work or an owed clean follow-up
keeps the same first-import pacing, on AC and on battery. With no such work, sessions the server
refused until it knows their account ask for a pass when the first may be sent again. They ask at
most five times in a row; an accepted upload starts the count again. Then they wait for ordinary
cadence. Every request made during the first import carries the first-import flag, so on AC its
pages keep the thread's ordinary QoS instead of background; battery and steady-state passes stay
at background. When a source first sees an upload destination while its first import there is
owed, it requests one paced pass at once, on battery at the ordinary battery gap, instead of
waiting out the tier it carried from before. The request uses the index after upload settlement, including a first offer's final-page conflict. Metadata-only
retention, decode holds and unchanged held or conflicted debt grant no follow-up urgency;
queued unblocked siblings can still advance. Terminal-unhealthy walks use the scanner's own
retry eligibility. An AC request already issued may wake once after unplugging. Clean retirement
or bootstrap completion ends this request.

All scan-index saves use SQLite. A bound route with no published native store
publishes an empty graph at generation zero. The bounded fence sniff
distinguishes older input from a current-format claim. Publication replaces the
root with the verified native fence and reports `old_state_ignored` once if an
old root, shard directory or baseline was present. It leaves those siblings for
their existing cleanup owners. Collection waits for publication and adoption.
If a final database lacks its valid fence, the route holds. An authenticated
store must open and hydrate before collection can proceed. Unbound paths load as
missing, even when a detached index file exists.

Between cycles, a published route with an open store and a committed save in
this process truncates its v1 baseline to zero bytes once the baseline mtime is
at least 14 days old. It clears the preserved shard files and keeps the shard
directory. The remaining names still prove prior history.

The startup sweep truncates ordinary scan-index and upload-progress quarantine
copies to zero bytes after seven days, measured from the newest name or file
timestamp. It checks the checkpoint lock, writer liveness, ownership and file
identity before writing. The names still prove prior history.

Snapshot audits start from an empty in-memory graph, finish the traversal in
memory and aggregate every page. Each invocation reports the complete selected
source again; the report schema is unchanged. Audit state directories retain
only their privacy marker; old audit checkpoints are neither loaded nor updated.

## SQLite

SQLite runs in-process, so a query is a function call rather than a round trip.

- Small indexed reads are fine; batch only where it makes the code simpler. Use primary-key or
  index lookups, cached prepared statements and one range scan per group or kind.
- All writes of one publication go in one transaction; `BEGIN IMMEDIATE` is taken only at commit.
  No per-row commits.
- Read transactions stay short and never span parsing, uploads or network waits, so WAL
  checkpoints can run.
- Each state-store connection releases its own cache after its own pass, after maintenance
  and before cache gauges are sampled. Release is best effort; `cache_size=-8192` stays
  unchanged and the next pass refills the cache.
- Durability stays at `FULL`. Erasing data leaves nothing readable in the database, WAL or SHM
  files.
- Complete valid saves commit above aggregate charged-work targets. The 32 MiB target sizes the
  next collection page; crossing 256 MiB emits a counts-only alarm without refusing the save.

## One generic path per source

Claude Code, Codex and Pi share one implementation of discovery, selection, tail reads, read
counters, the Tail store, saving, erasure, upload, acknowledgement, status, counters and
switches. Per-source code is limited to the root layout, the file reader and reducer, and money
rules that really differ: copied-prefix deduplication for Claude, cumulative deltas for Codex and
forks for Pi. Source capabilities are table fields, not `== Source::Claude` checks in shared code.

Claude subagent path twins retain a native copied-request skip only when an earlier
same-member page fold holds that id and the occurrence's usable provider timestamp is at
or after 2026-11-05T00:00:00Z. Other requests and idless copies count through the existing
restoration path; the parent-repeat rule and listed-family behavior remain unchanged.

A forked child's copied first response counts at its root when the same root
path's page or valid persisted request census holds that id. Census freshness
does not revoke positive membership. With no witness the child counts it until
its next fold can prove the copy. A root rewrite replaces the census; the child's
next fold then follows that replacement. Membership proves local source presence,
not server acceptance. No extra reads or persisted fields implement this rule.

## Module map: `src/`

This is the tree as it is today, grouped by job. Most top-level modules still sit directly in
`src/`; the groups below are a reading aid, not folders. A name followed by `/` has production
child modules in a folder of the same name; a folder that holds only a module's tests is not
marked (four of the marked ones, `agent_configs/`, `composition_kinds/`, `context_composition/` and
`control/`, still keep their root in a `mod.rs` inside the folder).

The layout check below covers this crate's `src/`. It measures file sizes, names, headers, test
placement and the three flat lists; it does not measure visibility or imports.

- **Read path** (find transcript files, read them, reduce them to usage; no network):
  `snapshots/`, `transcript_acquisition`, `transcript_cache`, `snapshot_roots`,
  `snapshot_watcher`, `source_rotation`, `adaptive_collector`, `scan_clock`,
  `durable_tail_codec`, `heap_layout_bound`, `owned_heap`.
- **Upload cycle** (prepare, upload, settle the server's answer, retry timing):
  `snapshot_sync/`, `backfill`, `upload_policy`, `upload_receipts`, `client_report`,
  `telemetry_attach`, `session_attribution/`, `external_scheduler_attribution/`.
- **Server calls**: `snapshot_client`, `snapshot_retry`, `retry_tls`, `net_resilience`,
  `net_transition`, `relay_auth`, `grant_rebind`.
- **Accounts and quota**: `agent_status/`, `agent_status_refresh`, `quota_credit_model`,
  `codex_process_homes`, `account_nicknames`, `provider_daily_reference/`, `provider_calls`.
- **Provider sign-in upkeep**: `claude_browser_auth`, `claude_refresher`, `claude_spawn_gate`,
  `claude_upkeep`, `codex_sign_in`.
- **Context-window collectors**: `context_composition/`, `composition_kinds/`,
  `context_footprint` (with its Claude auto memory arm, `context_footprint/memory_inventory`,
  which resolves auto-compact and runtime defaults together for each Claude
  config folder when requested, subject to [Folder inventory limits](#folder-inventory-limits)),
  `context_posture`, `context_file_counts`, `instruction_inventory`,
  `mcp_inventory/`, `codex_prelude_footprint/`.
  The footprint worker reads and sends Claude Desktop scheduled task lists and
  matched launchd schedules only when both “Usage check from your Mac” and
  “Context scan” are on. Launchd schedules also require “Names and text”.
- **Local control API**: `control/`, `unix_socket`, `xpc_mach` (with `xpc_shim.c`),
  `control_plane_health`, `session_launch/`, `launch_events`, `agent_configs/`.
- **Process host and install**: `main.rs`, `lib.rs`, `daemon/`, `macos_service/`,
  `service_bootstrap`, `homebrew_step_aside`, `locked_state_dir`,
  `local_state_sweep`, `process_guard`, `keychain`, `app_bundle_version`, `command_env`.
- **Local telemetry and diagnostics**: `claude_local_otel/`, `otlp_relay/`,
  `claude_shell_telemetry`, `local_resource_diagnostics/`, `codex_scan_diagnostics`,
  `collection_health`, `source_health`, `tracking_confirmation`, `snapshot_audit`.
- **Local session views**: `active_sessions`, `detected_uses`, `claude_desktop`,
  `claude_session_registrations`, `internal_session`.
- **Small shared code**: `hex`, `canonical_json`, `key_shapes`.
- **Test support** (compiled only for tests): `test_effects`, `test_isolation`, `test_scratch`,
  `retry_allocation_probe`, `retry_integrated_driver`, and the `*_tests.rs` files.

A "snapshot" is one whole-session usage summary sent to the server. Several names carry the word
or sit beside it, and not all of them say what the code does:

| Name | What it is |
|---|---|
| `snapshots/` | The local read path: discovery, file readers, reduction to usage, the scan index, the state database and the wire model. No network. |
| `snapshot_sync/` | The upload cycle per source. Usage flows one way, to the server; the cycle also handles the server's answers and check-in. |
| `snapshot_client.rs` | The main HTTP client for the Ottto server: snapshot uploads and most other relay calls. A few calls are made elsewhere (`control/backend_http.rs`). `snapshot_client/ack.rs` validates snapshot acknowledgements. `snapshot_client/wire.rs` defines collector and agent status payloads. Collector and agent status, local health, provider daily references, inventories and context footprints share a sender in `snapshot_client/compressed_post.rs`. It gzips bodies of at least 512 bytes when the compressed body and extra header together are smaller than the original JSON. After a 415 response to a gzip body, the sender does not replay the refused body and uses plain JSON for later sends until the process restarts. |
| `snapshot_retry.rs` | Response size limits. It holds no retry logic; that is in `snapshot_sync/retry.rs` and `net_resilience.rs`. |
| `retry_tls.rs` | The TLS connector behind the daemon's HTTP agents. |
| `snapshot_audit.rs` | The `snapshot-audit` command: a privacy-safe local report. |
| `snapshot_watcher.rs`, `snapshot_roots.rs` | The file-system watcher, and the folders each source is scanned and watched in. |

The folder names `snapshots/`, `snapshot_sync/` and `state_v2/` stay as they are: thousands of
paths and test names use them.

## Layout and naming rules

These apply to new and moved code. Existing code that predates them is not rewritten for their
sake.

1. A folder's listing is its table of contents: aim for at most about 25 entries. Do not add
   files directly to `src/`, `snapshots/` or `snapshot_sync/`: put new code under the existing
   module it belongs to (`foo/bar.rs`, declared in `foo.rs`), and keep existing public paths.
   A genuinely new top-level feature gets its own folder (`foo.rs` with `foo/`), added in its own
   commit, and the same pull request raises the `src/` row in `scripts/source_layout_flat.tsv` so
   a reviewer sees it.
2. Group by what the code does first (a stage or a feature), by provider (Claude, Codex, Pi)
   second. Provider-specific code is a leaf folder, not a file-name prefix.
3. The file path mirrors the module path: `foo.rs` with `foo/` beside it. No new `mod.rs`, and
   no new `#[path]` or `include!` to wire code into a module.
4. A name says what the code does today. No ticket, phase or step codes, and no version suffix
   unless it is a wire or stored format version.
5. The folder supplies the context: `scan_index/health.rs`, not `scan_index_health.rs` beside
   `scan_index/`.
6. Tests live in `foo/tests.rs`, or in `foo/tests/<topic>.rs` when there are many. A short
   inline `mod tests` in a small file is fine. Test files do not sit in the same flat list as
   production files.
7. Every production file opens with a `//!` line that says what it owns now.
8. Imports name what they use. No new glob imports (`use super::*`, `use crate::x::*`) outside
   test modules.
9. `pub` only for what the binary or the integration tests use; otherwise `pub(crate)` or
   narrower.
10. A move is its own change, checked as described below, and never mixed with a logic change.
    File length alone does not justify a split: split along a real seam (a responsibility, a
    type and its methods, a phase).

`scripts/check_source_layout.py` reports how the whole crate measures up to these rules.
CI enforces a 3,000-line ceiling for Rust files under `src/` unless
`scripts/source_layout_limits.tsv` lists a different ceiling. With a base commit, CI
limits increases in individual ceilings and their total and checks added files. It rejects
any added production Rust file over 3,000 lines. Under this crate's `src/`, it also rejects
an added `mod.rs` or an added production Rust file without a `//!` line. A file counts as
added unless git sees an exact rename, so rename a file and edit it in separate changes.

The check also reports, without failing yet, when a directory holds more
`.rs` files directly in it than its ceiling in `scripts/source_layout_flat.tsv` (today `src/`,
`snapshots/` and `snapshot_sync/`). The ceilings only fall: lower a row in the change that moves
files out. The one exception is a new top-level feature (rule 1).

In shared code, `source-gates` counts `==`, `!=` and `matches!` against a named
source variant. It ignores `let` patterns and counts external test-only modules as
shared code unless their files are named `tests.rs` or `*_tests.rs` or live under `tests/`.
The lexical check misses parenthesized operands, `matches!` with `{}` or `[]`, raw
identifiers, aliases and comparisons generated by macros. See the `source-gates`
entry in the `scripts/check_source_layout.py` docstring for all limits. With a base commit,
CI rejects an increase for either `SnapshotSource` or `SourceKind`, counted separately.
Put each source's answer in a method that matches every source without a `_` arm or
in an item on the source's marker type.

## Module map: snapshots/ (target; migration in progress)

`snapshots.rs` and `snapshots/` are being split into the tree below by move-only changes. This is
the target, not an enforced layout; today much of the code still sits in files directly under
`snapshots/`.

- `snapshots.rs`: the facade (at most 400 lines): module declarations, re-exports and the entry
  points other modules call.
- `sources/{claude,codex,pi}/`: per-source code only, as described above.
- Shared stages: `wire/`, `discovery/`, `scan/`, `scan_index/`, `session_facts/`, `usage/` and
  `upload/`.
- Existing subtrees that stay as they are: `state_v2/` and `tail_source/`.
- `tests/`: tests that span stages; test data under `tests/fixtures/`.

Move-only changes are checked with `scripts/check_move_ledger.py` (every item moves byte for byte,
except that a fn with an unchanged body may have a signature rustfmt re-wrapped and a struct may
have named fields rustfmt re-wrapped; only visibility, `use`/`mod` lines, path literals and wrappers
change; a `use` binding kept by name keeps its target, visibility, literal-preserving attributes and
multiplicity; modules with moved items reject every added glob and every added explicit binding
beside an item-level macro call, except exact calls of the import-free macros the script lists and
calls inside an `impl` block; edits to listed validator files that anchor on moved code are
reported) and
`scripts/check_test_id_map.py` (every test keeps its ID or has a row in
`scripts/test_id_renames.tsv`, and its never-retry decision stays the same).
Whole-file moves are checked with `scripts/check_file_moves.py move` (a module file and every
file below it move byte for byte; only the old parent's `mod` line, one facade alias at the old
name and the new parent's `mod` line change; no `super` path in a moved file reaches outside its
subtree), after an optional change checked with `scripts/check_file_moves.py absolutize` that only
replaces such `super` paths with the `crate::` path they denote. Both modes are built for
accidental changes by trusted authors and fail on what they cannot reason about (include edges
into moved files, unlisted derives, attributes and item-level macros, allowlisted names rebound
anywhere in the crate, macros reached through `use .. as` aliases or `$m!` forwarding, location
macros, glob importers that see the new name, globs whose private items change with the move,
unknown Cargo targets, old-path strings after decoding escapes and normalizing separators and
case) and print their limits: implicit log targets, panic locations, approved derives assumed
context-free, runtime paths and `include!(env!(..))`.
`scripts/check_source_layout.py` reports how far the tree is from the target.
Public CI also runs `--enforce-new --base <ref>`: production `.rs` files added
against the base anywhere in the repository must have at most 3,000 lines and
warn above 1,500; files added under this crate's `src/` may not be named `mod.rs`, and added
production files there need a `//!` line. Exact (R100) file moves count as existing files; `*_tests.rs`,
`tests.rs` and files under `tests/` are excluded from the line ceiling and the `//!` rule. Existing
files remain report-only unless a rule is explicitly enabled with `--enforce`; a limits-table row
cannot exempt a new production file from the ceiling.

## Never drop data

- A size, count or time limit may pace, defer or spill work, with a counted warning or alarm. It
  never drops, strips or skips usage or account data. Display-only data is shed first.
- Holds are transient, resource or correctness holds. A held file that grows stays discoverable or
  is read through a counted path; a correctness hold never publishes and catches up by Tail when it
  resolves. Pacing maps that fill up evict the oldest entry and let the read happen.
- Large valid data finishes through bounded, restart-safe progress rather than waiting forever.
- Correct money is the right totals on the right account. A cold Full read, the RAM path, a
  restored record plus tail, a restart between pages and an upgrade produce the same totals and
  the same account placement. The money oracle in `snapshots/sampled_scan/transition_fixture.rs`
  and the `money_equivalence` CI job check this.

## One version

- A runtime switch is a support-directory marker, never an environment variable alone, and it is
  temporary. Its OFF state preserves existing behaviour except for explicitly documented changes.
  When retired, the feature is either on by default with the OFF path deleted, or deleted.
- No parallel old/new versions are kept "just in case": old formats are read once and migrated;
  retired persisted fields are decoded and dropped at the next save, and retired wire fields stay
  accepted by the receiver.
- Superseded paths are deleted with their settings, docs, callers and tests in the same change.

## Privacy

Transcripts never leave the machine. Logs, diagnostics and status carry counts, never transcript
text, paths or raw identifiers; types holding local-only text don't derive `Debug`. Identity is
never inferred across sessions, folders, machines, parent and child sessions, profiles or copies.
What a privacy setting removes from an upload is decided in `upload_policy.rs`, or by the builders
that read its settings; it never refuses a body, and hashes are computed afterwards from what is
sent. The same step leaves out a session title, label or skill with the shape of a key (`key_shapes`)
and gives such a tool the shared hidden name, its calls added up.
A path in a list of files or settings folders goes through one check for the owner's names
(`upload_policy/owner_names.rs`): the account's and the home folder's as a whole part of it, and the
path of the home folder. Such a path goes unsent, and so does every path while the account is not
known. The folder is still read and what was counted stays. The system is asked for the account in a
thread of its own, and an upload waits for it two seconds at most.
Where a folder or a repository goes by name, a home folder is called `HOME_LABEL`, also when another
name was saved with it. A folder inside one keeps its own name, and the ids stay as they are.
The Companion session list uses local titles and workspace labels before upload filtering.
Erasure (retirement, uninstall) reaches every store and is counted when it fails.
Print mode skips Claude Code's folder-trust prompt, so the daemon starts Claude Code inside a
folder taken from transcripts only when the user trusted it in Claude Code. Once per cycle the
`/context` footprint read (`context_footprint::folder_trust`) reads `projects` from
`~/.claude.json` and from each registered Claude config slot's `.claude.json`
(`mcp_inventory::parse_json`, `project_trusted`), each through one non-blocking handle capped at
64 MiB on the user read pool with its two-second deadline. A file counts only when it
and its folder are the user's and not group- or
world-writable (a slot's file is never a link; when `~/.claude.json` is one, the folder it
resolves into must pass too). On macOS the daemon refuses access grants in extended
ACLs on the opened file and required containing folders. It accepts deny-only ACLs.
A file that fails to parse grants nothing that cycle. A
workspace whose resolved path, or a folder above it up to the root of the git repository it sits
in (never the home folder or above; a nested clone or submodule needs its own key, as in Claude
Code), has `hasTrustDialogAccepted: true` in any of them, or that is a linked git worktree whose
main checkout has it, is read inside it, hooks on (`counter_source`
`claude_code_context_v1`). A worktree counts only when the user alone controls its folders, its
`.git` file names a record directly in the main checkout's `.git/worktrees/`, that record's
`gitdir` names the worktree's `.git` by its exact resolved path, and the main checkout's
`git worktree list --porcelain -z` holds a complete, non-prunable record for exactly that
worktree root. On macOS the worktree folders and `.git` file must also pass the ACL check.
The trust walk checks `.git` and worktree ownership from the open workspace
and verified ancestor handles. The child starts in the checked workspace by `fchdir`
(`claude_spawn_gate::start_in_dir`). Capture metadata uses the verified workspace and launch
folder while their directory identities still match. The upload keeps the original workspace
hash. Only the cycle's first trusted workspace runs without `--strict-mcp-config`. Claude Code
rejects strict mode with a readable, valid `managed-mcp.json`, so the daemon skips strict reads
in that case and counts them in `managed_mcp_blocked`. A refused read of that file
(including over 1 MiB) also blocks strict reads and MCP inventory probes. It
leaves the inventory config unknown, preserving the last upload and cache. Any other
workspace starts in one fixed, empty, owner-only folder, `<support>/claude-empty-cwd`
(`claude_spawn_gate::fixed_empty_working_dir`: one run at a time, refused when it is a link, not
a directory, not this user's, not empty, or on macOS when its extended ACL grants access
or cannot be checked). The child starts in the checked folder and keeps the reservation until it settles.
Contents that appear remain in place and block future reads while present. This route passes
the absolute workspace with `--add-dir`, always runs with
`--strict-mcp-config` (the added workspace's `enabledPlugins` could otherwise start an installed
plugin's MCP server), turns hooks off with `--settings`, and sets
`CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD=1` so the workspace's CLAUDE.md files still count
(`counter_source` `claude_code_context_add_dir_v1`). Its instruction inventory records
`started_at_root: false`. Both reads ask for the OpenTelemetry
exporters off with `--settings` (managed settings can still enforce one), pass
`--no-session-persistence`, and use a reserved `--session-id` (`internal_session`,
dropped by the local relay). A refused folder shows as `probe_folder`, and the trust files and
routes as `trust_files_*`, `trusted_workspaces` and `empty_folder_workspaces`, in the cycle's
metrics line.
Source removal, grant loss, logout, account switch and forget installation only stop
collection and keep local state; re-enabling a source resumes from it and drops
nothing, so nothing already sent is re-sent. User-facing detail: [docs/privacy.md](../../docs/privacy.md).

Local collection never depends on an upload setting. No read-side identity (file scope, Codex
group scope, traversal, memos, tier receipts) includes a setting, the attribution key, a
server capability or the replay directive; the upload filter applies them at send. Delivery proofs
keep the full upload context. A setting or capability flip therefore reads and sends nothing for a
file whose delivery is fully proven: it owes delivery, paid on the file's next ordinary read, and
applies to bodies from then on, never retroactively.

### Local ownership

`ottto-service` owns:

- account binding metadata;
- setup-run binding metadata;
- source/app health;
- local control token storage;
- repair planning and backups;
- diagnostics redaction;
- update and uninstall state.

Agents, the CLI, the macOS app, and the web app are clients. They should not
duplicate local setup or repair logic.

### Account and usage fields in uploads

The local platform must not upload raw responses, tool output,
command output, browser cookies, OAuth credentials, API keys, passwords,
absolute local paths. MCP tool descriptions and input schemas are the exception:
they are sent verbatim as the MCP server reported them, so they can contain
whatever text the server put there, including paths. Ottto does not add paths to
them.

Raw provider account and organization ids are identifiers, not credentials.
Agent status uploads carry them on the account block and on plan observations,
next to their domain-separated hashes, so the backend can recompute those
hashes from the original roles:

- Claude: the provider account UUID and the selected organization UUID.
- Codex: the ChatGPT user id and the selected ChatGPT workspace (account) id.

Only plain ids (ASCII letters, digits and `-`, at most 128 characters) are
sent; anything else is dropped.

The same agent-status carrier sends already-acquired account email and account
and organization/workspace display labels for account cards. Each field belongs
to its own account or plan observation; missing text stays missing. Safe text is
sent unmasked and unchanged, bounded to 320 characters for the account email and
255 for display labels. Unsafe or longer values are dropped, never truncated.
Paths, secret-shaped values and control characters remain excluded. Display text
does not establish account identity, payer, subscription selection, or historical
session ownership. This changes no collection permissions or provider calls.

The backend's existing accepted status fact retains these fields for replay into
its SOURCE account display read model. This forward path does not copy labels
into historical sessions or create a historical backfill. Other upload fields,
credit-balance labels, diagnostics, logs and support receipts retain their
existing redaction rules; email is permitted only in the named status display
fields. Tokens and credentials stay local.

Local usage snapshots use derived and redacted fields such as session ids,
timestamps, usage totals, model usage, hashed workspace identity, and
display-safe account or plan evidence.

### Folder inventory limits

The folder inventory reads up to 256 KiB per settings file. Agent status reads
up to 1 MiB per file. If any settings file exceeds the inventory limit or cannot
be read, the folder omits both groups of settings but can still report the day.
The inventory includes all eligible per-model efforts and up to 16 per-model
windows per folder. If the summaries alone exceed the 1 MiB upload budget,
the daemon skips the entire inventory upload for that pass.

### Turning live telemetry off

Opt-out must remove fenced
local config or Keychain state before backend setup-key revocation completes.

## Collector approval continuity

Daily provider reporting approvals survive daemon updates and sign-ins to the
same Ottto account on the same physical Mac. An enabled bound approval can rebind
to the current relay device through its `grants/{id}/rebind` endpoint,
authenticated with that target device's relay token. The request sends the
stored grant version, new scope fingerprint, live hardware hash and original
disclosure; the server resolves the previous device. Successful rebind preserves
the grant epoch, consent-time build, account fingerprint and exclusions. The
local grant is replaced atomically. It never replays transcripts.

Live hardware must match the saved identity before collection and rebind. Missing
hardware proof stops collection. A copied saved hardware identity requires an explicit
forget-installation and new pairing before approval on the new Mac; fresh consent
alone cannot override the hardware check. A revoked or disabled approval is never rebound.
Terminal refusals stop retries for that binding until the binding changes or the
service restarts. HTTP 404 retains the stopped-binding behavior for servers that
have not deployed rebind yet. Transport, 429 and server errors use normal polling.

## Codex daily provider reference

With a live approval, `provider_daily_reference` reads the provider's own daily usage for
every Codex login on the Mac and uploads normalized scalar rows. Each tick reads the default
home and every accepted slot home once (never a home seen only through a running process),
keeps one login per opaque account (identified first, then the default home, then the lowest
slot id) and uses a slot only while its live token proves the pair it was registered with.
Logins are read most overdue first, each at its own 6 h cadence and breaker; a 429 or a
grant-wide refusal ends the tick. The attempt time is saved before every request, and a
request is never made when that save fails. `state.json` (schema 2) keeps one entry per
account and the latest discovery summary; status reads that summary and never a credential.
An answer with a `users` count above one anywhere is refused as workspace-wide. A batch counts
as stored only when its acknowledgement names the expected grant and its row counts add up;
when every batch of a read is stored as current, the account keeps a proof of that series,
and another login of the same tick returning the identical series is not uploaded again.
A login is one secure read and one parse of
its home's `auth.json`; the request token, `ChatGPT-Account-Id` header, attribution
fingerprint and account identity all come from that parse. Expiry and identity come from the
live access token; an id token only cross-checks the pair. A token lapsing within five minutes
is never used, and credentials are never refreshed or written.

Under the current disclosure every batch of one read carries the same optional
`account_identity` (the account and workspace hashes Codex session evidence uses) and the
same `collected_at`, empty batches included. The read's last covered day is always the last
complete UTC day at that `collected_at`. `provider_daily_reference::tests::accounts` emits the
producer fixtures in `fixtures/provider-daily-reference/`; the snapshots parity test emits the
cross-language identity vectors.

## Install variants

Ottto installs one of two variants per Mac: the app (`Ottto.app` runs
`serve-xpc` from its bundle) or the headless Homebrew formula (`serve`). Both
use the per-user launchd label `net.ottto.service`, and the app wins. Before
it takes the state lock, a launchd-started `serve` whose executable is under
a Homebrew prefix checks for an installed app (`/Applications` or
`~/Applications`) with an executable bundled service, a version at least its
own and a signature that satisfies the Companion code requirement. If that
app's own process runs for this user, the Homebrew copy hands over: it writes
its pid to `homebrew-handover` in the support folder and waits, holding no
state, up to 180 s for the app to take the job back with `--migrate-owner`
(launchd's bootout ends it). If the app quits or does not take over, it
removes the marker and serves. With the app installed but not running, or
while the app's `homebrew-keeps-serving` marker exists (the app restored this
job after its own takeover failed), it serves at once (`homebrew_step_aside`).
Doctor reports a second variant under `install_variants`. The release gate
runs the same decision through the hidden `service step-aside-check`.

## Local control dispatch

Control dispatch validates the protocol version, then checks the command's
caller policy. Local commands check caller authority before daemon-state poison
and release the state lock before dispatch. Session launch consume and report
also require a CLI token. Cached agent status checks caller authority alone.
Public updates and backend-token commands use their own handler paths. Identity
commands keep their handler-side authorization and invalidate pending launch
handoffs before mutation.

On macOS the default Unix socket uses the legacy support-directory address
when it fits. For oversized defaults, the CLI and daemon use a short name
derived from the effective support directory under Darwin's per-user
`net.ottto` directory. The support directory is resolved through the
filesystem first, so aliases of one directory select one address. `serve`
and `serve-xpc` resolve the address only after the state lock has created the
support directory. The legacy address given by `--socket` or
`OTTTO_SERVICE_SOCKET`, spelled through any path to the same home, means the
default in both processes; any other explicit path is literal. LaunchAgent
jobs register that legacy address, never the short one, so the binary that
binds resolves it, and an older release run by the same job never creates
`net.ottto`. When the short address is needed but Darwin's directory is
unavailable, connect and bind refuse rather than fall back.

The listener publishes a mode-0600 socket through a held, mode-0700
directory. Clients check that directory and its entry before connecting and
require the same filesystem identities before writing. The reserved name is
matched case-insensitively before it is resolved, so a link at any spelling
is refused. Mode checks alone miss extended ACLs, so any ACL `allow` entry
for an account other than the owner on the Darwin directory, `net.ottto` or
the socket is refused; covering inherit-only entries on the Darwin directory
keeps new entries from inheriting a grant. Missing entries use ordinary
startup handling. Unsafe permissions, ACLs, links and paths that change
during connect produce a non-retryable socket-path refusal (exit 18). A
generated job carries no socket variable, and an explicit shell socket
override stays local to the invocation. A Terminal session launcher exports
the service's support override, if any, for `launch-check`, and the launch
plan unsets it so the agent does not inherit it.

## Cloud connect signer channel

`control/cloud_connect` is the service side of connecting a cloud account from this Mac. The
Ottto app holds the Secure Enclave keys and signs; the service talks to the Ottto server and
never sees a key.

- **Channel.** A second Mach service, `net.ottto.service.signer`, separate from the control
  listener. The service renders it into its LaunchAgent (`MachServices` and
  `serve-xpc --signer-mach-service`) only when an app bundle installed it, and opens it only
  when its own signature is the release `ottto-service` (identifier and Developer ID team) and
  no `OTTTO_COMPANION_*` override is set. There is no dev, ad-hoc or socket mode. A listener
  that cannot start is logged and leaves the signer unavailable; the control listener and socket
  keep serving.
- **Peers.** Each peer must run as this user and pass
  `xpc_connection_set_peer_code_signing_requirement`; libxpc then checks every message it delivers.
  The app and service requirements pin their respective identifiers, the team, and the Apple
  Developer ID leaf and intermediate CA.
- **Wire.** JSON `{"signer_protocol":1,"id","command","args"}` in, `{"signer_protocol":1,"id",
  "ok","result"|"error":{"code","status"?,"outcome_unknown"?}}` out. The shared fixture
  `fixtures/cloud_connect/signer_wire_v1.json` holds every command and result byte for byte; the
  service tests and the Mac app's tests both read it. Every connection sends `signer_hello`
  first; its result names this Mac's `binding` (device, generation, organization) and the
  server's `agent_connect` status, each null when unknown. The service refuses anything else on
  a connection without a hello. An empty hello supports AWS. The app advertises
  `approval_kinds` containing `aws_account` and `gcp_billing_export` to enable Vertex too.
  Only a verified connection advertising the Google kind receives a Vertex approval.
  Its capability disappears on disconnect. The commands (`cloud_sign_poll`, `cloud_sign_result`, `cloud_keys_claim_start`,
  `cloud_keys_claim_status`, `cloud_keys_enroll_prepare`, `cloud_keys_enroll`,
  `cloud_keys_revoke`) exist only here, never on the control channel.
- **Signed writes.** A prepare builds the body once, hashes
  `method + "\n" + route template + "\n" + body` with the literal `{setup_run_id}`, gets a
  device challenge for that hash, checks the challenge's signed facts (version, challenge id,
  run, organization, operation, attempt, hash, and an expiry within the operation's lifetime),
  and freezes body and challenge on the connection. The body and hashes match the server's
  enrollment vector, vendored unchanged as `fixtures/cloud_connect/enroll_wire_v1.json`. The
  send uses those bytes and `{challenge_id}.{signature}` proofs, after the signature shape and
  required proofs are checked locally. Revoke signs the empty `DELETE` body the same way; the
  server answers it with an empty 204. When the server specifically refuses the run token, the
  service refreshes and resends the identical request only if the run and organization both
  match the original binding. An ambiguous enrollment response requires a claim-state readback.
- **Browser claim.** The service selects the web origin from the (API, web) pair of the API
  bound to the claim request. It returns a link only for that origin's
  `/setup/cloud-keys?claim=…` route with the returned UUID and a valid forward key code.
  Source compiles only the production pair. A non-stable candidate build may add one staging
  pair with `OTTTO_CLOUD_STAGING_PAIR="<api origin>|<web origin>"` at build time; the stable
  packaging path refuses to build with it set. The pair chooses web links and the approval
  `aud` (the paired web host) only. Which APIs receive credentials, including the device secret
  on token refresh, stays `validated_api_base_url`'s decision, which trusts that staging API
  only in such a build.
- **Sign queue.** In memory only: a device proof lives until its challenge expires and an
  approval until its `sign_by`; one request per approval id, and a new approval supersedes the
  attempt's older one once the replacement passes the expiry check. Expiry bounds the queue; the
  server's attempt limits bound how many requests arrive. A request goes to the first verified
  connection that polls it, only that connection's answer counts, and a DER shape check guards signatures.
  An ended connection drops its prepares and returns its requests to the queue.
- **Confirming this Mac.** `cloud_connect_confirm_mac` queues one `confirm_mac` request for the
  app, or joins the open one. It carries no text or data from the caller, and its reply is only
  where the request stands: no code, link or key. The app decides whether to show it and runs the
  check. An offer ends after five minutes without an answer, or after 15 seconds when no app takes
  it. A started check ends with the app's answer, with the app's connection, or after 40 minutes.
  The app's `confirmed` grants nothing: the CLI goes on only when the server reports a key for this
  Mac. An app without a key answers a device proof with `no_key`, and the CLI then asks for the
  check instead of waiting for a signature.
- **Wake.** A new request can trigger a wake if no hello or wake attempt occurred in the last
  three seconds. The service checks its app bundle and runs `open -g -a <app> ottto://cloud/sign`.
  This unauthenticated hint carries no data. The app obtains requests over verified XPC.
- **Template.** The CLI selects the template ID, compares the server's template metadata with
  the compiled pin table in `ottto-protocol`, and builds the template URL from the pin. A missing
  or different pin stops before any AWS write. The service does not fetch templates.
- **Downgrade.** Reinstall and open the older signed Ottto app so it re-renders and bootstraps
  its LaunchAgent. Swapping only the service binary is unsupported because the installed job
  retains the signer Mach service and passes a flag the older binary cannot parse.

- **CLI.** Command-scoped local-control requests require the CLI token. Passive attempt
  status never presents an approval. Attempt status, cancel and Bedrock setup keep
  version 29, including `observed_aws_account_id` on Bedrock polls. Feature status
  keeps the default version for both sources. Vertex setup stops before discovery
  if the service omits `approval_kinds`. Vertex ensure, submit and poll use version 30.
  Ensure, submit and cancel obtain a fresh app device
  signature over the frozen HTTP request, with the literal attempt placeholder in the
  digest for attempt-specific routes. One lost reply or invalid proof can retry with
  a fresh challenge and the same request body. The native approval queue offers at most
  four new approvals per minute, and a retained answer allows an identical approval
  retry after readback. The daemon checks the approval's audience, organization,
  attempt, revision and source before it reaches the app. For Bedrock it checks
  the AWS account. For Vertex it verifies canonical bytes, device and generation,
  billing account, export project, table, location and the view, pool and provider
  derived from the setup code. Monitoring grants must be a sorted, unique subset
  of the requested projects. Only Touch ID can approve Vertex. If the app or
  Touch ID is unavailable, the service drops that request so a retry of the
  same approval can show a fresh prompt.
- **First connection.** On a Mac without a confirmed key, `connect --source bedrock` first settles
  everything that needs no person: workspace, app, admin role, an existing connection, AWS CLI and
  its sign-in. Only then does it ask for the check. A confirmed Mac keeps its order. Every ending
  keeps the code `keys_not_enrolled` and names itself in `reason`.
- **AWS.** The CLI checks the same compiled template pin as the daemon and uses a
  single exported AWS credential session for identity and CloudFormation. Setup
  state lives on the server. A resume re-reads the attempt and reconciles the verified
  stack ARN before submission. Cancellation can return a separate delete command for
  an ARN verified in the relevant account.
- **Vertex.** The CLI runs the embedded script once for read-only discovery.
  Before discovery, apply and undo, it verifies the embedded bytes against the
  compiled SHA-256 pin and passes them directly to Bash with `-c`.
  A device-signed ensure can wake an idle app before the CLI checks its live
  capability. Before applying, the CLI compares the server script version and
  SHA-256 with the compiled pin, checks the signer capability and re-reads the
  attempt. Apply requires the discovered account and bound location. CLI and
  service both validate the result against the expected target and setup code.
  The service stores no setup state. Only an explicit undo after a settled
  cancel can remove resources.
- **Local serialization.** Apply and undo take an exclusive lock on the same
  `vertex.lock` file under the OS user's `Library/Application Support/Ottto` directory.
  The CLI closes the file to release the lock and leaves the empty file in place
  so concurrent processes always lock the same file.

## Local health diagnostics

Verify checks local configuration and registration. Readiness reports no usage
and leaves Repair waiting for parsed activity. Verify authorizes before source
reads or result writes. Setup authorizes
before acquiring the process-wide scan lock. Telemetry controls require the
validated user and organization to match the connected local account, under the
identity lifecycle lock, and refuse work while an identity change is reserved.
Telemetry status and disable also require the validated device to match the
local health device binding and the request key id to equal the validated key id
(including both absent), before any local reads or effects for the action.
Codex daily-reference controls build their complete returned status from local
stores before releasing that lock. Browser control requires an HTTPS Origin
of ottto.net, www.ottto.net or app.ottto.net and a loopback Host with the
listener's port. Probes return their existing identity and detailed health
replies with that same Origin/Host boundary, without a token.
Other probe callers receive only liveness/version. Duplicate Host, Origin and Authorization
headers are refused. The OTLP routes refuse any request that carries an Origin header, on
every relay listener, before export capture and successful-export bookkeeping. The exporter
settings Ottto manages send no Origin header.

Local health events retain only the latest observation per Upload, SetupRead and
SnapshotSync family, per Verify source, and per ScanIndex source/reason/polarity.
The command ledger retains the latest terminal result per action. Both lists keep
insertion order; they are current diagnostics rather than a lifetime history in
status/CLI JSON or uploaded health evidence. Usage, upload bodies, receipts and
placement do not depend on this diagnostic history.

Status keeps its owned snapshot; control serialization happens after the daemon
state lock is released. Runtime observations belong only to that response;
reprojection replaces its observation.
ScanIndex catch-up materializes only the latest set and clear for each pair and
advances the observed transition high-water marks even across a long polling gap.

Accepted Claude request holders are recorded per source/session slot and contributor location.
Only an exact body ACK replaces a slot's counted, nonzero request hashes, including an empty set.
Copy removals consult those hashes before local ownership and census evidence.
An unreadable Claude Tail carrier leaves its saved removal groups in place.
A page that needs that carrier's proof withholds the copy through the request-owned hold.
A committed carrier head that stays unreadable for two saves is set aside for one counted
re-read. A newer-format head stays held. `claude_carrier_unknown` is recorded at reconcile
and again per page, so it can count a key more than once per pass.
Once the head can be read, a confirmed loss runs the ordinary copy correction.
Rows survive refusal, temporary census loss, historical replay and bounded rebuilds.
A destination change clears them; positive deletion prunes only hashes no stored copy names.
The rows confer no upload receipt authority. State layout 8 stores each slot separately;
older readers refuse this layout and require a forward update.

## Job fingerprint

The first qualifying human task supplies `job_template_id` independently of display
titles. Balanced leading envelopes are stripped, volatile values are masked, and
the first 30 and last 60 whitespace words are HMACed with the attribution key.
Only tasks with eight non-placeholder words and at most 64 KiB qualify. Equal
windows can identify different middle tasks; this is inferred grouping evidence.
A single file-bound field in the common Tail head stores pending eligibility,
a terminal no-id decision, or the identifier and key epoch. It survives native
Full reads and publication without a continuation checkpoint, including Codex
archives. A proven Codex path carry rebinds the decision. A same-object rename
can move a settled metadata-only decision by itself. Outstanding revisions keep
the existing carry hold. An unreadable head leaves the Full read without a job
decision. A certified checkpoint reset can restore the head from the read and
preserve surviving debt. Retirement and scope erasure remove the decision.
Indexed legacy runs have no eligibility. Unindexed files qualify only with
a known file birth time at or after the store's first layout 9 write. Layout 9
fences older readers at source load, before any head can be rewritten. The
attribution key must be available when a qualifying task is first decided. A
rotated key suppresses ids from the previous epoch. No new prompt text persists.
