# ScanIndex staged persistence: reader release N

## State-v2 store

State-v2 is the scan-index store for Claude, Codex and Pi. A daemon load that
names its support directory converts the source's v1 index to it, publishes a
durable fence and uses the store from then on. A load without a support directory
(unit tests, tools) stays on v1 unless the store is already published.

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
with `state_v2_value_admission`. Before a durable fence,
the existing import pause and alarm retain v1 collection and leave upload progress
unchanged. After a fence, the existing named storage hold and diagnostics apply;
no stale-v1 fallback or reset is permitted. See the recovery guidance below.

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

There is no rebuild. The retired restart-record directory is removed whole each pass and never
read; conversion adds no admission gate and requires no transcript re-read hours.

## Active reader behavior

Historical: this section records reader release N's legacy JSON path. A daemon
now converts each source's v1 index to the state-v2 SQLite store and uses the
store from then on (see [State-v2 store](#state-v2-store)); the legacy path below
is what a load without a support directory, such as a unit test or tool, still
takes.

This is the reader component. It reads legacy logical-schema-2 JSON and storage
format 1, and always writes legacy JSON with the existing semantic serializer.
After a sharded load, the next synchronous save atomically replaces the manifest
with a complete legacy index. It does not create, modify or collect shard files.
The shard encoder, migration switch and shard GC belong to a separate writer PR.

The production reader registers the private storage adapter, existing semantic
map codecs, explicit availability, bounded custody charging and local counters.
It accepts both representations and still writes legacy at every synchronous
save, retaining the full existing semantic compare-and-swap merge.

## SOURCE packet: candidate representation

The original index pathname is the sole atomic root. A legacy logical-schema-2
JSON object/array remains readable. Candidate outer schema **3**, storage format
**1**, logical schema **2** are independent of durable-tail record formats.
These assignments and storage digest domains need representation review before
production integration. No digest/generation is an acquisition or P4 receipt.

New files, relative to that existing root:

- `<index>.shards/metadata-<digest>.json`: one JSON object containing all shared
  serializer fields except schema, generation and the three sharded maps.
- `<index>.shards/{account,usage,census}-<bucket:02x>-<digest>.json`: nonempty
  JSON objects containing complete existing-key/value entries. These represent
  `claude_account_family_pending`, `claude_usage_family_pending` and
  `claude_request_census`, respectively. Nested history stays intact.
- `<index>.shards/.tmp-<32 hex>` and `<index>.storage-tmp-<32 hex>`: private
  create-new payload/root staging files; unreferenced crash leftovers are GC
  candidates only after current-generation validation.

Directories are owner-only 0700; new files are 0600. Final-component symlinks,
nonregular files, foreign owners, unsafe modes and hardlinks are refused.
Existing trusted state-directory ancestors and the existing checkpoint flock
remain caller preconditions. Payload paths are derived solely from allowlisted
slot labels and validated lowercase digests, never manifest-provided paths.

The strict, bounded manifest schema is:

```json
{
  "schema_version": 3,
  "files": {},
  "storage_format": 1,
  "logical_schema_version": 2,
  "generation": 1,
  "binding": {"source": "claude", "namespace_hash": "<existing 64 hex namespace>"},
  "padding_bytes": 0,
  "maps": [
    {"field":"account_pending","generation":1,"buckets":[7]},
    {"field":"usage_pending","generation":1,"buckets":[]},
    {"field":"request_census","generation":1,"buckets":[]}
  ],
  "objects": [
    {"slot": {"kind": "metadata"}, "generation": 1, "bytes": 2, "digest": "<64 hex>"},
    {"slot": {"kind": "bucket", "field": "account_pending", "bucket": 7},
     "generation": 1, "bytes": 100, "digest": "<64 hex>"}
  ]
}
```

The manifest's required `files: {}` is an empty old-reader compatibility
sentinel. Old header visitors require its presence before checking schema;
it contains no logical file state and never feeds the new logical view. A
nonempty sentinel refuses. Actual files remain entirely in metadata.

`source` admits `claude`, `codex`, `pi`; bucket field admits `account_pending`,
`usage_pending`, `request_census`; bucket is u8. At most 769 ordered, unique
objects (mandatory metadata plus 3×256 nonempty buckets) and 256 KiB root bytes.
Unknown envelope fields/tags/versions and root bindings refuse without quarantine or reset. Unavailable map objects instead produce scoped Unknown as specified below.

SHA-256 domains start with `ottto.scan-index.storage.v1\0`. Bucket assignment
hashes `bucket\0` plus the complete existing key and uses the first byte.
Object hashes cover `object\0`, compact JSON `(binding, slot)`, a zero byte,
exact payload bytes and little-endian u64 length. Root identity hashes `root\0`
plus exact root bytes. These are local storage integrity classes, not identity,
acceptance or upload evidence. The namespace must reuse the existing destination
scope; cloning a fixture must not invent a namespace from its scratch path.

A seekable logical JSON reader retains one payload FD, bounded descriptors and
streaming scratch. Integration runs the existing lenient semantic decoder on it.
All nested map values and held raw values remain under the shared field table.
This reader adds no new semantic field list and no acquisition or retry authority.

## Hard minimum downgrade and release notes contract

The minimum supported downgrade from the future shard-writing release N+1 is
**release N: the first published release containing this reader AND its completed
production integration**. A component-only merge does not meet that definition.
The numeric version of N is not assigned by this component PR. Before publishing
N+1, release notes MUST name the actual published N version and its reader commit,
and MUST say: **Minimum downgrade version: N. Do not install an earlier version
against a sharded scan index. Never delete, rename or replace the index to make a
downgrade start. Downgrade to N, allow a successful legacy save, then evaluate any
older downgrade against the existing logical-schema contracts.**

This is a hard release prerequisite: do not enable or publish the writer switch
until N is published and installed on an operator Mac with at least one
successful save cycle, its version is confirmed, and the release notes are ready.
The writer component remains draft until that prerequisite and the integration
qualification are met. No arbitrary version number is invented here. There is
no promise that forcibly running an unsupported pre-N binary is intercepted by
its installer. The intact original-path manifest remains an additional strict
schema refusal for 0.1.201; it is not the supported downgrade path.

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

A metadata-only legacy copy is rejected as the primary protection. An absent or
renamed original file becomes a fresh index in the old loader. Corrupt JSON can
be quarantined and rebuilt. A valid legacy stub could discard large-map state
if any marker is ignored, while retaining a full live legacy copy defeats the
write reduction. The minimum-version contract avoids those reset paths by
requiring a reader that actually understands every committed shard.

## Historical comparison with release 0.1.201

This comparison uses the 0.1.201 release and the development version at the
time of the investigation. Paths below are crate-relative.

| Input at the original index path | 0.1.201 | Development version |
| --- | --- | --- |
| Missing, including renamed away | `snapshots.rs:46026` returns `Default`, `LoadOrigin::Missing` | `snapshots.rs:46466` does the same |
| Syntax corruption, first event | `snapshots.rs:46079` routes quarantinable errors; `snapshots/load_containment.rs:641` renames to a corrupt sibling, syncs, returns `Default` at 645 | `snapshots.rs:46517`, same containment lines 641–645 |
| Recent quarantine, no armed repair | `snapshots/load_containment.rs:625` refuses with rebuild-loop error at 636 | Same lines and decision |
| Unknown schema / newer accepted-ledger version | `snapshots/lenient_decode.rs:1037` controls refuse; `:436` excludes strict refusal from quarantine | Controls `:1039`; non-quarantining classification `:435` |
| Outer schema 3 manifest with empty `files` sentinel | Header's required-files check `snapshots/lenient_decode.rs:1947` precedes controls; then strict `scan index refused: schema_version` | Required-files check `:1949`; same schema refusal |

Unparseable is not one universal category: JSON syntax and hold-budget errors
may rebuild; unsupported shape and strict controls refuse. Missing/Quarantined
origins count as fresh (`snapshots.rs:23669` historical, `:23870` current), so
none of the reset cases is an acceptable downgrade mechanism. Existing history
gates can limit collection after reset; they do not preserve the original index.

The fixture freezes verbatim historical control ordering, missing-files check,
error classification and load/quarantine branches with their source lines. A
source guard requires those decisions to remain byte-for-byte present in the
production decoder being exercised. Runtime fixtures call the real production
`ScanIndex::load` for missing, renamed, syntax-corrupt and future-version inputs,
including the frozen manifest. This qualifies those unchanged historical
control decisions; it is not a separately built full historical executable or
qualification of every old record decoder. Shared integration must replace the
source guard with its integrated-reader compatibility coverage where appropriate.

## Replacement and validation boundaries

Historical: this section records reader release N's legacy JSON path. A daemon
now converts each source's v1 index to the state-v2 SQLite store and uses the
store from then on (see [State-v2 store](#state-v2-store)); the legacy path below
is what a load without a support directory, such as a unit test or tool, still
takes.

Caller holds the existing checkpoint flock across open, semantic decode, full
semantic CAS/claim merge and legacy replacement. Retain the exact loaded root
through Clone/subsets; equal generation never substitutes for root identity.
Legacy replacement streams to a private create-new temp, validates its control
header, flushes/syncs, compares the original root again, renames and syncs the
parent. Post-rename errors carry `CommitPublished`; retain the published RAM
generation, pause effects and reload. Storage digests never act as P4 receipts.

The reader retains the existing full semantic CAS and serializer. Header/root
comparison does not replace retry-maxima merge or hold/repair checks. No change
to synchronous saves, scan identity, selection, money, or acquisition is made.
Fixtures cover seeking, two reads, shard-to-legacy rewrite, stale/equal-generation
roots, corrupt/missing shards and unknown manifests. Reader tests use a frozen
sharded bundle, not an otherwise-unused production shard writer.

No local cargo test. CI executes fixtures; guarded package Clippy compiles them.
Process-SIGKILL qualification of shard publication belongs to the writer PR;
no power-loss claim. Full typed production round-trip, hold/positional coverage,
resource accounting, 12k/100k measurements and P1–P4/E4 emitted-money equivalence
remain integration gates. This component changes no live daemon or state.

## SOURCE and money conditions: scoped unknown state

Outer schema 3 / storage 1 / logical 2, naming and digest domains are approved.
The root now has an explicit `maps` inventory, three `{field,generation,buckets}`
descriptors. Each object also records its reference `generation`. References
must pair with this root's generation; immutable bytes from an earlier physical
write can be reused under a new reference generation when their digest matches.
Generation remains one increment per published root; no parser/scan identity
changes. Empty inventories are explicitly known-empty. Absent inventories or
missing, stale, corrupt or undecodable buckets make ONLY their map UNKNOWN.

`Opened::Partial` carries metadata and independently known siblings, with typed
`MapAvailability::Unknown` for unavailable maps. There is no iterator/default or
complete legacy-JSON conversion for Unknown. It never authorizes retirement,
release, fence opening, acquisition re-read, whole-index quarantine or reset.
A partial generation cannot be saved/exported over its unavailable evidence.
Root binding/format or metadata-integrity failures still refuse because their
files/custody authority cannot be established. Known sibling data stays usable.
The production adapter must supply the existing semantic map decoder through
`open_with_map_validator`; semantic decoder failure becomes scoped Unknown,
never a default empty census. Structural `open` is available only in tests; already-serialized publication reconciliation uses a private structural helper. Production load cannot use a public no-op validator.

Unshipped draft roots have no compatibility inference: missing map inventories
or bucket descriptors remain Unknown, and absent reference generations never
become current generations. A known-empty map requires its explicit, paired empty
inventory. Unpaired metadata refuses the root; paired metadata remains readable
while affected maps block export and publication. Fixtures cover descriptor loss
for each of the three maps and the rejected unshipped draft shape.

`ReadStats` exposes `index_shard_unavailable{map,cause}`,
`scanindex_orphan_init_discarded` and `root_missing_reserved_only` on the existing
storage diagnostics envelope. These are fixed map/cause axes or scalar counts,
never keys, paths or digests. Integration drains counts on successful and failed
loads/publications and carries Unknown through semantic readers and Clone/subsets.
The reserved-root refusal adds one inline u64 to transient store read statistics
and one process-wide AtomicU64; it adds no retained ScanIndex or entry fields.

A new private `<index>.storage-prior` marker (`scan_index_prior_root_v1` plus
newline, 0600) retains negative evidence after root recognition or successful publication. It grants
no acceptance/acquisition/receipt authority. Missing root plus marker, legacy or
quarantine sibling stays fail-closed. No-root recovery first checks payload names
for reserved repair evidence, then validates all owned names/binding/digests
before unlinking owned fresh-init debris.
No transcripts or durable-tail files are traversed or removed.

The byte fixture runs the SAME real legacy ScanIndex serializer before and after
a real-shaped shard round-trip, comparing complete serialized byte arrays and
each moved map's bytes. A real `DurableTailStore::write_after_save` fixture
uses the committed root generation and restores its record after store restart.
The writer fixture executes an actual shard commit before that durable write.
An exhaustive metadata-complement assertion keeps every other serialized field
in metadata, including files/custody, fingerprints, versions, traversal and census
completion. This is a serializer round-trip, not a claim of identical physical
fragment ordering/whitespace or full emitted-money/oracle qualification.

Pinned downgrade fact, including absence of all three inline maps: 0.1.201
has logical schema 2 (`snapshots.rs:542`), header pass plus controls
(`lenient_decode.rs:922–923`), strict schema refusal (`:1037–1040`) and
non-quarantine refusal classification (`:436–438`). Loader `snapshots.rs:46079`
quarantines only Syntax/HoldBudget. 0.1.202 has schema 2 at
`snapshots.rs:566`, the same header/control sequence at `lenient_decode.rs:924–925`,
strict refusal at `:1039–1042`, non-quarantine classification at `:435–437`, and
loader quarantine branch at `snapshots.rs:46403`. The schema-3 root includes the
required `files:{}` sentinel, satisfying the historical required-files check
(:1947 in 0.1.201; :1949 in 0.1.202), then refuses BEFORE full map decoding.
Defaulted maps in the temporary header object never escape as a loaded index.
Exact refusal: **scan index refused: schema_version**. Neither pinned binary
resets, quarantines or loads the absent maps empty. No inline-map duplication is
needed; the strict refusal fence is retained and frozen for both versions.

## Reader N: visible version refusal

A source-aware schema or newer accepted-ledger version refusal immediately records
`scan_index_newer_than_app` for that source. The source row is unavailable and
its source-owned warning makes machine health degraded, preserving other
sources. Label: **Not collecting: update Ottto**. Hover detail explains that a
newer Ottto must load the index; preserve local state. No restart, reset,
quarantine or transcript read is added. A compatible root load clears it;
missing state or unrelated errors cannot clear an existing version refusal.

An accepted ledger older than the current version (0 or 1, from a build that
predates the version-2 ledger) is never migrated. Every JSON and native load and
save refuses it, keeps its bytes (a native open reads the versions before its
first write), and records the support-directed `index_shard_unavailable` status
instead; stderr names the older store once per source per process. Collection
for that source stays paused until the local data is reset. The user Repair override cannot rebuild it either, because its
identity carry refuses the same ledger.

Each source transition emits one content-free log. The next daemon status emits
one `ScanIndexCollectionChanged` event with only source slug, fixed reason,
blocked-source count and transition count in its payload, advancing projection
revision. Repeated passes/status reads emit no duplicate transition event.
Machine-health uploads retain their existing cadence and envelope.

Blocker codes remain open strings. The blocker's existing `source` wire string
now also admits a source slug; machine-level authority strings remain unchanged.
Existing backend and companion string decoders preserve unknown codes, with
known `degraded` / `warning` enums. Updated companion/web consumers provide the
short label and hover text; older consumers retain a degraded warning and the
clear-condition text. No field, enum tag, parser or scan-identity bump.

## Production reader integration

Each map is validated by its existing record decoder and admission policy. Held,
repaired or discarded records make the entire map unavailable; census validation
uses the same index visitor with its actual dropped-record count. Metadata and
known siblings are decoded together, preserving held-file family scopes.
Partial views retain their schema-3 fence until this typed adapter attaches the
three-map availability state. Clone, selected subsets and captured recovery keep
that state and an unavailable root witness. No partial view can be exported.

Any unavailable map leaves Claude family proof unproven, retains file/entity
holds, and refuses source acquisition before restoration, cleanup or selection.
Retirement, history release, tombstone/family-fence opening, retry admission and
native/money fold boundaries also fail closed. Known sibling maps and metadata
remain readable; no partial load becomes a quarantine, default index or global
reset. Only the fixed representation-version refusal maps to the newer-app
class; other storage shape/IO/repair errors stay repair refusals. A partial load
cannot clear an existing newer-app blocker.

Binding, root descriptor custody, the availability array, immutable held/raw
controls and exact retry-claim maxima are charged through the ordinary heap
visitor, including Arc headers and Clone custody. A separate preflight bounds
additional retained baseline allocations by the shared 8 MiB parked budget.
Root descriptors remain capped at 256 KiB / 769 objects. No field is added to
ScanIndexEntry; its native pin follows the canonical 560-byte bound after the
per-file context receipt change. Existing namespace
directories may be owner-readable 0755 if owned and not writable by others;
shard directories remain 0700 and new payloads/root/markers remain 0600.

`take_read_stats()` is drained after every storage open, including errors, and
after publication. The existing local_resources envelope reports cumulative
`scanindex_orphan_init_discarded` and `index_shard_unavailable` counts with only
the three fixed map labels and six fixed causes. No key, path or digest is a
dimension. Storage versions, logical schema, parser and scan identity are unchanged.

Integrated fixtures cover every map/cause, metadata/known-sibling retention,
Clone/subset/recovery, no retirement/release/fence/re-read/export, fresh orphans,
error-path stats draining, legacy rewrite/generation and admission/heap custody.
Runtime and macOS layout results are CI evidence, not inferred from compilation.
The N+1 release pairing and actual downgrade-stall release notes remain required.

An upload-progress lock alone is permitted during fresh initialization; an
actual progress file remains evidence of prior state. Existing authorized legacy
quarantine keeps an opaque, ephemeral recovery token bound to the exact preserved
legacy file and destination. The first replacement save verifies that custody
and that the root is still absent before publishing legacy; it consumes the
token. No sharded/Partial/missing-root load can mint it. Crash/restart without the
token retains strict refusal. Token hashes are CAS custody, never P4 receipts.

Partial metadata retains the existing absolute hold ceiling (8 MiB / 4,096
records) under shared admission: losing an unrelated map cannot defund negative
metadata holds by shrinking the proportional input denominator. Original logical
padding is retained once. Map validation keeps its existing admission policy;
this negative-only custody exception grants no acquisition or publication.

## UNKNOWN recovery, manifests and source health

A partial view refuses `manifest_for_window` before window parsing or fingerprint
selection. `scanindex_manifest_unavailable_refused` counts that refusal on the
existing local resource diagnostic envelope; no empty eligible manifest escapes.

The source-aware loader also sets the open-string reason
`index_shard_unavailable` while any map is unavailable. Its source-owned warning
uses the existing degraded machine-health projection. A complete successful
reload clears it; missing/quarantined state or unrelated read errors do not prove
recovery. Version refusal retains its distinct update-app reason. Only state
changes emit health events, and the first unavailable load of each episode emits
`index_shard_unavailable_alarm` on the diagnostic line. Per-map/cause counters
continue on every load. Payload dimensions contain only source, fixed reasons
and counts, never IDs, paths or digests.

Approved presentation copy is centralized in `scan_index_health.rs`
(`SHARD_LABEL` and `SHARD_DETAIL`). Consumer label mappings are a separate
presentation change; the open-string reason and known degraded/warning states
preserve compatibility without a new protocol enum tag.

The action remains `contact_support`. The existing interactive user Repair
route handles a whole-index rebuild-loop pause, not UNKNOWN maps: successful
partial loads clear that separate pause; arming returns `NotPaused`. Its override
reads identity from a legacy root and replaces the whole index from a carried
rebuild, whereas schema-3 metadata and healthy siblings must survive. It cannot
be presented as map repair. No shard quarantine, automatic repair, new
acquisition or recovery bypass is enabled here. A separately reviewed map-scoped
repair/restore route is an open release blocker; its rebuild cause and custody
rules require approval before implementation.

Per-map recovery fixtures corrupt a real shard, retain a previously prepared E2
page while UNKNOWN, restore the original bytes, then reload a complete view.
They exercise E2, finalization, context adoption and the manifest boundary,
compare resumed nonzero money and exact emitted bodies with an undamaged control,
and prohibit transcript reads while held and after restoration. The old partial
view remains unavailable; recovery never clears its flags in place. Writer
activation remains disabled until the installed-reader release gate is met.

## Reserved future repair filenames

The reader reserves N+1 repair filenames (class L, E7 design) inside the payload
`.shards` directory: exactly `prior-root-[0-9]{20}-[0-9a-f]{64}.json` and
`verified-complete.json`. Two prior-root records are tolerated during a crash
window. These names are opaque: N never opens or validates their contents as
objects, writes them, or removes them during recovery. With a valid current
root they do not change loading. With a missing root, ANY reserved repair file
keeps the `scan_index_root_missing_with_shards` refusal, before orphan cleanup,
empty initialization or publication. This counts `root_missing_reserved_only`
on the storage diagnostics line, including mixed orphan/control directories.
Absent prior-state markers cannot prove first installation; opaque controls
are evidence of possible history, never authority for a fresh index. With no
store at all, true first installation still initializes normally.
Malformed lookalikes remain unrecognized and refuse fresh-init recovery.

The writer's current-root GC also leaves these names untouched. It does not pin
objects reachable only from a prior root: a downgrade can lose that future
restore option while preserving current-root correctness. This reservation
does not implement retention, restore, an acquisition cause or a repair exit.
The minimum-N/downgrade-stall release-note requirement above remains binding.

## State-v2 ACK crash reconciliation

The upload body and entity-ACK protocol stay unchanged. For an authenticated v2
source, an owner-only `<index>.v2-ack-receipt` companion durably records the exact
next upload-progress bytes before replacing the existing progress file. It binds
the DB identity (including source and destination namespace), source generation,
progress generation, and both predecessor and replacement digests. The progress
file's fields remain unchanged; it is written as compact JSON, older daemons wrote
it pretty-printed, and every reader accepts either, since a receipt binds whichever
exact bytes were written. A save whose serialized ledger equals the bytes already
on disk writes neither file and claims no generation: under the progress lock, the
current receipt must still seal those bytes, and only the directory sync is
retried. Sources not on state v2 do not create companions.
The diagnostic upload history (`ottto receipts`) is truncated per row and expires
after 30 days; it cannot authorize recovery or substitute for a missing exact receipt.

For **receipt-first** crashes, replay the newest companion before applying any
source-DB handoff. Only its exact predecessor or replacement is accepted; replay
restores complete cache-head/refusal state as well as exact accepted body witnesses.
The runtime route performs this replay before returning a fresh or cached graph,
under its checkpoint lock and the existing progress lock. Progress loading repeats
that idempotent check before decoding; no recovery path reacquires the route lock.
For **DB-first** crashes, the committed `accepted.ack_handoff` retains the original
exact-body cleanup obligation. Reconcile progress first, durably remove only matching
ACKs, and then clear the DB handoff. A newer body receipt cannot be retired by an
older body's handoff. An upload error creates no acceptance, and an index save error
creates no retirement authority. Delivery is not claimed to be exactly once.

Missing/unbound receipts, identity mismatches, source rollback, corrupted receipts
and unexpected progress bytes hold the source without quarantine/reset. Counts-only
`ack_recovery_hold` and `ack_receipt_reconciled` events expose refusal/replay.
Receipts carry exact progress bytes of any size; no pre-POST size admission. Empty v2
progress remains durable so a missing ledger cannot silently reopen old work.

Before publication, the import owner must seal the proved original progress bytes
with `ProgressRecovery::seal_import`; this operation does not infer ownership from a
filename. The import owner independently reads back the receipt and verifies its
DB identity/generation against the closed-over source snapshot while holding the
progress lock through database fsync and fence publication. Original inventory
commitments and the copied `v1-readonly` baseline are verified before publication.
There is one retained pre-import baseline, including its referenced immutable
shards; saves and hydration create no additional backup copies. With a published
fence, an open store and a committed save in this process, maintenance truncates
the baseline to zero bytes at a modification age of 14 days and empties the
preserved shard directory. Both names remain as prior-history evidence. A build
resuming an unpublished import still verifies the original bytes. Uninstall
deletes it and its shards immediately alongside the DB/WAL/SHM, import remnants,
exact ACK companion and restart records; turning a source off and forget keep them.

The startup sweep truncates ordinary scan-index and upload-progress quarantine
copies to zero bytes when the newest of the filename timestamp, mtime, ctime and
available birth time is at least seven days old. The sweep requires the existing
checkpoint lock, an exited writer, and stable same-user single-link regular files.
The retained names still establish prior history and the scan-index rebuild cooldown.

Schema revision one uses the forward-only `user_version` runner and checks
`minimum_writer_capability` before writes. Nonempty revision-zero layouts are
refused rather than adopted. There are no destructive migration steps or automatic
backup restoration; newer schema/writer capabilities hold the source. Exact ACK
receipt reconciliation remains required before collection or settlement. Writer
capability 7 writes Tail head envelope 2, which adds the write generation count;
rolling back below this release holds collection until roll-forward.

Uninstall also removes the exact ACK companion. Maintenance reports
its count/bytes through `ack_receipt_inventory`; inventory alone grants no recovery
or GC authority. Baseline age/escalation gauges refresh after import preservation,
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
current; a published or ambiguous COMMIT reloads it. No production path writes these
rows yet.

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
Each save or import that writes rows reports `row_cap_max`, the largest written
row's logical bytes as a percent of its sizing target with its kind name, and
`row_cap_alarm` at 75% or more, including above 100%, which commits and never
refuses; digest-unchanged rows are not rewritten or seen.

For an unknown field or other state-v2 load failure, an unpublished source keeps
collecting through v1 and reports `import_paused` / `import_paused_alarm`.
After the durable fence, collection holds. A key, kind, control or version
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
