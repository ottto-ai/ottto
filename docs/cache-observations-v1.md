# Cache observations v1

The local Codex and Claude collectors derive numeric cache evidence from owned
requests while parsing existing transcripts. Upload requires the existing
activity hint to advertise `session_cache_observations:v1` through
`session_cache_observations_contract`. Missing, null, or unknown capability
suppresses cache patches and cache witnesses; local evidence remains available.
Capability changes reuse existing file upload-context invalidation.

Each affected request has a stable identity, actual previous and immediate-next
request slots, and separate baseline and episode-anchor references. Codex uses
canonical `token_usage_record` reports; legacy accounting echoes are excluded.
Claude uses resolved completed response reports after existing ownership proof.
Copied prefixes and uncertain ownership cannot create cache evidence.

Prompt tokens include cache reads, cache creation, and uncached input. Counters
retain null when unavailable, and known zero remains zero. Claude's input count
is normalized by adding reported reads and creation; Codex's input count already
includes reads. Uncached input is calculated only when all required counters are
known. Output counters retain the provider's reported value. Timestamps preserve
source spelling and precision; durations floor to nonnegative whole seconds.

The detector distinguishes unexpected loss, known rebuild boundaries, cold
starts, and ambiguity. Model/configuration changes and compaction are recorded
as competing conditions. `likely_expiry` requires comparable warm evidence,
measured Codex task-complete to task-start idle, and an observed stable
configuration. Claude completion-report gaps remain report gaps, with idle
unknown. These explanations are hypotheses; they establish no billing or
provider cache lifetime guarantee. Missing predecessors, uncertain order, and
unknown counters cannot supply an unexpected-loss baseline.

The optional `cache_observations` patch uses bounded upsert/retract operations.
Gate materializes the cumulative current set, so corrections and retractions
produce self-contained downstream evidence. V1 permits 64 operations and
128 KiB per patch; cumulative state permits 512 rows and 640 KiB. Overflow
reports partial coverage and omitted counts while preserving accepted evidence;
it does not silently evict rows or introduce another uploader.

Codex sessions exceeding 64 observations send the earliest 64 in owned session
order plus the exact number of later observations. Appends can complete the last
row's next-request witness without rotating prefix membership. Claude's existing
overflow gate is unchanged. Selection retains at most 64 rows; the existing
request replay and duplicate checks still scale with the retained request book.
This compatibility repair does not yet provide incremental detector execution.

Preparation validates both the patch and its actual completion against accepted
state. If either exceeds a budget, it removes suffix upserts and checks the merge
again. Codex trims in owned session order, including under-cap byte trimming;
fitting complete patches keep the existing event-ID wire order. Partial patches
never retract accepted rows. An accepted row that cannot be parsed refuses the
cache update rather than disappearing from the cumulative bound. A dropped
replacement whose ID is still accepted is not counted as omitted. Accepted IDs
outside the selected
prefix make omission coverage unknown (partial with a null count). If even a
metadata-only update cannot fit, the cache member is withheld and accepted
evidence remains intact. Withholding sends no cache metadata. For Claude Code
the server then changes a stored `complete` to `partial`; for Codex it can
retain stale `coverage: "complete"` and its old omitted count until a later
natural upload can send a fitting cache patch. The existing Claude reread
diagnostic carrier does not count these cache-upload refusals. Existing finished
sessions change only on their next natural upload; no new collection, history
read, replay, or version bump is added.

The omitted count is null (unknown) when the physical read report is
incomplete, duplicate request IDs
have conflicting slots, or a request timestamp cannot be parsed. These cases
send an empty partial patch, preserving accepted observations. Preparation also
uses null when accepted IDs lie outside the selected prefix, or when adding
trimmed missing IDs to a known overflow count would overflow `u64`. Byte trimming
alone keeps the count exact when the accepted IDs remain within the prefix and
the addition fits. A refused cache member sends no count at all.

A Claude session's files need not be in one scan page. A family file outside
the page is known by its request census record. An unverified record must be
complete and match its own index entry, otherwise the family sends no cache
patch; a path twin or a sealed prefix withholds it too.

A row whose request several files of a family hold is listed by one of them.
The root's file is preferred. Between two subagent files on one page, the file
with the earlier first response lists it. The other file works out its rows with
the request in place, so its next own request keeps its comparison, and then
drops the row; its coverage is unchanged. A root outside the page counts as a
holder by a record the money fold accepts as proof of that scan. When only
another subagent file outside the page holds the request, or the root's record
is not such a proof, the record does not say which file was first: the file on
the page drops the row and sends the others with `coverage: "partial"` and a
null omitted count. `complete` describes this list of the session's own
requests; it does not say that another file's upload has arrived.

Every cache patch declares `snapshot_head_etag:v1` and uses the accepted
predecessor etag for existing entities. A collector without that token first
settles grown ordinary usage with cache omitted through the existing optional
ordinary write authority, then probes that same frozen body through the existing
CAS contract. Server-mandated CAS skips ordinary
bootstrap; an existing changed head without a saved token then requires the
existing authorized reconciliation path. Conflicts fail closed, and conflict
challenges never authorize a cache correction. Exact head ACKs and numeric cache state persist in the
existing destination-scoped atomic upload ledger across completed cycles and
restarts. Legacy count-only responses cannot acknowledge cache evidence.

When the hint also advertises `cache_full_replacement:v1` through
`cache_full_replacement_contract`, a conflict answer for a session with no
accepted local cache state marks its patch `full_replacement: true` when the
patch says `coverage: "complete"`. A partial patch stays unmarked: the receiver
merges it onto its own rows and returns the result (`cache_state_ack:v1`). A
marked patch already completes from empty, so the receiver replaces the
session's cache state rather than merging onto a predecessor this collector
never acknowledged. The marker is transport-only (outside the body witness and semantic revision),
omitted when false, and dropped when it would exceed the patch bound. Only the
exact stored ACK of a marked answer records cache state, from empty. A session
with accepted local cache state, an ordinary upload and Pi stay unmarked.

The body witness hashes canonical cumulative cache state plus declared existing
curve/tool fields. Modern cache-only versions 15/16 normalize to public ACK
versions 13/14; cache-plus-curve versions 19/20 normalize to 17/18. Cache remains
neutral to semantic revision v2 and content-hash epoch 1. Existing accounting,
pricing, and usage authority remain unchanged.

A deployment that mandates head CAS must coordinate the existing producer
release floor and reconciliation support before rollout. Cache capability does
not grant missing-head or stale-head authority; pre-feature changed entities
without a token cannot bootstrap through a mandatory-CAS route.
