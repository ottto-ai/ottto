# Scan index record decoding

The persistence reader isolates record typing from JSON syntax. Activity and
accepted-identity damage drops only unusable positive evidence. Undecodable
file, entity-refusal and Claude family records retain opaque holds at their
original JSON field and key. Intact sibling correction/exclusion records for a
held family are frozen with it. Clones and partial commits share held payloads.

Holds grant no acceptance, proof, retry or mismatch bypass. Candidate, group,
publication, manifest and removal gates preserve their scope. This first slice
keeps holds until a compatible implementation understands the original slot;
it introduces no automatic release. A held file without exact incidence keeps
its prior membership UNKNOWN. Acceptance pruning, including partial commits, retains existing ACKs while
that uncertainty exists. This creates no acceptance or manifest membership;
an explicit exact empty set remains known empty.

Hold admission checks lexically delimited keys before String allocation and
charges their original wire bytes, values and per-slot bookkeeping before
retention: `min(8 MiB, max(input_bytes / 8, 1 MiB))` and 4,096 slots per read.
Intact file owners use inline ranges into the shared raw slot, without a second
payload allocation. Repairs release the complete charge; output restart admission
uses that same charge. Oversized
keys take the counted budget path without allocating a large key buffer.
Excess damage refuses the read or CAS. Bound collection loads from authenticated
SQLite custody. If that store cannot open or hydrate, its source holds and reports
the native recovery status. A route without published custody starts with an
empty native index. The bounded fence sniff identifies current-format claims;
files written in older formats supply no graph state. Malformed controls and
ambiguous duplicate fields still refuse in the detached decoder.

Previously carried ACK debt remains separate from ordinary ACKs. Each census
reports retained and history-held carried entries. Unknown original incidence
keeps its existing ACKs until an exact witness permits retirement. Releasing a
file suppresses its already accepted entities and transfers reconstructed
membership to the ordinary ledger. A partial commit retires debt only for the
files that committed.

CAS uses the same record policies as load. New opaque debt or an
incompatible negative-state repair found only at CAS requires reload before a
write. Matching holds permit unrelated commits and retain their exact raw slots.

This slice covers files, activity, accepted identities, settlement cursor,
native refusal records, Claude authority refusals, family pending/witness maps,
and the existing census codec. Other collections retain strict typing and
strict refusal until their domain gates are integrated. The canonical
Codex key-collision behavior remains unchanged.

The independent money-selection codec must drop/count only a bad file selection,
leave that file due for census, and retain other selection records. A money
ledger version or decode failure must return an error without moving or replacing
the ledger file. Adding claude_money_files requires coordinated updates to the
ScanIndex serializer, field registry and decoder dispatch; the census registry
assertion rejects incomplete integration. This contract does not add money fields
or change their owner.

The original-input lexical gate keeps scalar depth, quote/escape and number
state, with no container stack. Main-document nesting above 256 refuses in
place. Optional census evidence beyond that depth is drained and becomes
unknown/null as a resource outcome; its size never is, and the census field is
read whole. Only admitted input
reaches bounded grammar checks. Syntax damage within admitted data refuses. The syntax-only census pass neither buffers nor interprets it.

Negative repair provenance is one fixed-size digest and count, independent of
the corpus. The digest sums truncated SHA-256 commitments to field, key and
original record hash. Domain edits after load keep that commitment, so ordinary
transitions can save against the same damaged disk input. Changed nonempty CAS
provenance requires reload. Canonical saves remove the repaired input; an empty
current commitment contains no new damage and permits later partial/final saves.

The manual serializer, FIELDS registry and dispatch must change together.
An all-persisted-fields, non-default fixture asserts exact registry coverage and
an unchanged round trip through the shared decoder. An unhandled dispatch field
refuses in place rather than panicking.

The ClaudeScope shadow reader still treats held native files as absent. Before
money-ledger decisions become live, its walk must include held file keys as lost
debt. This is a prerequisite for enabling the independent money implementation.
