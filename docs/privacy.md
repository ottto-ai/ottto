# Privacy

Ottto separates local enriched data, live telemetry, integration connectors,
cloud billing connectors, and calculated estimates. The local platform keeps
local state and secret material on the Mac unless a user-approved setup or
diagnostics flow sends a redacted payload.

## Local Ownership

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

`ottto uninstall --confirm --backup-state <directory>` copies the local sync
state before uninstalling. That state contains local session titles, prompts and workspace paths. Keep the
backup private; the CLI writes its files as 0600 and its folders as 0700. The
local state folder is not excluded from Time Machine or iCloud backups.

The loopback `/control` endpoint requires an allowlisted Origin and a loopback
Host naming the listener's port. With that same Origin/Host boundary, `/whoami`
and `/local-health` return their existing machine identity and detailed health
replies without a token, including the pseudonymous relay-device id in health.
Other probe callers receive only liveness and version. The health endpoint never
returns the relay secret, account ids, or hardware UUID. Duplicate Host, Origin
and Authorization headers are refused. Origin and Host checks are browser
boundaries; they do not replace control-command token authorization. The OTLP
routes (`/v1/logs`, `/v1/metrics`, `/v1/traces`) refuse any request that
carries an Origin header and store nothing from it. The exporter settings
Ottto manages send no Origin header.

## Additional transcript folders

The Mac app can ask the daemon to collect from a Claude Code or Codex folder
you select. It can suggest recent Codex homes already seen on this Mac.
Suggestions stay local. The daemon keeps the registration, directory identity
and a random folder id in a private file. It checks ownership, links and
overlap before admitting a folder. Selection grants no access to sign-in
credentials, account switching or quota checks.

Normal collection settings apply. With their existing permissions, memory inventory,
Codex session-start footprint, context composition and the MCP tool catalog
can read confirmed folders. Confirmation supplies no account hash pair.
Previously unseen transcripts updated
within the last 60 days qualify for the first scan. A session or folder
summary may include the random id. The selected path stays on the Mac except
where Readable labels already permits a home-relative folder label.

You can remove a registration only after the folder is gone from its
saved path. A link at that path still counts as present. Until you remove
the registration, the daemon checks for the folder and can read a valid
replacement at the same path. An independently discovered running Codex
process can still make a home eligible.

Remove forgets the registration. It leaves uploaded data in place. Ordinary
deletion rules apply to local records. A surviving copy of a session can
supply a smaller usage summary. Protected Codex history can keep a scan
incomplete. Adding a restored folder gives it a new id, and the daemon may
read a restored transcript once in full.

## Device Details

Connecting a Mac (setup, claim completion and device registration) uploads:

- the Mac name, which is the macOS hostname, read for each request so it
  follows a rename;
- a one-way id derived from the Mac's hardware UUID (`IOPlatformUUID`), sent
  in the field `hardware_uuid`; the raw UUID is not sent. The derivation is
  fixed and public, so anyone who already knows the UUID can compute the id:
  it is pseudonymous, not anonymous;
- the OS family (`macos`), the CPU architecture and the Ottto version;
- `machine_id`, a one-way hash of the hardware UUID (of the hostname if the
  UUID cannot be read), a random installation id, and a one-way id for the
  macOS user account that runs Ottto.

Routine health reports carry `machine_id` and the install type
(`app_bundle_helper`, `homebrew`, `hosted_installer`, `dev` or `unknown`), not
the Mac name, the hardware UUID or any file path. The other health fields are
Ottto account and organization ids, versions, states, codes, timestamps and
short status messages; command output in those messages has local paths
removed.

A connected Mac with no app connected to Ottto sends no health reports. Instead
it checks its sign-in with Ottto once an hour and after the Mac wakes from
sleep, with at most two retries a few minutes apart when it gets no answer.
That check is one read-only request to the device status endpoint,
carrying only this Mac's device id and device secret. It sends no source, usage
or local data, and it changes nothing on the server. If Ottto refuses the
device, `ottto account` and `ottto status` report that the Mac needs to
reconnect.

## The Mac App

The Ottto Mac app is a client of `ottto-service`: usage collection and uploads
go through the daemon. The app doesn't read agent transcripts or agent
credentials, and it doesn't upload usage itself. It makes these network
requests itself:

- it downloads the Mac's icon from Ottto's servers, when there is one; the icon
  address includes the Ottto organization and device ids;
- it checks Ottto's update feed for new app versions (Sparkle) and, when you
  choose to update, downloads the new version;
- if Ottto's service was installed with Homebrew, a manual update check runs
  `brew update` and `brew upgrade` for Ottto.

Links and sign-in pages open in your browser, and a sign-in started from the
app runs `claude` or `codex`, which contact their providers.

When you open a login or session in a terminal from the app, it reads some
local details itself: the front terminal tab's tty (through Apple Events,
which needs Automation permission), the working folder and process details of
processes run by your macOS user, and up to 4 KiB of a project's `.git`
pointer files.

## What Stays Local

The local platform must not upload raw prompts, raw responses, tool output,
command output, browser cookies, OAuth credentials, API keys, passwords,
absolute local paths. MCP tool descriptions and input schemas are the exception:
they are sent verbatim as the MCP server reported them, so they can contain
whatever text the server put there, including paths. Ottto does not add paths to
them.

Setup scans can upload a redacted preview of Codex and Claude Code telemetry
settings. An eligible endpoint can include its scheme, host and port, including
private IP addresses and short internal hostnames. Codex preview values require
the TOML parser to confirm the assignment's scope.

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

Snapshots also carry per-session activity counts, whatever the Readable labels
setting: tool calls, shell commands, patch operations, files changed, lines added
and removed, web searches, MCP calls and subagent starts. Tool calls are counted
per tool name; the rest are numbers only. The commands, arguments, patches and tool
output behind them stay local.

Session links are off by default. When they are on, each session can upload up
to 50 links to pull requests, issues or merge requests (the URL's host,
repository path and number) and commit hashes found in tool output. These
include other people's work that a session only viewed. The daemon finds them
locally either way and uploads them only while session links are on.

The snapshot format keeps an optional `session_context_curve:v1` field, but
the daemon builds and fits no context curves, so none are uploaded.

Agent status collection also reports display-safe runtime defaults read from an
agent's own configuration files: Codex `config.toml`, and Claude Code's
`settings.json`, `settings.local.json`, and macOS managed-policy settings. Only
specifically named cost-relevant keys are read — model, reasoning effort level,
service tier or fast mode, approval or permission mode, sandbox mode, the
auto-compact window and switch, Claude Code's idle and precomputed compaction
switches (`idleCompaction`, `precomputeCompactionEnabled`), and Codex's model
context window —
together with a label naming which file supplied each
value. From a Claude Code settings file's `env` block only
`CLAUDE_CODE_AUTO_COMPACT_WINDOW` is read, as a number, because it overrides
the auto-compact window. Other environment variables and `env` entries,
credential helpers, status-line commands, permission allow/ask/deny rules, and
sandbox filesystem or credential rules are never read.
Values must be short scalars; anything long, quoted, path-like, or URL-like is
dropped rather than uploaded, and Claude Code's `bypassPermissions` mode is
treated as a local safety posture and never reported. Configuration that sets
none of these keys uploads no defaults at all rather than an empty record, so
"not configured" stays distinguishable from "not readable".

When a scan needs multiple uploads, `ottto-service` stores a temporary local
resume checkpoint containing only the semantic hashes of snapshots the backend
already accepted, their hash-neutral body witnesses, and a
one-way hash that binds the checkpoint to its relay device. It does not store
raw account/device identifiers, titles, prompts,
responses, paths, session ids, usage payloads, or attribution labels. The
checkpoint is scoped to the active collection policy and relay destination;
legacy or destination-mismatched state is discarded, and valid state is removed
after the final destination-scoped scan and bootstrap markers are durable. The
daemon prunes accepted hashes that are no longer present in the current scan, so
a permanently invalid session cannot make the checkpoint grow with every
historical revision.

Snapshot upload receipts, one per batch attempt, live in an owner-only local
SQLite file. Each new receipt removes receipts older than 30 days in the same
write, except each source's newest receipt, which stays whatever its age.
Removed rows are zeroed in the file once SQLite next checkpoints its write-ahead
log. A request-specific validated ACK may retain a
private content-free annotation with full semantic fingerprints, body-witness
versions and hashes, one-way session and destination identifiers, hashed
accepted-head or conflict-challenge references, occurrence counts, uploaded
cache-patch presence, two numeric usage scalars and coverage. Rejected entities
also retain a closed reason category (authority downgrade or other), hashed
machine/entity matching references, numeric usage floors, bounded decimal costs,
semantic activity time, and a count/digest of usage grains. Grain dimensions and
server detail strings are not retained. At most 50 entity records are retained
per receipt, with rejected entities taking the private evidence slots first.
Coverage explicitly reports truncation; a grain digest detects change but cannot
identify a decreased or missing hourly floor. This diagnostic
annotation survives ordinary checkpoint retirement; it never becomes ACK,
retry, checkpoint or publication authority. Raw session/account/device ids,
head tokens, request bodies, local paths and credentials are not retained.
Public receipt responses keep their existing abbreviated identifiers, and
private annotations are excluded from diagnostics and uploaded payloads.

Codex cloud tasks are listed under the same consent as local Codex sessions:
the workspace's "Usage check from your Mac" switch and the user's "List my
Codex cloud tasks" setting, both resolved by the server. There is no separate
per-Mac approval. The collector uses an officially documented,
upstream-experimental Codex CLI surface and invokes only `codex cloud list
--json` as the effective user. Each due work slice first reads the Codex
activity hint once over a short-lived source-scoped relay token; it lists tasks
only when that hint turns listing on and names the `cloud_session_changes.v3`
contract. Listing off, an older server, authentication failure, and network or
parse errors stop before provider access. `OTTTO_CODEX_CLOUD_SESSIONS_DISABLED=1` is the emergency kill
switch and overrides the server.

From each task the collector sends its Codex task id plus lifecycle,
timestamps, attempt count, safe environment kind and coverage. The task id
uploads as the session identifier, the same as local session ids; it opens a
task only within the user's own Codex/ChatGPT access. A task id that is empty,
longer than 255 characters, padded with whitespace or holding a control
character is skipped and only counted locally. The task title
and environment name are sent only while the same title and workspace-label
settings that govern local session uploads allow them; every request names the
settings it applied. The Codex CLI handles sign-in. After the command
the daemon may read `auth.json` in the CLI's Codex home to record a local
account hash. For this listing the daemon never sends that credential to
Ottto, calls private provider endpoints, or uploads raw CLI JSON, summaries,
URLs, diffs, worklogs, prompts, outputs, repository paths, environment ids,
or cursors. It never logs task ids or writes them to disk. The collector has
its own backoff and never writes upload receipts. A cloud failure never delays
a local upload.

The collector uploads a task only when its facts or the applied settings
changed since that task's last exact server acknowledgement (at most 200 tasks
and 512 KiB per request). A local digest decides "changed"; the digest itself
never leaves the machine. Each acknowledged task's digest and the server's head
etag are cached in the local upload-history file for 30 days under a local
digest of the task id, scoped to the backend destination, organization, user
and contract; the cache holds no titles or task ids, and unchanged polls never rewrite or extend an entry. A lost
response or lost cache write only causes the same task to be offered again,
which the server answers as unchanged. A per-task refusal, or a conflict the
server answers without its head, is remembered for exactly that content. When
the server reports a different head, the collector lists the page again once
and offers the fresh facts against that head.

Timing: the newest provider page is read every five minutes; after each listing
from which the server accepted nothing new the wait doubles, up to a day, and a
task the server accepts brings it back to five minutes. One daily crawl walks
every page, ten pages per work slice and continuing five minutes later where it
stopped, across UTC midnight, until it reaches an explicit official
`cursor: null`. There is no page or task ceiling. A cursor chain that repeats
or cycles (detected in constant memory), or a response without terminal proof,
ends that day's traversal without claiming completion. The raw cursor lives
only in process memory; after a restart the crawl starts again from the newest
page and the cache suppresses tasks already acknowledged. While listing is off
the hint is read again every 30 minutes, so the first listing can follow up to
30 minutes after it is turned on; a server without the hint route is rechecked
every six hours. Any HTTP 409 refusal is treated like listing off; a retired
contract (HTTP 410) is treated like a missing route. A nonempty CLI page
with no valid task identity and status is classified locally as
`provider_payload_invalid`; it never becomes an empty healthy page. A malformed
row is skipped alone and its valid siblings are still processed. The Codex
subprocess receives no provider API keys and does not start an interactive
shell.

The relay transport is composed only for the connected Codex Mac. Before
touching Keychain the daemon requires a connected local account, a Codex relay
device and a persisted connection sharing the same machine binding, and
validates the backend destination before reading the relay device secret. A
loopback destination is accepted only when the daemon process carries the exact
same developer override. No browser JWT crosses this boundary. Every hint,
provider, send and cache admission validates the current local identity; a
sign-out, account replacement or device rotation closes admission and waits for
already admitted bounded provider or relay I/O before replacing identity.
Startup removes the files of the retired per-Mac approval and nothing else.

Session attribution follows the same boundary. The daemon may use bounded
first-prompt material, provider-native skill metadata, and local scheduled-task
definitions to derive tenant-scoped HMAC identifiers. The prompt grouping id is
an HMAC of the normalized first prompt, keyed by a key the Ottto server issues
per organization (per user when there is no organization) and shares with every
Mac in it, so the server can compute the id for a prompt text it already knows. It uploads only while session attribution is on, and it stays
when Readable labels is off. Bounded native skill labels
are kept in owner-only local records independently of upload settings; retirement
and uninstall erase those records. The Companion
session list also keeps local titles and workspace labels when uploads omit them. When the
existing **session titles and minimal descriptions** setting is enabled and the
backend advertises support, a template or skill fact may additionally include
one display label: either a sanitized prompt prefix of at most 96 bytes or an
allowlisted skill name of at most 64 bytes. New daemons default this capability
off with older backends. Turning off the existing setting strips these labels
and session titles before upload while preserving opaque prompt and template
grouping identifiers.
The daemon does not upload a full prompt, response, scheduled-task prompt,
definition path, transcript path, or HMAC key. Path-like prompt fragments are
replaced with `[path]`. Provider schedule inventory is bounded, cached for six
hours, and reprocesses only files whose size or modification time changed.
Missing or ambiguous evidence produces no attribution label; it is never
reclassified as human activity.

From the Claude desktop app's per-session store, the daemon reads two launch
markers. The first is whether another agent opened the session (`spawnedFrom`
with `sideSession: true`). That session gets the starting session's transcript
id as its parent. A task an agent suggested and the person clicked has no
`sideSession`, and it gets no parent or agent launch fact. The second is
whether the app ran the session as one of its own scheduled tasks
(`scheduledTaskId`). With attribution on, the daemon uploads that the run was
a scheduled task of the Claude desktop app, with or without a tenant key. Only
with a valid tenant key, and when the app's records for the run agree on one
valid task id, it also uploads a tenant-keyed HMAC of that id, so runs of one
task can be grouped. The run's upload never carries the task id itself. The
task list below sends it only while Readable labels is explicitly on. The
update does not re-send past runs; a run the daemon reads again for another
reason, such as new activity, can gain these facts then. A Codex thread that
Codex marks `agent_created_thread` is stated as an agent launch, with no parent
unless the delegation wrapper below supplies one. This applies to such threads
read after the update; an ended thread uploaded before it keeps what it uploaded.

For T3 Code sessions, a receiver that supports sender attribution can request
a read of the local T3 Code database while session attribution is enabled.
The daemon matches provider sessions locally and uploads only the opening
sender class when known and the set of automated sender classes seen later.
These distinguish people, schedules, agents and app actions. This lookup
reads no prompt text and sends no T3 Code record identifiers or times.

Job grouping also uses a tenant-keyed HMAC of the masked first qualifying human
task, separately from its display title. Only the opaque identifier is uploaded;
the masked words are temporary local memory. The server issues the tenant key and
can use it to confirm a task it already knows.

Upload settings apply going forward. Turning a setting on applies to sessions
that are active after it is turned on: a session that has already ended keeps
what it uploaded before, and the daemon reads no transcript again to fill it
in. The next paragraph says which days the daily context can name. Turning a
setting off takes effect on the Mac when an upload pass next reads the setting.
Turning Readable labels off also hides names already uploaded. Turning session
links off stops new links; links already uploaded stay stored.

Daily context composition uploads name tools, MCP servers, files and folders
only for the UTC days the server allows for this account on this Mac. Its
settings answer gives the first such day: the day after readable labels were
last switched on, and after this account last connected this Mac following
another account. The server decides this from its own record of the Mac's
connections; the Mac keeps no record of earlier accounts for it. When the
server sets no limit and the Mac has no such day saved, names go for every day.
Otherwise a folder's label goes only once a tool was used there on an allowed
day, and a session's largest tool only when all its uploaded days are allowed.
The seven-day and 30-day file lists go by name once all their days are allowed.
Totals of other days, and all-time totals, go without names. The daemon then
keeps a result's names only if it read the tool call in the same pass and both
happened on the same UTC day, and only for a day the server had already begun
when the daemon read it. Days are told by the Mac's clock. If that clock runs
ahead, work done in the last minutes of a UTC day, before labels were switched
on in those same minutes, can be dated on the next day and named when it is
first read, or read again, after midnight. If a pass gets no first day while
readable labels are on (the settings check fails, an older server, an answer
the Mac cannot read, or a server that cannot tell), the daily context upload
waits, totals included, for an answer that does. A result read in such a pass
goes without names if its call was read in an earlier pass, also when the
server sets no limit. The Mac saves the latest first day it was given for each
account, in the state of its session counter under the account key that state
already holds, and does not go back to an earlier one. A pass uses only a day
it could keep there: if the account cannot be read, the folders wait for the
next pass, and on a Mac that has lost that state the daily context upload goes
without names, totals as before. Each folder's upload receipt holds the first
day its last upload was built with; when the day in force is another one, or
the receipt does not say, the folder is checked again in the next pass. It then
uploads again, also when its names stay the same; only without a limit, then
and now, does an unchanged folder not upload. One case stays as an earlier
version left it: that version stored a tool's name under the day its result
arrived, so a call made while labels were off, whose result came on a later,
allowed day, can still go with its name: in the tool list until that day is 30
days old, and as a session's largest tool until it is 92 days old.

For Codex Desktop tasks created by another task, the daemon may also inspect
the child row's first-user-message field in memory only when Codex itself marks
that row `agent_created_thread`. It accepts only the exact machine-generated
`codex_delegation` wrapper and extracts only its UUID-shaped source-thread id.
The delegated prompt body is neither retained nor uploaded. Ordinary prompt
text, malformed wrappers, self-links, and ambiguous ids produce no family edge.
The uploaded result uses the same content-free parent/root/depth attribution
facts as Codex's native spawn-edge table.

This label transport reuses data already read by the incremental transcript
scanner. It adds no filesystem polling, process inspection, permission prompt,
or always-on watcher.

On macOS, if the normal process-tree check finds no owner, a detached Claude
Code or Codex process can still belong to a launchd timer whose launcher has
stopped or is still running. The provider must mark the run as headless, and
its live process chain must reach launchd without a controlling terminal.
This rules out interactive sessions in a terminal server the job left running.
For Codex a bounded `lsof` lookup lists open rollouts for the same user, and
the daemon checks that the sole listed process has the transcript open for
writing. Before remembering a detached Codex match to a running timer, the
daemon makes one fresh bounded `lsof` lookup and confirms the same process is
still the sole listed process and still has the transcript open for writing.
For Claude Code the daemon verifies the unique session registration. Both the
transcript and its earliest observed activity must start during that process.
The process and the timer in the user's GUI domain must have the same launchd
label and resource and jetsam coalition IDs. A running timer must report one PID
matching the previously observed launcher, which the daemon confirms is still
running with the same start time. The helper's live chain must exclude every
running candidate launcher. For Codex, the matching running launcher also
requires a complete open-file walk of its process tree.
A bounded process lookup identifies one candidate job to check, and the daemon
rechecks the process afterward. Unknown or changed evidence yields no detached
match. This identifies the job, including one manually triggered, without
determining why it ran. Process and coalition IDs, raw command output, and open
paths stay local.

On macOS, external-scheduler attribution may also inventory bounded user
launchd definitions and the user's crontab. The daemon checks for added or removed
LaunchAgent plists on inventory use, and checks for in-place edits and crontab
changes at the daily refresh. Raw
plist, crontab, wrapper-script, command, and path content stays local. Only
for a recently written session that already matches a plausible scheduler
definition, the daemon runs one bounded `launchctl list` per scan on demand.
The list contains job labels, PIDs and exit statuses. The daemon checks that
the list includes its own GUI agent and keeps only running inventory jobs and
their process starts for that scan. A failed, timed-out, malformed or truncated
list (over 128 KiB or ending mid-row) leaves all labels unknown. The daemon
then uses bounded `launchctl print` lookups for candidate labels and reuses
their answers within the scan. The reader signals completion on command exit.
Local census counts include list attempts and fallback prints. For Claude Code,
the daemon first checks its running-session
registration files (`sessions/<pid>.json`: pid, session id, process start)
for a unique claim whose pid still runs with the recorded start. For a running
candidate job, the daemon checks process parents and start times. For Codex and Pi
it checks the paths open for writing by the user's own processes in that job's tree
once per scan. A job counts only while its pid still runs with the job's start. A
single proven job is remembered in memory for that session, bounded, so attribution
survives the job's exit; there is no process watcher. Static
correlation requires matching schedule time, prompt signature, provider, and
repository. Interval jobs require a live job-PID relationship. Missing access,
timeouts, and ambiguity prevent live attribution. A calendar job can still
qualify through static correlation. For a direct Claude print job with a
trailing model option, the calendar check can match the exact normalized
prompt argument without the option. This leaves the live candidate set unchanged.
For an attributed launchd run, the daemon uploads a keyed job identifier.
With readable labels and attribution labels enabled and server support,
it also uploads the job's label when it fits the 96-byte ASCII token limit.

Session attribution can also read launch events written by an instrumented
launcher into `~/.ottto/launch-events/pending/`. This is the only way Ottto can
state that a session in one app started a session in another; nothing is
inferred from timing, repository, worktree, model, command line, or process
ancestry. An event file may contain exactly nine values — a schema marker, three
UUID session references, a pull-request number, a UTC timestamp, and three fixed
enums — and the daemon rejects any file that carries an extra key, an unknown
schema version, a reference that is not a UUID, a timestamp that is not UTC
second precision, a name that does not match the references it claims, a session
that names itself, or a launcher family Ottto does not recognize. No prompt,
path, command line, environment value, or free text can pass those checks, and
nothing is read from any other source to complete a partial event. Accepted
files move to `~/.ottto/launch-events/processed/`, named for the worker session
they describe so a lookup opens only the files of the sessions it needs (files
an older release filed without that name are renamed once, by a sweep that runs
at most daily), and expire after thirty days;
rejected files move to `~/.ottto/launch-events/rejected/` and expire after seven
days, with the local log line naming only a reason code and never the file's
contents. Two events naming the same session with different controllers produce
no relationship at all. This intake reads only that directory. It runs whether
or not session attribution is enabled, so that turning the setting on or off
does not change a file's identity; the relationship is uploaded only while the
setting is on. It adds no watcher, process inspection, or
permission prompt.

The workspace's **Usage check from your Mac** switch controls context reading,
including Claude Code context and auto memory, Codex session-start footprints,
and context composition (including its linked-worktree metadata). These
harvesters wait for a successful server settings check when they have no saved
decision for the current destination. If a later check fails, footprint and
composition can use the last saved setting. Auto memory and scheduled-task
lists require a fresh response that asks for them. Hourly linked-worktree
mapping uses the saved setting, which composition refreshes during each scan,
about every eight hours.

When enabled by the server, the daemon also counts daily context use per
session. If a settings request fails, local counting continues under the last
confirmed settings. Each upload pass requires a fresh settings check.
When you first connect, Ottto also counts each imported session file once from its start, so session days include history from the import window (the server keeps 14 days).

When the server asks for a recount, Ottto reads each session file that changed in the last 14 days again from its start and sends those days again, in place of the counts sent before. A recount sends the same kinds of counts as any other pass and nothing else: no prompt or reply text. It sends no day that Ottto would not also send when you first connect: when an account started on this Mac without its earlier history, nothing from before that start. For a recount, a file is read at most three times. If the server's answer is lost, it may be read up to three more times to put its counts right. A recount does not remove names the server already holds: while Readable labels are off no recount starts, and a file whose names Ottto has hidden on this Mac is left as it is. One exception: a file that is read again after a lost answer is sent without names if labels were turned off in between. A recount that cannot finish leaves the earlier counts as they are, or the new ones if the server had already taken them.

When a later pass retries an upload, the daemon rebuilds it from saved
counts using the latest settings. Logout discards the account's
pending counts from future uploads unless a storage error prevents the device
from recording which counts to discard. An upload already approved can
still go out after logout or an account switch if the upload lock fails or
takes longer than 31 seconds.

The upload includes the agent, machine ID, session ID, UTC day,
window start time, workspace and optional repository hashes, a hashed file key,
and a subagent flag. It includes `config_root_id` only for a uniquely matched
registered folder when the server requests it. Delivery metadata includes
capture time, contract and software versions, generation, starting byte offset,
revision, piece numbers and whether names were withheld.

For Claude Code and Codex, `wake_ups` gives daily counts of requests that
came more than an hour after the previous counted request in the same
session file, and their input tokens by type. It groups them by checked
model ID and by what arrived before the request: a message marked as sent by
the user (`user`), a message from another session (`other_session`), a
notice that a background command ended (`background_command`), more than one
of these (`several`), or none that could be shown (`unknown`). `scheduled`
is reserved and is not sent. Codex uses only `unknown`. These totals include
no request times, no message or command text, and nothing that identifies
the other session, the message or the task.

For Claude Code, daily counts can include cache change types, reply counts
and reported missed input tokens, with each reply counted once per file by
the same reply key that usage counting uses. The first reply after a
compaction is counted under a type of its own, `after_compaction`, in place of
the reported one. If the first qualifying reason
omits the token count, the reply stays in a separate count of replies
missing that number. Reply keys stay local. Skill rows may include checked
skill names, from the call or, for a skill loaded without one, from the last
part of its folder; the folder itself is not sent. With readable labels off,
new uploads keep only bundled skill names. Other skills appear as `Skill`. An
upload pass that is already running when labels are turned off can still send
other names.
While labels are off, the server replaces custom skill names with `Skill`
on receipt.

Rows identify the context part, checked model ID, tool and approved command
names, and a file extension from a closed list, `none` or `other`. When
readable labels are off or a tool name is unsafe to display, a recognized
browser or computer tool can still send a provider ID in the tool field.
Only public product connector IDs from the
[public connector list](../crates/ottto-service/fixtures/context_counter/lists.json),
the source of truth, may appear where a name is hidden. Private and custom
server names remain hidden.
These IDs can identify the provider without sending the server or operation
name. Codex results with a recognized surface tag use the corresponding ID
even with readable labels on. With labels off, untagged results and call
text use the shared Codex tool's untagged provider ID from the list.
Call text arrives before any result tag.

Other non-built-in tool names become `other` unless the line is dated
at or after both the
time the server says readable labels were last enabled and the time this
Mac first confirmed that setting. To account for clock corrections, both
products share one local file that remembers the latest time the Mac
has seen at the start of a pass or when fetching settings. When neither
product has a history of session-day counting or label confirmation and
no clock file or temporary copy exists, the Mac immediately saves its
first local reading. It saves each advance even if the pass ends without
a server response. In other cases of a missing file, damage or an
interrupted save, the Mac waits for server time and sets the clock file
to at least 24 hours after it. This can hide up to a day of names.
If the Mac cannot read the file, it leaves the file untouched.
If any clock sample fails, including a failed save, ordinary composition
continues. Both products defer new label confirmations and mask custom
tool names in session-day counts and uploads, including retries, for the
rest of that pass.

When the Mac first confirms the setting, it limits the saved time for
that decision to 24 hours after the server time in the same response.
It uses the later of that capped time and the Mac's current time.
The saved time itself never goes backwards. On a slow Mac, lines dated
by that same clock before confirmation still fall before the local cutoff.
A fast clock can raise the cutoff and hide more names. After a correction,
the 24-hour limit bounds how far the saved reading can raise the cutoff.

The Mac cannot detect a backward clock change before its first sample.
If the clock moves backward after a line is written but before the first
or next sample, a delayed first read can still send that line's readable
tool name from before labels were on. A crash or storage failure between
a clock sample and its durable save, followed by a backward clock step,
can also expose that line's tool name on a deferred first read.
If the clock was more than a day fast, a line dated beyond the 24-hour
limit can also become readable after correction.

Future dates according to the Mac at read time, missing or invalid times
and disabled labels also mask those names. A result can use a name only
if the call and any inner tool that supplied it also qualify. A change to
either time masks pending counts.

When daily counts include tokens by type, Ottto can break down the start
of a Codex context window into parts. These include instructions, tools,
MCP server and skill listings, memory, hook output, a compaction summary
and conversation kept after compaction. For each part, the upload includes
the checked model ID, token charges by type, how many windows started with
it, its size at the latest such start and the time of that start. With
readable labels on, a part can include the checked name of a tool, MCP
server or skill. With labels off, parts have no names. The text of each
part stays on the Mac.

With readable labels on or off, the daemon sends approved command names and
replaces other command words with `other`. Measurements are counts of
requests (including suspected repeats),
windows, compactions, tokens (including input by how it was charged, and output),
images, calls and their outcomes, first-call
request numbers, tool definition lengths and windows that loaded each tool.
For Claude Code, the Mac estimates the size of visible text locally,
without a network request, to divide a measured increase between parts. The measured total stays the same.
These uploads exclude file names, command arguments and transcript text.

After the server confirms daily counts for an agent and account, the next
composition pass omits the separate seven-day detail lists. When counting
stops or restarts, or the server refuses an entire upload, the daemon resumes
those lists if the server still requests them.

Codex session-start footprint: for each new Codex session (in `~/.codex` and
in Ottto-managed or user-confirmed Codex folders) the daemon reads only the rows before
its first model request, once, and uploads per repository the sizes of what
Codex loaded, dated at that session's start. For each AGENTS.md file that is
its loaded size in characters, its byte size (omitted above 1 MiB) and whether
Codex's `project_doc_max_bytes` limit cut it; a file loaded whole
also gets its lines, UTF-16 characters and the same device-salted hash as the
Claude Code file counts (the salt never leaves the Mac, so hashes cannot be
matched to known files or compared across machines). For each listed skill it
is the name, the size of its listing line and whether its root is the project,
the user, the system or a plugin. Paths are repository-relative. Instruction
and skill text never leave the Mac. The context-footprint opt-outs (including
`<support>/context_footprint/disabled`) apply, and
`OTTTO_CODEX_SESSION_START_HARVEST_DISABLED=1` turns off this collector alone.

When requested, a Codex footprint also identifies the registered config folder,
reports whether its fallback list includes CLAUDE.md and gives the byte sizes
of CLAUDE.md, CLAUDE.local.md, .claude/CLAUDE.md, AGENTS.md and
AGENTS.override.md at the project root. This uses file metadata only.
Missing files count as zero bytes. The group requires a parsed configuration
and all three CLAUDE file sizes. If either AGENTS file cannot be measured,
only the two AGENTS sizes are omitted. Only with Readable labels on can it
include the home-relative config folder and the verified account and
workspace hashes.

MCP inventory: while **Usage check from your Mac**, **MCP inventory harvesting**
and Readable labels are on, the daemon starts each enabled stdio
MCP server configured for Claude Code and Codex (including servers from
enabled plugins) at startup and then every six hours, asks it for its tool list, and uploads
the result with the machine id, the agent's version and its tool-search
setting. For each server it sends the configured server name, for a
server a plugin declared that plugin's name (a label like the server name, sent
only when it is a short printable name and never a path), its transport, whether it answered, whether it is disabled, how the agent loads its
tools, and the character length of the server's instructions (never their
text). For each tool it sends the tool's name, its **description** and its
**input schema** as the server reported them, not redacted or shortened. For
Codex it also reports whether the bundled browser, Chrome and computer-use
plugins are enabled. Server commands, arguments, working directories,
environment values and URLs are not sent. HTTP and SSE servers are not
contacted and upload no tools, and disabled servers are not started. An
unchanged inventory is uploaded again at most weekly. Before it stores an inventory
upload, the Ottto server can send the name, description and input schema of the
Claude Code tools in it to Anthropic's token-count API, only to count the tokens in
those tool definitions. It does not do this for an upload that it refuses because
Readable labels is off when the upload arrives. If Readable labels is turned off
while a count is running, the definitions can already have been sent for that
count, and the inventory is not stored. Anthropic's commercial terms do not allow
it to train models on data sent to its API. Setting
`OTTTO_MCP_HARVEST_DISABLED=1` or creating
`~/Library/Application Support/Ottto/mcp_inventory/disabled` turns this off on
the Mac. The inventory waits for a successful server settings check when it has
no saved decision for the current destination and uses its last known settings
when a later check fails. Before it stores an inventory upload, the Ottto server
can send the name, description and input schema of the Codex tools in it to
OpenAI's input-token count API, only to count the tokens in those tool definitions.
It does not do this for an upload that it refuses because Readable labels is off
when the upload arrives. If Readable labels is turned off while a count is running,
the definitions can already have been sent for that count, and the inventory is not
stored. OpenAI's
[API data guide](https://developers.openai.com/api/docs/guides/your-data) says
data sent to its API is not used to train models unless you opt in.

MCP tool names at session start: while Usage check from your Mac, Readable labels
and MCP inventory harvesting are on and the Ottto server accepts them, the
daemon uploads each new list of MCP tool names at startup and every six hours.
A list describes tools a Claude Code session on this Mac deferred when it started
(server and tool names, with no descriptions or schemas). The upload includes
when the list was first seen and carries no session identifier. The daemon reads
the lists from Claude Code's own transcripts at send time, only for sessions
that started after these settings were seen on since the
daemon last started. Right before sending, the daemon checks the server's
settings once more. The openings of new transcripts have already been read by
then: that last check stops only the sending. The lists it stops are dropped
when it finds any of these settings off, when it answers from before an Off the
daemon has seen meanwhile (that Off already dropped them), when a local switch
is found off, or when it names a newer catalog epoch. They stay pending in
memory, for a later successful check, when the check fails or names an older
catalog epoch than one already seen; a daemon restart drops them. When that check finds Readable labels or
MCP inventory harvesting off, or answers from before an Off the daemon has
seen meanwhile, the Claude Code MCP inventory upload in the same run stops as
well, before any of its MCP servers is started. The Codex MCP inventory upload in that run
may already have happened. It reads each session's start once, up to the first
assistant record it can recognise as that session's own (a session whose start
it cannot read cleanly sends nothing) plus at most one read buffer, and once
more only if the Ottto server resets its list store. A list goes once per server answer: a list whose answer
was lost may be sent again, and the server keeps one copy. Locally it keeps only
fingerprints of the lists the server accepted or refused. Turning any of these settings
off deletes the accepted ones and keeps the refused ones, so a refused list is
not offered again over the same connection while the server's list store is
unchanged; forgetting this Mac, or connecting it to another account or server,
clears them. Pausing Claude on this Mac stops it at once, after any upload
already under way. Turning any of these settings off stops it at the daemon's next
check of the server's settings (usually within about five minutes; a long scan
or a backoff after errors can delay it); a setting turned off and on again
between two checks is not noticed.

Claude Code context read runs while Claude is on for this Mac and **Usage check
from your Mac** is on. About every six hours (30 minutes after a pass skipped
near a sign-in expiry, or while an earlier read's Claude Code process still
holds the empty folder below), the daemon runs `claude -p /context` on Claude
Code's default sign-in for each of up to 12 workspaces used in the last 14 days.
`/context` is a local command that sends no prompt (Claude Code may still
contact Anthropic while starting). Every read passes `--no-session-persistence`
(no session is saved), settings that ask Claude Code to turn its OpenTelemetry
exporters off, and a reserved `--session-id` (the one Verify uses) that
Ottto's local telemetry relay drops, so the read never shows up as a session in
Ottto. An exporter your organization enforces through managed settings
outranks those settings and stays on, so its own collector can still receive
the read's telemetry. `--strict-mcp-config` keeps MCP servers from starting in
every read but one per pass: the read of the most recently used workspace you
trusted (below). On a machine with a readable, valid `managed-mcp.json`,
[Claude Code rejects strict MCP at startup](https://code.claude.com/docs/en/managed-mcp#servers-passed-with---mcp-config-or---strict-mcp-config).
Ottto skips those reads, including when it cannot check the file within its
1 MiB and two-second limits. The one trusted MCP sample can still run, so a pass
with no trusted workspaces collects no context data on that machine.
Print mode skips Claude Code's folder-trust prompt, so the daemon
follows the answer you gave in Claude Code itself: once per pass it reads
`projects` from `~/.claude.json` and from the `.claude.json` of each Claude
account folder registered with Ottto (trust is your answer about a folder,
whichever account you gave it under). A file that cannot be read or parsed is
skipped and grants nothing that pass, and a file is used only when it and the
folder holding it are yours and writable by no one else (when `~/.claude.json`
is a link, the folder of the file it points to as well). On macOS the daemon
skips a trust file when an extended access control list grants access or
cannot be checked on the file or a required containing folder. Deny-only
lists are accepted. A workspace you
trusted there is read inside the workspace with its own settings and hooks, as
in your own Claude Code sessions there: hook output is part of what a session
there starts with. Trusted means the folder itself or a folder above it, up to
the root of the git repository it sits in and never your home folder (as in
Claude Code, a repository inside a trusted folder, such as a clone or a
submodule, needs its own answer), or, for a git worktree whose folders are
yours alone, that its main checkout's own git records list and that links back
to it, that main checkout. On macOS the worktree's folders and `.git` file
must also pass the access control list check. The daemon checks repository
boundaries from the opened workspace and its verified ancestors. The read
starts in the folder whose trust was checked, even if the workspace path is
pointed elsewhere meanwhile. One
difference from your own sessions: in the pass's one MCP read, Claude Code
starts the servers in the workspace's `.mcp.json` without the per-server
approval an interactive session asks for. Any other workspace, or every
workspace when no file says so, is read from one fixed, empty folder only you
can open (`<support>/claude-empty-cwd`) with `--add-dir <workspace>`, hooks off
and no MCP servers, so the workspace's own hooks, helper commands such as
`apiKeyHelper`, environment settings and `.mcp.json` servers are not applied.
Claude Code still reads `enabledPlugins` from an added workspace, so it can
switch on a plugin you have installed: its skills, commands and subagents
load, while its hooks stay off and its MCP servers do not start. Claude Code
2.1.319 and later ignore an added workspace's `extraKnownMarketplaces` unless
Claude Code has saved trust for that folder (which it may have even when Ottto
reads it from the empty folder, for example when Ottto skipped the file that
holds it); earlier versions always use them, so a workspace could name a
plugin marketplace that Claude Code then fetches. Skills, commands, subagents
and, with `CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD=1`, CLAUDE.md files also
load from the workspace. Hooks your organization manages (managed settings, or
plugins it force-enables) can still run, as in any Claude Code session.
The daemon leaves any contents that appear in the empty folder in place. If
the folder is a link, is unavailable, belongs to another user or contains
any entry, the empty-folder reads of that pass are skipped. On macOS a grant
in the folder's extended access control list or an error checking the list
also makes the folder unavailable. Each pass's diagnostics line records the reason (`probe_folder`).
Uploads mark how they were read (`counter_source`
`claude_code_context_v1` inside the workspace, `claude_code_context_add_dir_v1`
from the empty folder). The instruction inventory records a repository-root
start only when Claude actually started inside that root. Uploads include the
model, token totals per context category
and, while Readable labels is on, the memory files, skills, custom agents and
MCP tools it lists with their token counts, when the result changes (an
unchanged result at most weekly); setting
`OTTTO_CONTEXT_FOOTPRINT_HARVEST_DISABLED=1` or creating
`~/Library/Application Support/Ottto/context_footprint/disabled` turns it off.

When the Mac uploads a Claude Code context read while Readable labels is on, the
Ottto server can send the names of the MCP tools in it, one list per MCP server, to
Anthropic's token-count API, only to count their tokens. A list it has already
counted is normally not sent again. Turning MCP inventory harvesting off does not
stop this. Turning Readable labels off does, once the server has the change; a
count already running can still finish.

Claude Code auto memory folders: while Claude is on for this Mac, **Usage check
from your Mac** is on, the server asks for it and the context read's local
opt-outs above are not set, the daemon
lists the auto memory folders (`projects/*/memory`) in `~/.claude` and in every
Claude account folder registered with Ottto. When the server accepts confirmed
folders, the list also includes the Claude Code folders you confirmed. The pass runs at most every six
hours (sooner after the destination changes or Readable labels is turned off).
It reads file sizes and times, the line counts of `MEMORY.md` and, while
Readable labels is explicitly on, the first 4 KiB of each note for its
frontmatter `name`, `description` and `type`. It never starts `claude` and
never reads sign-in tokens. Confirmed folders supply no account or organization hash pair. From each
default or account folder's own `.claude.json`
(`~/.claude.json` for `~/.claude`,
never through a link) it reads only the account and organization ids, and
sends them as a pair of one-way hashes (never the email address) only when they
match the account Ottto last verified as signed in to that folder; otherwise,
for a skipped folder, or when either changes during the scan, it sends no pair.
Per config folder it uploads, while Readable labels is explicitly on, its
home-relative path (none outside your home folder; a folder inside it whose path
cannot be sent is skipped, with no memory folders), its auto memory setting
and that hash pair; per memory folder, a folder id salted with a random key that
never leaves this Mac, the note count, total size, `MEMORY.md` counts, a
repository hash when a recent session shows which repository the folder belongs
to and, while Readable labels is explicitly on, the repository folder name and each note's
file name, name (up to 128 characters), description (up to 200), type, size and
day (at most 2,000 notes per folder and 1 MiB per upload). When the server
requests folder settings, each scanned config folder sends the following
regardless of the Readable labels setting.

- Its auto-compact window, per-model windows, auto-compact switch and a fixed
  label naming the settings key that set the window.
- Its default model, reasoning effort, per-model efforts and switches for
  Fast mode, idle compaction and precomputed compaction. Model ids and effort
  words must pass the same upload check as agent status. A per-model effort
  is sent only if both its model id and effort pass. Unset or filtered values
  are reported as null, and empty maps are omitted. A null `fast_mode_enabled`
  means no Fast setting was saved. Claude Code defaults to off, which agent
  status reports as `false` when it can read a settings file.
- The UTC day a folder under its `projects/` last changed.
- When requested separately, the project instruction mode and counts of
  personal skills and agents. The daemon checks file metadata, following
  links, for `skills/*/SKILL.md` and `agents/*.md`. It counts regular files
  without reading their contents or sending names. Missing or incomplete
  listings omit the count.

The folder inventory reads up to 256 KiB per settings file. Agent status reads
up to 1 MiB per file. If any settings file exceeds the inventory limit or cannot
be read, the folder omits both groups of settings but can still report the day.
The inventory includes all eligible per-model efforts and up to 16 per-model
windows per folder. If the summaries alone exceed the 1 MiB upload budget,
the daemon skips the entire inventory upload for that pass.

Apart from these details, with Readable labels off it sends counts, hashes
and the salted folder id only. Note text,
project folder names and memory folder paths never leave the Mac, and a value
that looks like a path (including a `projects/<folder>` reference), a link, an
email address (in any script) or a credential is not sent. The daemon checks
truncated labels again for these patterns before upload. A memory folder
reached through a link is read only inside its config folder or your home
folder, every folder and file read must be on a local disk, a folder replaced
while it is read is skipped, and linked note files are not read. It uploads
when the result changes and an unchanged result at most weekly.
`<support>/context_footprint/memory_inventory.json` keeps when the last scan ran,
the last upload's digest and time and each memory folder's last repository hash (and folder name
while Readable labels is on) with the ids of the config folders that held it,
keyed by the salted folder id; it holds no account, email address or path.
Turning Claude off for this Mac deletes it at once (if that fails, Claude's
snapshot and memory inventory uploads stay off until it is deleted, even
when turned on again); removing a Claude account
from Ottto drops that account folder's entries at once and stops a scan in
progress from uploading it; logging out stops a scan in progress; uninstall
deletes it. A stop during an upload keeps the Mac from updating its upload
receipt once the daemon sees the stop; a request already under way may still
reach the server. The organization's local upload setting also decides whether
the server accepts it. Turning off the organization's MCP inventory harvesting
setting does not stop it: auto memory inventory can still be collected and
accepted.

Claude desktop scheduled task lists: in the same pass, with both **Usage check
from your Mac** and **MCP inventory harvesting** on, when the server asks for
them, the daemon reads every
`claude-code-sessions/<account>/<organization>/scheduled-tasks.json` in the
Claude desktop app's data folders and uploads one list per Mac. Turning off the
organization's MCP inventory harvesting setting stops this once the Mac sees it.
Each task's
schedule (a cron expression of digits and `* / , -`, a named form such as
`@daily`, or a one-time fire time), whether it is on, model, permission mode,
whether an agent created it, creation, last run and last scheduled times, its
folder as the workspace hash sessions use, the list folder's account and
organization hashes and, while session attribution is on with a valid tenant
key and the task has a valid id, the tenant-keyed HMAC id above are sent. The
task id, name (up to 128 characters), description (up to 200, from the front
matter of the task's own `~/.claude/scheduled-tasks/<id>/SKILL.md` when the
list names that file) and folder name go only while Readable labels is
explicitly on, and the server hides them again when that setting is off. A task
id, name, description or folder name that looks like a path, a link, an email
address or a credential is not sent, nor is a folder name over 200 characters.
The task's prompt, file paths, folder paths and session ids stay on the Mac.
Rows that would be sent byte for byte the same are sent once, even from
different folders. The pass runs at most every six hours (sooner after the
destination changes or Readable labels is turned off) and only after the
daemon, since it started, has seen a recently changed Claude Code transcript
that names a working folder (the session can be older than the daemon). It
uploads a list that changed. An unchanged list becomes eligible to resend on
the next pass after a week has elapsed since the server last accepted it for
that destination. If the app's data folders cannot all be listed or any list
cannot be read whole, nothing is sent and the server keeps the previous list;
that includes a list file that is a link, a cloud placeholder or on a network
volume. Linked account and organization folders are skipped, and links in
parent folders, also on the `SKILL.md` path, can be
followed. The lists follow the desktop app's folders, not the Claude accounts
added to Ottto, so removing an account from Ottto does not stop them. A stop
during an upload keeps the Mac from updating its upload receipt once the
daemon sees the stop; a request already under way may still reach the server.
`memory_inventory.json` also keeps the last accepted list's digest,
destination hash and time.

Codex daily usage totals: this reader is off until you turn on **Compare with
OpenAI's reported usage** in Ottto's web Settings > Data & privacy and this Mac
confirms it. Approval covers one Ottto user on this Mac and every Codex account
signed in here. Once on, about every six hours it reads
`chatgpt.com/backend-api/wham/analytics/daily-workspace-usage-counts` once per
Codex account signed in on this Mac (the default Codex sign-in and Ottto's Codex
account slots). It covers the last 120 complete UTC days, scoped to the
signed-in user's own usage, and uses the access token already in that login's
`auth.json`. Tokens are never refreshed or written; an expired login is skipped.
It uploads per day, per Codex surface and per model, plus a day total: credits
used, uncached input, cached input, output and total tokens, and thread and turn
counts. With them it sends the covered dates, collection time, the provider's
data-refresh time, the collector version, the installation id, keyed-hash grant
and account fingerprints, and unsalted SHA-256 hashes of the OpenAI account id
and workspace id. An answer that counts more than one user is refused and
nothing from it is uploaded. The token, the raw response, prompts, responses,
thread or task titles, email addresses and account or workspace names are not
uploaded, and no other ChatGPT endpoint is contacted. Turn it off in the same
setting, exclude the account signed in to Codex's default sign-in there, or
create `~/Library/Application Support/Ottto/codex-daily-aggregates-disabled` to
stop reads on this Mac.

Claude plan limits: the daemon reads the access token of each Claude Code login
it collects from, and sends it only to Anthropic, at `api.anthropic.com`. The
usage request (`/api/oauth/usage`) reads that login's plan limits. The profile
request (`/api/oauth/profile`) checks which account the token belongs to, and
runs only when the local Claude files disagree about the account; the daemon
keeps only one-way hashes of the account and organization ids from its answer.
The token is never stored, logged or sent to Ottto, and an expired token is not
sent. Turning off **Keep my Claude accounts signed in** stops the scheduled
requests; **Refresh limits**, setup and account checks still make them. Details:
[How Ottto sees your Claude accounts](claude-accounts.md).

Claude Code runs started by the daemon: while **Keep my Claude accounts signed
in** is on (it is on until you turn it off), when a Claude login's access token
is within five minutes of expiring or has expired, the daemon runs
`claude -p /usage --no-session-persistence --strict-mcp-config` once for that
login, pinned to that login's Claude configuration folder; it sends no prompt
and saves no session, Claude Code only refreshes the sign-in and reads plan
usage, and turning the setting off stops it. Verify (in the Ottto app, during
setup, or `ottto verify`) runs `claude -p "Reply with exactly: ottto smoke
test"` on Claude Code's default sign-in, with every tool disallowed and no
session saved, never from 15 minutes before that login's access expiry until
it is refreshed, and not at all while that sign-in needs signing in again
(signed out, without a refresh token, or past its absolute deadline) and no
API key, Bedrock or Vertex route is configured; while a verification stays failed, the daemon repeats it after
2, 4, 8 and 16 minutes and then every 30 minutes, and after a sign-in failure
it waits until the Claude sign-in changes.

## Readable Labels

The **Readable labels** setting controls what is uploaded and what Ottto's pages
show. Local data stays on the Mac either way, and the Mac app keeps showing it.

With Readable labels off, in upload passes that start after the change and can
read the setting:

- Session titles and workspace and repository names are not uploaded.
- Private per-item names are not uploaded: skills, custom agents, memory and
  instruction files, MCP servers and tools, and the files that entered a session's
  context. Some fixed names still are: bundled skill names, instruction file names
  such as `CLAUDE.md` and `AGENTS.md`, and the public connector IDs described
  above. Tool names are also still uploaded for tools that Ottto does not recognize
  as MCP tools. That includes the apps' built-in tools and can include tools you
  added yourself. Token totals per category still upload, so "MCP tools use 12k
  tokens" stays visible without naming a tool. Once the server accepts them,
  unnamed counts and token totals per kind upload too: sizes and counts, not names,
  and not anonymity.
- Per-skill attribution identifiers are not uploaded. Prompt and template grouping
  identifiers still are, so repeated workflows keep grouping.
- A session's tool activity keeps its call counts, with every tool recognized as an
  MCP tool counted under one hidden name. Agent roles outside the providers'
  built-in set are sent as `custom`.
- The MCP inventory (server and plugin names, tool names, descriptions and
  input schemas) is not collected, so no MCP server is started for it. Lists
  of MCP tool names at session start are not uploaded either.

Workspace and repository path hashes still upload: they are the identity keys that
group a user's sessions, and an unchanged path always gives the same hash.

Turning the setting off takes effect on the Mac when an upload pass next reads it
from the server, normally at the start of the next pass, so:

- A pass that is already running when you turn labels off can still send names in
  the requests it has left.
- If the daemon cannot read the setting when a pass starts, the context footprint
  and MCP inventory uploads use the last setting it read. If that was on, they can
  still send names. With no saved setting, they send none. The daily context
  upload waits for a pass that can read it; if the last setting was off, or none
  is saved, it goes without names.

What the Ottto server does with names that arrive while labels are off depends on
the upload:

- **Refused as a whole, nothing stored:** session uploads, Codex cloud tasks, the
  MCP inventory and lists of MCP tool names at session start. The server also
  refuses an MCP inventory when it cannot read the setting. It checks the setting
  before it sends any tool to the token-count APIs and again before storing. If
  labels are turned off while a count is running, tools can already have been sent
  for that count, but the inventory is not stored.
- **Names removed before storing:** the memory folder inventory, the scheduled
  task lists and session-day counts. These counts keep names that are the same for
  every user: built-in tools, common commands, skills bundled with the coding app
  and public connector IDs.
- **Names removed before storing, counts and token totals kept:** the daily context
  and context footprint uploads. This covers the names of tools, MCP servers,
  skills, custom agents and files, and workspace, repository and Codex home names.
  When the server cannot read the setting, it stores nothing of these two uploads
  and the Mac tries again later. MCP tool names can already have been sent for a
  count that was running when labels were turned off; that count is not stored.

Turning labels off does not delete names the Ottto server already has. They are
hidden on Ottto's pages while labels are off, and names that are still stored can
show again when you turn labels back on. The uploads differ: a later upload
without names can replace the stored tool and file lists of the daily context, the
memory folder inventory, the scheduled task lists, the title and environment name
of a Codex cloud task, and the counts of a session day the server accepts as an
update. The lists and cloud tasks get names back with later uploads made with
labels on, the daily context only for the days it can name then.
Session days from before you turned labels back on can stay without them. To have
stored names deleted, delete your account in Ottto's settings, under
**Danger zone**.

The filter **always sends**: it never refuses, drops or delays a body because a
toggle is off. Transport errors, authentication, money and proof validation, source
authorization and the server's own checks of the setting can still reject a request;
that is not the filter.

## Local Erasure

**Turning a source off**, a device grant that no longer names it, **logging out**
and **switching accounts** stop collection and keep local data: scan indexes and
durable state in `snapshots`, caches, context composition state, backfill state and
upload receipts all stay. Turning a source back on resumes from that kept state and
continues forward: data uploaded before the source was turned off stays on the
server, so resuming alone does not resend acknowledged local session snapshots.
One exception to keeping local data is the Claude Code memory inventory.
Turning Claude off (or a grant that no longer names it) deletes that
record at once. When another account starts on this Mac without its earlier
history, the daily context composition upload sends that account only whole UTC
days after the change. All-time totals of parts and files then cover at most the
last 30 of those days, and no all-time tool list is sent; daily rows and sessions
cover up to 92 of them. If the saved start of that account is later lost on this
Mac, a folder this upload already looked at under it sends no daily context
until the start can be read again or the account connects this Mac again; what
it counted stays here. Each of these uploads first checks that this Mac's
registration has not changed, and the account too while the session-day counter
has a current account.
The context footprint uploads follow the same day, read from the times the
transcripts record: that account gets only folders Claude Code was used in, and
Codex sessions started, on a whole UTC day after the change. A folder or session
whose day is not known, or is later than the day the upload began on by this
Mac's clock, is left out. Each of these uploads first checks that this Mac's
registration has not changed, and the signed-in account too when this Mac can
read the one it saved. The Claude Code memory inventory describes the memory
folders as they are now, whatever day they were last used, with the repository a
folder was last linked to when one is known. All of this rests on the start saved
on this Mac when the account signed in: if that record is lost, the context
footprint uploads treat the account as one that brought its history, and so does
the daily context upload for a folder it had not yet looked at under the start.
Pause in the Ottto app stops that source on this Mac before it saves the pause to
your account, so a pause that cannot be saved still stops collection; Resume
collects again only after your account saves it. The context, footprint, MCP
inventory and app status uploads read the pause again right before each request:
one already on its way finishes, and the rest is not sent. After Resume
their next pass sends what is due then, as it is then. The context upload's
report on its own run is dropped if the app is paused before it goes.

**Pausing Codex** also stops daily usage comparisons, cloud task listing and
their uploads for every Codex login on this installation. Data, permissions
and exclusions stay in place. The comparison setting can still say enabled
while the app shows Paused. Requests already sent and Codex commands already
running can finish.

After Resume, Ottto can fetch totals for paused days within the last 120
complete UTC days and tasks created or changed during the pause. Codex keeps
that information. Ottto does not collect it from this Mac during the pause.
Earlier totals and tasks may be sent again. Rolling back to a version before
this fix lets both collectors run while Codex is paused.

**Forget installation** clears the installation identity and credentials, and
deletes the fingerprints of MCP tool-name lists; all other collected local data
stays.

**Uninstall** (`ottto uninstall --confirm`) deletes the local state, after an
optional `--backup-state` export of receipts and first-sweep progress. None of these
actions touch your agents' own transcripts or source data.

## Live Telemetry

Live telemetry is source-level opt-in. Setup can mint scoped setup keys and
write local source config through `ottto-service`. Opt-out must remove fenced
local config or Keychain state before backend setup-key revocation completes.

Reasoning effort is read from the Claude transcript itself, which records the
applied tier on each assistant record. No OTLP is required for it.

Claude Code can also send its documented OTLP logs and traces to Ottto's
daemon on 127.0.0.1, even when cloud live telemetry is off; the daemon forwards
none of it. From each eligible `claude_code.api_request` log record (one with a
session id, model and timestamp) the daemon keeps one content-free row in
owner-only local files: the session id, the API and client request ids, the
timestamp and event sequence, the model, effort, query source, speed (service
tier), the cost Claude Code reports, the Claude Code version, token and request
counts, and, when present, one-way hashes of the provider account and
organization ids. A second local file, from `claude_code.llm_request` trace
spans, keeps the session id, the request ids, an observed timestamp, and agent,
parent-agent and workflow-run ids; the request and agent ids tie subagent and
workflow requests to the right session. Neither file is uploaded as is. The
daemon never stores the raw OTLP request, raw account or organization ids,
email, prompts, responses, commands or paths.

These rows shape what the aggregate local snapshot uploads:

- When a row matches a transcript request, it can fill in effort the transcript
  doesn't record, and supply the speed mode, the cost Claude Code reports and,
  through the account and organization hashes, which account the usage belongs
  to.
- A row that matches no transcript request (for example a background request,
  or a session with no transcript; see
  [Telemetry-only Claude sessions](telemetry-only-sessions.md)) is uploaded as
  usage of its own: its model, effort, speed, reported cost, token and request
  counts, hour and account hashes, under the session the second file names.
- A row's timestamp sets the request's hour when the transcript has none, and
  can move the session's last-activity and end times later.

Raw request ids stay on the machine; they are used for matching,
deduplication and ownership checks. Snapshots omit the query source and Claude
Code version from these rows. Any transcript usage not exactly covered by local
evidence remains explicitly effort-unknown.

While Claude is turned off for this device, or not granted to it, the daemon
acknowledges these exports and stores nothing; evidence already stored is
kept. A session's sidecars are deleted once every transcript of that session
is gone from every configured Claude folder and no other transcript, pending
upload or retained state still reads them.

## Repair Boundaries

`ottto fix --json` returns repair authority metadata. Terminal repair is allowed
only for setup-safe actions tied to an active setup-run binding. Credential,
auth-adjacent, stale-account, or disconnected cases require browser approval.
`ottto verify --repair --json` is narrower: it can repair only Codex or Claude
Code WriteConfig drift after a read-only config check, then re-read config before
source verification. `OTTTO_PATCH_CODEX_DISABLED` and
`OTTTO_PATCH_CLAUDE_CODE_DISABLED` block repair writes and return
`patch_disabled`.

Ottto does not enable Codex live telemetry. Startup, installation and repair
remove only exporters identified by an Ottto source header and a loopback signal
endpoint, including older unfenced configurations. External exporters and other
settings remain. Ambiguous markers or invalid TOML require review. The explicit
`OTTTO_PATCH_CODEX_DISABLED` override also prevents startup cleanup.

Codex verification reports local-import readiness without running a provider
smoke or waiting for raw OTLP. It returns `verified: false` and zero observed
records: readiness is not proof of an accepted usage upload. Existing Codex
processes must be restarted after cleanup to discard cached exporter settings.
Local session usage, quota, plan and check-in collection continue independently.
This does not establish capture of background provider calls absent from local
session files. Claude Code capture and raw forwarding behavior are unchanged.

## Diagnostics Redaction

Diagnostics collection is local-only by default. Uploads require explicit
approval, retention disclosure acceptance, and either an active login or a
support claim. Redaction covers local paths, secret tokens, account identifiers,
machine identifiers, raw prompts, and command output before display or upload.

## Reporting Guidance

Support and agents should summarize status and next actions. Do not paste full
diagnostics payloads or raw JSON containing local identifiers unless the user
explicitly asks and the payload has been reviewed for redaction.
