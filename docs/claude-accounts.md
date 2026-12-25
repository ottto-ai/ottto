# How Ottto sees your Claude accounts

One Mac often uses more than one Claude account: a work account in the
terminal, a personal account in the Claude desktop app. Ottto's rule for all
of them is the same: **a number is shown under an account only when Ottto can
prove it belongs to that account. Anything unproven shows as unknown - it is
never guessed and never borrowed from another account.**

This page explains what Ottto can and cannot see, per surface, and why the
app sometimes shows a plan without numbers or a "Partial view" badge.

## Where your Claude accounts live

- **Claude Code credential slots.** The normal terminal login is the default
  slot. Ottto can also collect from explicitly registered
  `CLAUDE_CONFIG_DIR` paths, up to ten slots total. Running `/login` without a
  custom config directory still replaces the default terminal account. When
  you explicitly choose **Keep limits available**, Ottto may start the resolved
  official Claude CLI with `auth login --claudeai` for one exact isolated root.
  Claude owns the browser, callback, credential, and persistence. Ottto never
  constructs an OAuth URL, receives a password or code, captures provider
  output, or writes credential material itself.
- **The desktop app login.** Separate from the terminal login. Chat sessions
  in the app run under whichever account the app is signed into - which can
  be a different account than the terminal, at the same time.

Sessions started from the app bill the app's account. Sessions started from a
terminal bill the terminal's account. Ottto tracks them separately.

## What Ottto can read, per surface

**Verified Claude Code slots - the full picture, while valid.** For each
registered slot whose exact local login is signed in and strongly identified,
Ottto reads Claude's own usage summary:
the 5-hour session window, the weekly window, per-model weekly limits (a
single model can be exhausted while the account-level weekly still looks
fine), and usage-credit balances such as an organization's monthly spend
limit. This is the most complete view Claude exposes, and it is only
readable while that slot's credential stays valid. Each quota window and
credit balance carries strong hashes of both the provider account and
organization. If identity cannot be proved, that slot contributes no full
meters. Authenticated machine-local account status returns the same already
collected values per exact slot, together with when Ottto captured the local
snapshot, the oldest provider/cache observation represented, and a typed
`fresh`, `stale`, or `partial` state. It never returns a token, credential blob,
or Desktop state.

**Status line renders - a partial view.** Claude Code's status line reports
only the session and weekly percentages. It carries no per-model limits and
no credit balances, so a status-line-sourced reading can say "weekly 18%,
fine" while a model limit sits at 100% or a monthly spend cap is already
hit. Ottto marks quota that comes only from this source with a **Partial
view** badge rather than presenting it as the whole picture.
Status-line data belongs only to the default current-login surface. Registered
custom slots never inherit it.

**Desktop app account - identity, but no numbers.** The app keeps its login
sealed (its tokens are encrypted by the app, and Ottto does not decrypt
anything). Ottto can see which account the app is signed into and attribute
the app's sessions and their cost to it, but it cannot read that account's
quota. This is why a desktop-only account shows its plan as "not verified"
with no meters: Ottto knows the account exists and what it spends, and
honestly does not know its limits.

## What this looks like on one two-account Mac

- The terminal account shows a full card: plan, session and weekly meters,
  per-model limits, credits.
- The app account shows its own card with sessions and cost attributed to
  it, plan unverified, no meters.
- The two never mix. If Ottto cannot tell which account a reading belongs
  to, the reading is dropped or shown as unattributed - not assigned to
  whichever account happens to be signed in.

When several Claude Code slots are registered, one collection pass uses one
capture time and produces one row per distinct strong **account + organization**
binding. The same account identifier under two organizations remains two quota
subscriptions with independent caches, cadence, retries, and circuit breakers.
The daemon leaves old unscoped cache and breaker files untouched.

Only development builds wrote raw slot IDs. A build with the same release
version as the one that wrote a raw slot key treats that scoped breaker as
absent, as on a fresh install. The file stays in place until the next breaker
write. Published upgrades and rollbacks reset breakers through the version
fingerprint.

One failed slot does not stop healthy siblings. If a registered slot
temporarily fails after Ottto has already proved both its account and
organization, the daemon sends a degraded witness for that same strong
identity. When the last exact coherent bundle is still inside the 24-hour local
retention bound, that witness may carry those meters explicitly marked stale;
otherwise it is meterless. Its typed quota-access state says whether collection is full,
partial, temporarily unavailable, paused, needs reconnection, or needs local
attention. This lets a dashboard distinguish "already configured and retrying"
from "not configured" without receiving a config path, slot id, credential
deadline, token, or local diagnostic payload. The witness names the account by
its hashes and by the raw provider account and organization ids that the
slot's own last verified read saw, kept on this Mac only when both hash to that
exact binding. A login that has no such read yet keeps its witness in local
status but does not upload it: a pair of hashes the server cannot check against
raw ids is never sent on its own. A healthy reading for the same binding always
wins over a failed duplicate slot.

A registered slot whose local `.claude.json` names another account still
collects when its stored token is proved to belong to the approved account and
organization. Its row then carries the raw ids, email and organization label
from that slot's own last verified read of the same pair, never from the other
account's file or from the proof's response. Its plan is not put on the
uploaded row, which would date it to this pass: local status repeats it, dated
when it was read, only for the slot whose row is uploaded for that pair. That
local plan is never used to attribute sessions to the account, so it does not
change how often the account's usage is read.

When several registered slots share an account and organization, canonical
selection prefers a usable connection, then compares meter quality. The
saved access deadline must be in the future, the refresh deadline still
valid when known, and upkeep must have no sign-in requirement. A saved
connection without an access deadline qualifies only after a fresh read. A
temporary provider failure or pause can leave a working credential usable. An
expired credential with a failed refresh cannot serve the account. Slots
already marked as duplicates rank last. Only the canonical registered slot
can supply the pair's registered meters or become its preferred anchor.

Meter authority and anchor durability are separate. The best coherent meter
bundle wins in this order: fresh complete, fresh partial, stale complete, stale
partial; newer provider observation wins inside a tier. A registered anchor
wins only an exact quality-and-time tie. Therefore a freshly switched default
slot may temporarily supply the displayed meters while the registered slot
remains the durable anchor and still reports its own reconnect or paused health.
The default slot is then locally marked `shadowed_by_anchor`; its truthful
collection state is not rewritten. When a managed slot has proved on its last
pass that it reads the same account and organization as the default login, the
slot's credential is the only one that asks Anthropic for that account's
limits; the default login reuses the shared local reading instead of sending
its own token. A rejected credential (HTTP 401 or 403) backs off on its own,
starting at 15 minutes, and does not pause a different credential for the same
account. A second registered directory for the same
binding remains an actionable duplicate instead of being silently treated as
another account.

When usage checks for a connected account are paused (its credential is held
back after the provider rejected sign-in, or the provider stopped answering and
only older readings remain) and no other credential still serves that account,
`ottto apps` grades the Claude Code source `warning` with one problem titled
"Claude usage checks paused" that names how many accounts are affected and the
next automatic check. The source stays `healthy`, the problem asks for no
sign-in, and Ottto keeps its own schedule; nothing forces an earlier check.
Each paused account also gets its own `claude_usage_checks_paused` diagnostic
on the local source-health copy, carrying that account's
`account_identifier_hash` and `organization_identifier_hash` so the app can
show it on the right row. When the provider answered a usage read with a
retry time (a rate-limit hold), that diagnostic says the provider asked Ottto
to wait and sets `retry_after` to that time.

The `claude_quota_access_state_v1` capability marks daemon versions that know
this contract. On an older daemon, or for a desktop/status-line observation
that is not an exact strongly bound slot, an absent state means unknown; it
does not prove that setup is required. Weak identity failures and slots beyond
the ten-account cap remain machine-local typed diagnostics. A same-account
and same-organization cached reading may remain visible for up to 24 hours with
stale freshness; it is never borrowed or relabeled under another organization.
When a same-slot read temporarily fails, authenticated machine-local status may
retain that slot's last full values only if both its strong account and
organization hashes still match; the retained values and every meter are marked
stale. Identity mismatch, another
organization, or another slot never inherits the retained values.

A fresh default-slot status-line observation is lower fidelity, not a failure:
it has session and weekly percentages but no model-scoped limits or credits. If
the same account's exact full snapshot is still inside its normal freshness
horizon, local account status keeps that full snapshot and its original provider
observation time instead of downgrading it during a concurrent scan. Once that
horizon elapses, the retained bundle becomes stale normally. A different account
or organization can never use this rule.

## Connecting another account

Choose **Keep limits available** on an observed account, or **Keep another
account's limits available** when Ottto has evidence of another account. The
daemon creates one private provisional root and starts the resolved official
Claude CLI directly with `auth login --claudeai`. Claude opens and owns the
browser sign-in. The root does not count as an account, consume registered-slot
capacity, participate in collection, or upload anything until local evidence
proves both the account and organization.

Strong identity admission is atomic. A new account-and-organization binding
promotes that exact root to one registered durable connection. If a usable
registered connection already serves the binding, Ottto reports **Already
connected**, keeps the existing account row, and retains the provisional root
in a bounded reusable quarantine. If the binding has only unusable or duplicate
connections, Ottto admits the new login and presents the old connections as
removable duplicates. Ottto never deletes or logs out provider credentials
automatically. A successful identity admission remains saved even when quota
reading is paused or the provider is temporarily unavailable. Limits appear
once a usable exact-slot reading succeeds.

Retained provisional roots are not accounts and never appear as connection or
usage rows. Authenticated v23 local status exposes only an identifier-free
count for the app's Advanced section; it exposes no root id, path, service
alias, account hash, organization hash, logout, or delete action.

Current local-service versions do not return a Terminal fallback. Ottto
provides no code-entry control and never forwards a code to Claude; Claude
completes sign-in in the browser. The daemon gives the official CLI a private
terminal whose output it drains and discards without inspection, and nothing
is ever typed into it. If Claude prints a prompt to paste a code, nothing
answers it: the daemon keeps waiting for the provider to finish, for **Stop
waiting**, or for the sign-in deadline. Status reports `waiting_for_provider` until the provider
exits; a terminal `timed_out` outcome tells the app that the sign-in expired.

Older daemons could report `waiting_for_code` or `submitting_code` and a
`code_error`. Clients keep decoding those values. A current daemon never emits
them: an operation saved by an older version in either phase is reported as
`waiting_for_provider` and recovers like any other interrupted sign-in.

The former v25 `claude_account_submit_auth_code` command is retired. A request
still sent by an older client is answered, after the normal local-client
authorization, with a structured rejection that keeps the original
`request_id`. Older apps show its message as is, so it repeats the browser
guidance:

```json
{
  "ok": false,
  "payload": null,
  "error": {
    "code": "invalid_request",
    "message": "Finish signing in to Claude in your browser. Nothing happening? Cancel and try again.",
    "retryable": false,
    "details": {}
  }
}
```

Any fields such a request carries are ignored: they are not retained,
logged, reported in diagnostics, echoed, or passed to Claude. An unauthorized
caller gets the ordinary authorization error instead. Status still reports
`auth_code_entry_supported` because older apps gate their browser reopen and
retry controls on it; it no longer means that a code is accepted. It is kept
only so apps released before 2026-11 keep their reopen button and will be
removed in the first release after the app-side code-entry removal ships.

Browser setup is idempotent by opaque operation id, including across daemon
restarts. The daemon persists lifecycle and exact-root identity, never adopts a
process from a prior daemon instance by PID, and does not relaunch during crash
recovery. A small supervisor and its provider child share separate
process-lifetime evidence plus one owned process group; the child retains that
evidence even if the supervisor crashes. Recovery cannot release the global
ceremony or reuse its root until the old provider process has exited. **Stop waiting**
asks that supervisor, with a daemon-owned process-group fallback, to terminate
only its owned Claude process; it never
deletes a credential. A retry uses a fresh operation id and may safely reuse
the retained exact root. Removing a managed registration also preserves its
directory; customers remain in control of credential deletion.

When an already registered custom slot reaches `needs_login`, **Sign in again**
starts browser authentication for that exact opaque slot on a v23 daemon. It
does not create another config directory or registration, and Claude completes
it in the browser; current daemons never substitute a Terminal ceremony or
sibling slot.
Reconnect refuses
the default slot, an unknown or removed registration, a weak/missing account
binding, and a login that resolves to a different strong account. Stop Waiting
and daemon restart retain the same operation/slot binding. After completion,
another reconnect may start for the same slot; prior operation ids remain
retired in bounded fail-closed state and can never be rebound.

Each registered connection remembers the account it is approved for: the
strong account and organization hashes only, never an email or credential,
stored with its registration together with how it was approved
(`approved_from`: `setup`, `reconnect` or `observed`). A setup or reconnect
that completes with verified identity records that approval. A connection saved
before approvals existed is back-filled once: from its latest completed,
verified setup or reconnect; else from the last verified identity in local
collection state; else from its first verified identity. A connection whose
setup or reconnect is still pending, or ended without verified identity, is
never back-filled from an observation.

The last two back-fills are trust on first use (`observed`). They approve
whatever account was signed in, including one that drifted there before this
version, so local status shows a notice on that connection: "Approved from the
current Claude login (<plan>). If this is the wrong account, sign in again with
the right one." The next completed verified reconnect replaces an observed
approval, even when it proves a different account, because signing in through
a reconnect is the user's explicit choice; the notice then disappears. An
approval from a verified setup or reconnect is never replaced by another
account that way. Any completed verified reconnect re-records its own verified
pair; one started without an expected organization (a same-account
organization change) therefore re-approves the new organization. Otherwise,
switching a verified connection to another account or organization means
removing and re-adding it.

Running `CLAUDE_CONFIG_DIR=<that directory> claude` and `/login` with another
account replaces the Claude login inside that connection. Ottto then reports
`identity_mismatch` for it, with a local message that names both plans (for
example a Claude Ultra login in a Claude Team Premium connection). Until the
approved account signs in again, Ottto starts no Claude command, credential
refresh or usage request for that connection and uploads nothing for the other
account. The owner check described under "Login state without running Claude
Code" can still run, to see whose token it is. The approved account keeps its
own profile and its last full reading, marked stale, so its card shows that it
needs attention. Accounts are never merged. Signing in again with the approved
account, from Terminal or the app,
resumes collection on the next pass. If the connection's Claude account file
(`.claude.json`) is missing, unreadable or lacks strong ids, Ottto fails closed
the same way and reports `identity_unknown`: no command, refresh or usage
request runs for a login it cannot identify. A browser reconnect of a verified
connection that returns another account leaves the mismatch state: Claude's own sign-in ran in that directory, so
the saved Claude login there was replaced even though Ottto kept the
connection's approval. The default `~/.claude` login is unchanged: it follows
whichever account is signed in there.

Ottto does not assign special “Team” or “Personal” directories. Every distinct
account-and-organization binding can receive its own daemon-managed anchor,
whether a Mac has two personal accounts, several organizations, or a mixture.
The daemon presents an opaque setup target, atomically binds the operation to
that exact composite identity, and allows only one setup or reconnect operation
to be active at a time. The customer performs official `/login` once in each
returned directory. After that, changing or repeatedly replacing the default
Claude Code login does not replace those anchors. Up to nine custom anchors can
coexist with the default slot (ten slots total).

Account-only evidence is not enough to merge two organizations. It attaches to
an existing binding only when exactly one organization is possible; otherwise
it remains an explicit ambiguous-identity setup blocker. Capacity is a separate
blocker, so the UI can explain both truths at once. Authenticated local status
also includes a bounded, secret-free transition history using opaque slot ids
and typed events such as default identity changed, anchor remained bound,
refresh deadline advanced, or official reconnect completed. It contains no
account hashes, paths, tokens, or token fingerprints.

When the machine off-switch is enabled, exact-slot usage collection reports
`collection_paused`, makes no provider request, and retains registrations,
consent, and account-scoped caches with their original age. Re-enabling resumes
normal collection without another login prompt.

## Login state without running Claude Code

Ottto decides each slot's login state from local metadata only, and never runs
`claude auth status`. It reads the slot's `.claude.json` account, then the
stored Claude Code credential, then `.claude.json` again (a change between the
two reads is a concurrent login). From the credential it uses only token
presence, the access and refresh deadlines, the scopes and the stored plan;
`claude auth status` printed exactly these fields. The credential is read with
`security find-generic-password -w`, so it passes through a pipe into daemon
memory; Ottto keeps only the access token and never stores, logs or uploads it.

Ottto sends the access token to two Anthropic endpoints, both at
`api.anthropic.com`, and nowhere else:

- `/api/oauth/usage`, to read that login's plan limits;
- `/api/oauth/profile`, to check which account the token belongs to. This runs
  only when the local files disagree: the default login's stored plan
  contradicts the plan in `.claude.json`, or a registered connection's
  `.claude.json` names a different account than the one it is approved for.
  Ottto reads only the account and organization ids from the answer, hashes
  them and drops the rest. It remembers the answer for that token in memory and
  asks again only for a new token, after a daemon restart, or after a failed
  request (1 minute later at first, then up to 60 minutes).

An expired token is never sent. The login states are:

- No stored login: `credential_unavailable`.
- A keychain error, a locked keychain, no `security` tool, unparseable JSON,
  or a refresh token without an access deadline, without an access token or
  without the `user:inference` scope: the read fails closed (`probe_failed`,
  "cannot confirm").
- No refresh token, a passed `refreshTokenExpiresAt`, or the blanked item
  Claude Code writes after a rejected refresh: `needs_login`.
- A valid access token: collect as usual.
- An access token that expired (or expires within 60 seconds) while the
  refresh grant is alive: the background refresher below runs (`refresh_due`,
  upkeep `in_progress`). With "Keep my Claude accounts signed in" off, the slot
  is **paused** instead (`refresh_due`, upkeep `upkeep_disabled`, quota access
  `paused`). Either way it keeps its last reading marked stale, and Ottto sends
  no usage request with an expired token.

For the default login, Claude Code's own precedence is checked first. Settings
layers apply from user to managed (the highest layer that sets a value wins,
and settings `env` outranks the daemon's environment). A Bedrock or Vertex
route, `ANTHROPIC_AUTH_TOKEN` or an `apiKeyHelper` is used ahead of OAuth.
`ANTHROPIC_API_KEY` outranks a usable OAuth login only once the user approved
that key in Claude Code (`.claude.json` `customApiKeyResponses.approved`), and
a Console API key saved by `/login` counts only when no OAuth login is usable;
a Max user who declined a key stays on the subscription.

The decision uses a fresh read on every pass, never a persisted deadline. When
the login is refreshed (or the customer signs in again), the next pass collects
again without a reconnect.

## Keep my Claude accounts signed in

`claude doctor` upkeep is off: a short Claude Code command that starts near or
after access expiry begins a token refresh and can exit, or be killed, before
the rotated token is saved, and Claude Code then signs the login out
(anthropics/claude-code issue 95822). Ottto never runs `claude auth status`
either.

Instead, when "Keep my Claude accounts signed in" is on (the existing
`background_upkeep_consent` setting, on by default until the customer turns it
off), Ottto keeps each registered slot and the default login signed in:

- When a login's access token is within 5 minutes of expiry (Claude Code's own
  refresh window) or already expired, for example on the first pass after the
  Mac wakes, Ottto starts exactly one
  `claude -p /usage --no-session-persistence --strict-mcp-config` for that
  login, in an empty working directory and its own process group, and keeps
  the Mac awake while it runs. `/usage` reads plan usage and uses no model
  quota; Claude Code refreshes the token before it.
- The refresher is never killed. After 120 seconds it is reported as still
  running and left to finish. Concurrency is left to Claude Code's own refresh
  lock.
- It runs only for logins whose `/usage` refreshes: the stored scopes include
  `user:profile`, `.claude.json` `oauthAccount.billingType` is not
  `usage_based`, and no other credential takes precedence (Bedrock, Vertex, an
  auth token, `apiKeyHelper`, or any `ANTHROPIC_API_KEY` in that login's
  settings, approved or not, because `claude -p` uses it either way).
  The command is prepared first; then "Keep my Claude accounts signed in" is
  re-read and the refresher started under the lock the setting is saved under,
  so turning it off either prevents the start or waits only until the start
  has returned. A plan-usage snapshot under 60 seconds old postpones it to a
  later pass.
- Success is proved only by a new, later `expiresAt`. A first failure that
  leaves the login intact (refresh token present, not blanked; typically a
  refresh right after the Mac wakes, before the network is back) gets exactly
  one retry on a pass at least 5 minutes later. If that fails too, or the login
  was blanked, it is not refreshed again and asks to sign in again until a new
  credential appears.

The daemon's other short Claude runs (the `-p /context` footprint read, the
Verify smoke, and the MCP inventory probe of a server that is Claude Code
itself, such as `claude mcp serve`) do not start from 15 minutes before a login's access expiry until
the refresh has advanced it, nor while it is expired or Claude Code holds its
refresh lock. A skipped `/context` read retries in 30 minutes; a skipped Verify
returns a warning asking to open Claude Code once (or wait), then Verify. A
deferred MCP probe keeps the last uploaded inventory (or, without a fresh one,
reports that server unreachable). Each of these runs is pinned to the login
its gate checked (`CLAUDE_CONFIG_DIR` set to it, or unset for the default;
no `CLAUDE_SECURESTORAGE_CONFIG_DIR`). A timed-out run is never killed while
its login is inside Claude Code's 5-minute refresh window, expired, or has a
refresh lock (any age); it is left to finish. If the registered-slot settings
cannot be read, the saved slot states are kept for at most 6 passes or 1 hour,
then marked stale.

The Verify smoke runs on the default login only. When that login can only fail
(Claude Code blanked it, it has no refresh token, or its
`refreshTokenExpiresAt` has passed) and no API key, auth token, key helper,
Bedrock or Vertex route is configured for `claude -p`, Verify starts no run and
makes no provider call: it returns `claude_oauth_reauth_required`, the same
code a run gets when Claude Code answers with its own "Failed to authenticate"
error in any wording (including "this login reached its time limit and cannot
be renewed"). A Verify whose live check fails or is held back on the stored
default login carries one `route_results` entry with that login's
`account_identifier_hash` (read from `.claude.json`), so the app can show it on
that login's row; a passing check, a run that used another configured auth, or
the skip for an account added in Ottto carries none. The result's text is
plain; Claude Code's own output, redacted, stays in that entry's `diagnostic`.

`refreshTokenExpiresAt` (about 28 days after a browser sign-in) is an absolute
login horizon. Three days and one day before it, the slot (and the default
login) report `relogin_approaching`; once elapsed it reports `needs_login` and
waits for the customer to sign in again. The daemon log then gets one
`claude_login needs_login=entered` line for that login (target: the first 8
hex digits of SHA-256 of its slot id; reason `deadline_passed`,
`no_refresh_token` or `signed_out_by_cli`), and one `needs_login=left` line
once it is usable again; the passes in between, and a change of reason while
it waits, log nothing. Each pass's local read logs it, also while background
reads are off. The last state is
kept in memory only, so a daemon restart logs a login still waiting once. The
default login's
`claude_relogin_approaching` diagnostic carries that login's account and
organization hashes when its identity is proven.

### Background limit refresh

The same setting also covers the daemon's own usage-limit reads. With it off,
the status lane's passes make no `oauth/usage` request for any Claude login on
this Mac: the default login, registered slots and accounts read through a
slot alike. Stored readings are still served and age as usual; a login with no
stored reading says background limit refresh is off. A person's **Refresh
limits**, setup and account checks still read, as does a collection outside the
lane. Nothing new is read, stored or uploaded. The same setting gates the owner
check (`oauth/profile`, described under "Login state without running Claude
Code"), for the default login and for registered connections: with it off, those
passes make no such call. A login whose owner was not already proven then fails
closed; for the default login that is `claude_login_owner_unproven`.

The setting keeps its name and wire contract
(`claude_account_set_upkeep_consent`, `consent`). A status that carries
`consent_covers_limit_reads: true` comes from a daemon that also stops limit
reads when it is off; an older daemon omits it and keeps reading limits for
logins with a valid access token.

The account reads setting of the Ottto account goes further: while it is off, the
daemon makes no `oauth/usage` or `oauth/profile` request and starts no `claude`
run to keep a login signed in, whoever asked, **Refresh limits** included. Limits
that Claude Code itself writes for its status line are still used; a connected
login without them shows `collection_paused`. Each login keeps its account and can
still start a session; one that expires needs a new sign-in. Connecting an account
finishes once that check read its login, without limits. How the answer is
received and kept: [The account reads setting](codex-accounts.md#the-account-reads-setting).

Residual risks not removed: a server-side 401 makes Claude Code refresh
regardless of the local clock; a crash or power loss between the provider
rotating the token and Claude Code saving it; the customer's own short Claude
Code commands; and Claude processes started under user MCP servers or hooks of
the `/context` read.

## Apps that open sessions

When T3 Code is installed, authenticated account status lists each T3 Code
Claude provider under the account whose config folder it uses, in
`host_apps`. Each provider shows its display name and its two compaction
settings under T3 Code's own names: **Auto-compact after** (set in T3 Code,
or not set, and then the account folder's own `settings.json` window or
Claude Code's default) and **Compact idle threads** (set on the provider, or
"Use default" with the app-wide value it falls to). Two providers on one
folder are two rows. A provider with no folder is shown on the default account
as unconfirmed, because its own environment could point elsewhere.

The settings reader reads only named keys of `~/.t3/userdata/settings.json`
on each account reply while the Claude source is on. It skips provider
environments and launch arguments. It never writes the file, saves the
settings, logs them or uploads them.

When Codex collection is also on, explicit Codex providers appear separately
in `codex_providers`. Each has a display label and an enabled flag. The
built-in provider may use the default Codex account (`account` is
`default_unconfirmed`). The app can override that choice. Other providers
omit the account hint. The reader never opens a login or assigns usage.

The optional `last_session_at` is the latest start observed on this machine
for a session with a recognized launcher or host marker. It is independent of the settings
file time. Conductor has only the app name, start time and an ordered
`agents` list (Claude Code, Codex or both). No Conductor settings are read.
Only enabled sources contribute. Older sessions can be missing until a normal
scan sees them. Conductor requires existing sender attribution support.
A native T3 Code launcher also works without sender attribution.

## Tips

- To get full quota visibility for an account, its default or explicitly
  registered Claude Code credential must remain valid. Claude Code credentials
  are the only full-picture source.
- With "Keep my Claude accounts signed in" on, Ottto refreshes each login once
  near its access expiry; the absolute refresh deadline (about 28 days) always
  requires customer-owned official login.
- Remember `/login` replaces the terminal account rather than adding one.
  After switching, the previous account's terminal readings stop refreshing
  and will show their age honestly.
- For another account, use **Keep limits available** in the Ottto app. Current
  versions keep supported Claude sign-in completion in the browser and Ottto
  app; update Ottto if an older local service cannot do so. Do not run `/login`
  in the default terminal slot unless replacing it is your intent.
- The badge and the "not verified" label are not errors. They are Ottto
  telling you exactly how much it can prove.
