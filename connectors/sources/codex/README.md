# Codex Source Package

Codex remains an official Ottto app in product and CLI surfaces. This package describes the internal source and collector capabilities that back that app.

Collectors:

- `local_sessions`: reads local Codex session JSONL files through `ottto-locald` and uploads aggregate local usage snapshots.
- `otel_config`: describes the managed live telemetry config capability for Codex `[otel]` settings.
- `quota_status`: requires setup. Prefer the local Codex app-server
  `account/rateLimits/read` protocol for quota windows and ChatGPT credit
  balance metadata; it returns primary/secondary reset windows, used
  percentages, plan type, `credits.balance`, and the recurring workspace
  monthly pool in `individualLimit`. The latter is emitted as a distinct
  `workspace_monthly_credits` native-count balance so exhausting the weekly
  window does not erase a still-available workspace pool. The current official/local
  app-server and JSONL surfaces do not expose a dedicated reset-bank count, so
  the collector must emit `unit: "resets"` only when a future local surface or
  gated quota probe provides an explicit reset count. Older/private quota paths
  that read local OAuth material or call undocumented ChatGPT endpoints remain
  setup-gated and must not upload raw provider responses or token material.
- `identity_probe`: subprocesses `codex doctor --json` and reads the plain
  default `~/.codex/auth.json` only to derive the existing hashed account
  identifier. It never touches Keychain. Durable quota collection separately
  derives identity from the access token authenticated by the same provider
  session that returned quota, then requires expiry, issuer, audience, stored
  workspace metadata, and any ID token to agree before hashing the ChatGPT user
  and active workspace; uncorroborated claims never carry meters, and token
  bytes never leave the process or enter an upload. The raw ChatGPT user id and
  selected workspace id are uploaded only as the agent-status `account_id` and
  `organization_id`, next to their hashes.
- `logs2_trace`: no longer read. The daemon does not open the undocumented
  Codex `logs_2.sqlite` debug database; fast-mode turns come from rollout thread
  settings. A row an earlier build marked fast from that database keeps its tier
  through the daemon's protected tier receipt. The manifest stays declared until
  the server's collector bindings retire it. It never read prompt, instruction,
  response, or tool output, and never uploaded raw content.

Session transcripts, responses, tool output, absolute local paths, tokens, and credentials must not be uploaded by these collectors. Names and text covers the first words of a prompt and the names and paths of files; see [`docs/privacy.md`](../../../docs/privacy.md). Local enriched uploads stay aggregate and metadata-only unless a later manifest version explicitly declares a different upload boundary.

See [`docs/codex-accounts.md`](../../../docs/codex-accounts.md) for the additive
default/durable connection contract and exact composite deduplication rules.
