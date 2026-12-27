# Codex Source Policy

Review tier: `official`

## Default Posture

- `local_sessions` defaults on for official pilot installs because it reads local transcript files and uploads aggregate session usage only.
- `otel_config` requires setup and user/org telemetry controls before live telemetry is enabled.
- `quota_status` requires setup. It should prefer the local Codex app-server
  `account/rateLimits/read` protocol for quota windows and ChatGPT credit
  balance metadata. Explicit durable connections may decode access-token claims
  from their exact owner-only `CODEX_HOME` only after expiry, issuer, audience,
  stored workspace metadata, any ID token, and the same authenticated provider
  session agree. Uncorroborated claims remain low-confidence and never carry
  meters.
  Any older/private quota path that calls an undocumented ChatGPT usage
  endpoint remains disabled for durable connections and must redact local
  paths, account secrets, and token material from all uploads.
  Scheduled app-server reads stop for every Codex home while the owner's
  "Background limit refresh" setting (on until chosen) is off; a person's
  Refresh and setup checks still read.
- `identity_probe` requires setup because `~/.codex/auth.json` is the file that also stores OAuth access / refresh / id tokens; reading the file at all is classified as a hidden-credential-file read by the connector-manifest safety rules. Once the user enables it, the probe subprocesses `codex doctor --json` and reads `~/.codex/auth.json` solely to derive a hashed `tokens.account_id`. Token bytes (access/refresh/id) are never read into memory. Keychain is never accessed. The fsevents watcher fires only when `tokens.account_id` changes (full OpenAI user swap), not for Personal-vs-Team toggling.

## Documented Surfaces

- Codex local transcript JSONL files may be read by `ottto-locald` for aggregate local usage snapshots.
- Codex `[otel]` settings may be inspected or managed only through the explicit live telemetry setup path.
- Local quota/status observations may be captured from safe agent status
  snapshots when they are available from documented local CLI/app-server/status
  surfaces. Display-only reset-bank counts such as `2 resets available` may be
  represented as redacted credit-balance metadata only when an explicit count is
  present; current app-server `credits.balance` is ChatGPT credit metadata and
  must not be relabeled as reset-bank availability. App-server
  `individualLimit` may be represented separately as
  `workspace_monthly_credits`, preserving only used/quota/remaining,
  utilization, reset, status, and safe limit metadata.
- Authenticated local control may create owner-only Codex homes, launch the
  official `codex login` flow, and accept a durable connection only after an
  exact user/workspace match plus a fresh post-restriction App Server read.
  The normal default home remains additive and user-controlled.
- The documented `codex doctor --json` CLI may be subprocessed by `identity_probe`. Only `auth.credentials.details` fields that do not expose token bytes (`auth storage mode`, `stored auth mode`, presence flags) may be parsed.
- The plain-JSON file `~/.codex/auth.json` may be read by `identity_probe` solely to extract `tokens.account_id`. `identity_probe` hashes the extracted value before emit. The same selected-workspace id is uploaded raw only as the agent-status `organization_id`, next to its hash, and `tokens.access_token`, `tokens.refresh_token`, and `tokens.id_token` are never read into memory.

## Undocumented Surfaces

- Do not scrape browser sessions, cookies, private web UI state, or account pages.
- Do not automate passwords or MFA, pool entitlements, rotate work to evade a
  provider limit, or treat two subscriptions as one combined allowance.
- Do not default-enable quota/status probes that read `auth.json` token material or call private ChatGPT endpoints.
- Do not infer undocumented selector fields from model names or provider identity.
- Do not add static platform fields to the manifest. Runtime operation state reports unsupported or degraded local availability.
- `identity_probe` must never read `tokens.access_token`, `tokens.refresh_token`, or `tokens.id_token` from `~/.codex/auth.json`. Reading is scoped to `tokens.account_id` only.
- `identity_probe` must never access OpenAI Keychain items or call any ChatGPT or OpenAI endpoint.

## Local-Only Behavior

- Local transcript reads stay on the user's machine until transformed into aggregate usage or collector-health records.
- Local OAuth credential reads for quota/status must stay in `ottto-locald`; only redacted quota windows, reset-bank counts, credit state, plan evidence, and collector health may leave the machine after setup.
- Local status collection must hash or omit workspace, path, account, and machine-specific details before upload, apart from the account details [`docs/privacy.md`](../../../docs/privacy.md) lists.

## Upload Boundaries

- Do not upload Codex session transcripts, responses, command output, tool output, or absolute local paths. Names and text covers the first words of a prompt and the names and paths of files; see [`docs/privacy.md`](../../../docs/privacy.md).
- Do not upload OAuth access tokens, ID tokens, refresh tokens, cookies, account pages, or raw provider responses.
- Do not upload raw reset-bank source payloads. Emit only normalized counts, names, units, freshness, and timestamps. If no explicit reset-bank count is available, omit the reset-bank credit balance instead of inferring it from rate-limit windows or ChatGPT credits.
- Preserve selector context v1 names such as `service_tier`, `batch_mode`, `billing_channel`, `auth_mode`, and `gateway_provider`.
