# Claude Code Source Policy

Review tier: `official`

## Default Posture

- `local_sessions` defaults on for official pilot installs because it uploads aggregate usage and metadata only.
- `otel_config` requires setup and user/org telemetry controls before live telemetry is enabled.
- `quota_status` keeps the existing Claude Code status-line/OAuth behavior.
- `identity_probe` defaults on; it derives the Claude Code login from local metadata (see "Login state and the Claude CLI spawn gate" below) and never runs `claude auth status`. It reads `~/.claude/settings.json` env values and may read the narrow Claude Desktop app-managed metadata paths listed below.

## Documented Surfaces

- Claude Code project JSONL files may be read locally for aggregate usage snapshots.
- Managed telemetry environment/settings may be inspected or written only through the live telemetry setup path.
- The documented status-line `rate_limits` payload may be used for quota evidence when the Ottto wrapper is enabled.
- `identity_probe` reads the same fields `claude auth status --json` printed, from their local sources: `email`, `organizationUuid` and `organizationName` from `.claude.json` `oauthAccount`, and `subscriptionType`, token presence, deadlines and scopes from the stored Claude Code credential. The account's email address is sent, to match usage to the right account. The organization id leaves the machine only as the raw `organization_id` of the agent-status account block and plan observations, next to its hash.

## Login state and the background refresher

- The daemon never runs `claude auth status` or `claude doctor`. A short Claude Code command that starts near or after access expiry can begin a token refresh and exit before the rotated token is saved, which signs the login out (anthropics/claude-code#95822).
- Login state comes from `.claude.json`, then the stored credential (the `Claude Code-credentials[-<hash>]` Keychain item read with `security find-generic-password -w`, or `<config>/.credentials.json`), then `.claude.json` again. The credential passes into daemon memory only. The access token is sent to two Anthropic endpoints, both at `api.anthropic.com`, and nowhere else: the usage endpoint (`/api/oauth/usage`), to read plan limits, and the profile endpoint (`/api/oauth/profile`), to check which account the token belongs to. It is never sent once it is locally expired. The refresh token is checked for presence and never used. Token bytes are never stored, logged or uploaded; during a browser sign-in the daemon keeps a one-way digest of the stored login on this Mac, to tell when the login has changed. A failed or unavailable Keychain read fails closed.
- The profile request runs only when the local files disagree about the account: the default login's stored plan contradicts the plan in `.claude.json`, or a registered login's `.claude.json` names a different account than the one approved for it. The daemon reads only the account and organization ids from the answer, hashes them and drops the rest. It remembers the answer for that token in memory, and asks again only for a new token, after a daemon restart, or after a failed request (1 minute later at first, then up to 60 minutes).
- With "Keep my Claude accounts signed in" on, the daemon runs one `claude -p /usage --no-session-persistence --strict-mcp-config` per login when its access token is within 5 minutes of expiry or expired, never kills it, and accepts the refresh only when `expiresAt` advances. It runs only for `user:profile` logins that are not usage-billed and have no other credential taking precedence. A first failure that leaves the login intact gets one retry at least 5 minutes later; then the login asks to sign in again. With the setting off, the daemon also makes no scheduled usage or profile request for any login, the default login included; only a person's Refresh and setup or account checks make them, and stored readings are served as they age.
- Verify checks registration, configuration and local sign-in state. Only accepted uploads establish usage.
- The `-p /context` read and the MCP probe of a Claude Code server (`claude mcp serve`) do not start from 15 minutes before a login's access expiry until it is refreshed. A Claude Code MCP server is never stopped while its login's refresh lock is fresh.

## Undocumented Surfaces

- Do not scrape `/status` or `/usage` UI, browser sessions, cookies, endpoints other than the two Anthropic endpoints described above, browser profiles, or account pages.
- Do not proxy Claude traffic.
- Do not infer plan, speed, or billing selectors from undocumented UI state.
- Token bytes are never stored or logged, and never transmitted except the access token to Anthropic's usage and profile endpoints, as described above; the refresh token is never used.
- `identity_probe` does not enumerate `~/Library/Containers/`, browser profiles, Keychain, or broad `/Library/Application Support` paths. The only Application Support exception is the narrow per-user Claude Desktop metadata allowlist above.

## Local-Only Behavior

- Session transcripts and file contents stay on the machine. [`docs/privacy.md`](../../../docs/privacy.md) lists what is sent.
- Wrapper status collection must keep status-line evidence bounded to documented JSON fields.

## Upload Boundaries

- Do not upload Claude Code session transcripts, responses, command output, tool output, or absolute local paths. Names and text covers the first words of a prompt and the names and paths of files; see [`docs/privacy.md`](../../../docs/privacy.md).
- Keep Claude selector context names stable, especially `speed`, `speed_mode`, `service_tier`, `batch_mode`, and residency selectors.
