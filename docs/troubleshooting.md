# Troubleshooting

Start with machine-readable status:

```bash
ottto status --json
ottto doctor --json
```

Do not parse human summaries. Use JSON status, error codes, and next-action
fields. For setup-specific JSON, prefer `agent_action.kind` as the stable
machine branch: `open_browser_claim`, `answer_setup_question`, `retry_setup`,
`wait_or_check_status`, or `inspect_failure`.

## Common Exit Codes

| Code | Meaning | First response |
| --- | --- | --- |
| `10` | `ottto-service` unavailable | Let CLI autostart once, then check install owner service state. |
| `11` | Local daemon authentication failed | Reinstall or repair local control token through the install owner. |
| `13` | Connected to another account | Ask the user before reset or logout. |
| `14` | Backend unreachable | Check network and retry. |
| `16` | Backend unavailable | Wait and retry; do not clear local credentials. |
| `18` | Unsafe local service socket path (macOS) | Not retryable; the CLI sent nothing. See [Unsafe Local Service Socket Path](#unsafe-local-service-socket-path). |
| `30` | Repair locked | Wait for the active local operation to finish. |
| `50` | Permission denied | Check macOS permissions and app trust. |
| `60` | Browser/user action needed | Open or share the claim URL/code. |
| `61` | Setup timed out | Rerun setup or use headless setup with claim URL/code. |

## Unsafe Local Service Socket Path

Exit code `18` (`unsafe_socket_path`) occurs only on macOS and is never
retryable: the CLI refused the socket path before it sent anything. It applies
when the default socket address under `~/Library/Application Support/Ottto` is
too long for a Unix socket, so Ottto uses a short address in Darwin's per-user
directory instead.

First check that Darwin's per-user directory can be found:

```bash
dir="$(getconf DARWIN_USER_DIR)"
case "$dir" in
  /*) ls -led "$dir" "${dir%/}/net.ottto" "${dir%/}/net.ottto"/* ;;
  *) echo "Darwin user directory unavailable" ;;
esac
```

If it reports the directory unavailable, Ottto refuses rather than fall back to
the long address. Removing or reinstalling Ottto files does not help: macOS
must provide the per-user directory, which it normally creates at login, before
Ottto can use the short address. The same refusal applies when Darwin's
directory path is too long for the short address to fit.

Otherwise read the listing:

- The Darwin directory must be owned by you and must not be group- or
  world-writable. It must have no ACL entry that allows another account or a
  group such as `everyone`, including inherit-only entries. Remove such an
  entry with `chmod -a# <number> "$dir"`, using the number `ls -led` shows. Do
  not remove the Darwin directory itself.
- `net.ottto` must be a directory, not a link, owned by you with mode `0700`.
  Each socket in it must be owned by you with mode `0600`. Neither may carry an
  ACL entry for another account. If only these are wrong, stop the service
  through its install owner, remove `net.ottto` with
  `rm -r "${dir%/}/net.ottto"`, and start the service again; it recreates the
  directory with the right modes.

## Setup Stuck Waiting

```bash
ottto setup --json --no-browser --no-wait
```

Share the returned claim URL or code with the user. If browser approval already
happened, run:

```bash
ottto status --refresh-agent-status --json
ottto apps detect --json
```

## App Needs Repair

For Claude Code:

```bash
ottto doctor --json
ottto verify --repair --app claude-code --json
ottto fix --app claude-code --json
ottto verify --app claude-code --json
```

If Verify returns `claude_oauth_reauth_required`, Ottto and the Mac connection
are still connected. Open
Claude Code without `CLAUDE_CONFIG_DIR`, type `/login`, complete Claude's
sign-in, then run Verify again. Do not start a new Ottto setup or Mac claim for
this source-scoped result.

If Doctor reports `claude_shell_profile_telemetry_override`, Claude Desktop may
inherit telemetry exports from a shell profile. The report lists variable names
and destination classes, never their values. An unreadable profile is Unknown.
Fix reports the warning and preserves user-owned profile lines while keeping
managed configuration repair available. Remove or comment out the relevant
unfenced exports, quit and reopen Claude Desktop, start a new session, then run
Verify again. This check reports literal exports in zsh/bash profiles; it does not
inspect running process environments or establish a session capture gap.

For Codex:

```bash
ottto doctor --json
ottto verify --repair --app codex --json
ottto fix --app codex --json
ottto verify --app codex --json
```

Plain verify is read-only. `verify --repair` repairs only daemon-owned
WriteConfig config drift, then re-reads config. Both save the result in this
Mac's health status and can report it to Ottto. A connected Mac can verify
offline. If app registration is missing, finish setup in Ottto. Usage appears
after you next use the app.

If repair JSON requires browser approval, or if verify
returns `patch_disabled`, do not edit config files directly. Present the
browser/setup next action or the patch-disabled fact.

Claude Code quota windows also depend on the daemon-owned statusLine wrapper.
If plan/account detection works but 5-hour or weekly quota windows are missing,
use the same `verify --repair` / `fix` flow; repair recreates a missing or stale
`claude-code-statusline.sh` wrapper before re-verifying.

## Companion Cannot Reach The Daemon

The Companion app authenticates to `ottto-service` by its code signature, not by
a token. If a request comes back `local_client_not_trusted` — the app opens but
shows nothing and never connects — the daemon refused it.

Check the daemon error log; it records the reason once per run. A Homebrew
install logs to `ottto-service.error.log`; a LaunchAgent written by the app or
`macos_dev_install.sh` logs to `ottto-service.err.log`. The glob covers both:

```bash
grep 'refused token-less Companion trust' ~/Library/Logs/Ottto/ottto-service.err*.log
```

Only one of the two logs is kept long term. When the service starts, it
removes the other family's log and archives when that family's live log is
missing or was last written more than 7 days ago; a newer archive does not keep
it. A Homebrew service that has been stopped for more than 7
days therefore loses its old `ottto-service.error*.log` files the next time
the app's service starts, and the reverse holds for the app's
`ottto-service.err*.log` files under a Homebrew service.

The rule is that a Developer ID signed `ottto-service` requires a Developer ID
signed `Ottto.app` from the same Apple team. An internal (ad-hoc sealed) daemon
only requires the `net.ottto.Companion` bundle identifier, so a normal internal
install needs no configuration.

So a customer install failing this way means `Ottto.app` is not the signed app
it should be — reinstall from the official download rather than working around
it. The combination that legitimately hits this is an internal one: a release
daemon (Homebrew or a stable install) next to a locally built app. Point that
daemon at the local app explicitly:

```bash
./scripts/macos_dev_install.sh --bootstrap-launch-agent --trust-dev-companion
```

which writes `OTTTO_COMPANION_CODE_REQUIREMENT` into the LaunchAgent.
Equivalently, `ottto-service service write-launch-agent --executable <path>
--companion-code-requirement 'identifier "net.ottto.Companion"'`. Setting the
variable in your shell does nothing: the daemon runs under launchd and does not
inherit it.

## Two Ottto Installs On One Mac

Ottto runs one install variant per Mac, and the app wins (see
[install.md](install.md#two-variants-one-per-mac)). `ottto doctor` names a
second variant:

- **A Homebrew `ottto` formula is also installed** and the daemon belongs to
  `Ottto.app`. The formula is a leftover; the app never updates it. Its service
  uses the app's launchd label and LaunchAgent file, so `brew services stop`
  for `ottto` would stop the app's daemon. In the app choose **Remove Homebrew
  copy**, or run:

  ```bash
  brew uninstall ottto
  ```

  This removes only the formula and its links in the Homebrew `bin` folder; the
  app's daemon keeps running. Don't run `brew services` for `ottto` on this
  Mac.
- **`Ottto.app` is installed but the daemon is the formula's.** Open the app
  and choose **Move service to the app**, or run
  `brew services stop ottto && brew uninstall ottto` and then open the app. To
  keep the headless install instead, uninstall the app.
- **A system-wide service from `sudo brew services` is registered.** Remove it
  with `sudo brew services stop ottto`; Ottto's service runs per user.

The Homebrew service log (`~/Library/Logs/Ottto/ottto-service.error.log`)
says when the Homebrew copy hands over to the running app, or serves because
the installed app is not running or did not take over.
Once this log has not been written for more than 7 days, for example because
the Homebrew service has been stopped that long, the app's service removes it
and its archives.

## Local Relay Port Conflict

The default local OTLP relay listens on `127.0.0.1:43119`. If another macOS
user account or stale Ottto service already owns that port, `ottto-service`
binds a deterministic per-user fallback port and reports the active endpoint in
`ottto status --json`.

After a fallback bind, repair Claude Code settings for the active endpoint.
For Codex, clean up managed exporters and restart existing processes.

```bash
ottto verify --repair --app codex --json
ottto fix --app codex --json
ottto verify --app codex --json
```

If the stale service belongs to a test user or old login session, also remove
that user's `net.ottto.service` LaunchAgent through the normal macOS account or
install-owner path. Do not kill another user's process unless you own that test
account and have confirmed it is not the active customer install.

## Account Disconnect Problems

Use cloud-first logout:

```bash
ottto logout --json
```

If the backend is unavailable or rejects a stale binding, the CLI should keep
local credentials and point to the explicit emergency path:

```bash
ottto logout --local-only --json
```

Use local-only cleanup only after the user accepts that cloud disconnect did not
complete.

Cloud logout also releases this Mac's server registration when the response
reports `device_released: true`. Local-only cleanup never does: the Mac stays
registered to the old Ottto account until that account removes it on its Apps
page (Disconnect), and only then can a different account connect it. An
expired Ottto connection no longer blocks the release: when Ottto has already
ended this Mac's setup run, logout releases the registration with this Mac's
device credential and reports `device_released: true` with
`cloud_disconnected: false`.

## Local Off Switches

These switches work on one Mac. Set a variable to `1` in the environment of
`ottto-service`, or create the file (its content does not matter). `<support>` is
`~/Library/Application Support/Ottto`.

| Switch | What it stops |
| --- | --- |
| `OTTTO_CONTEXT_FOOTPRINT_HARVEST_DISABLED` or `<support>/context_footprint/disabled` | Reading what fills the context, and the scans that depend on it |
| `OTTTO_CODEX_SESSION_START_HARVEST_DISABLED` | Only the Codex session-start footprint |
| `OTTTO_MCP_HARVEST_DISABLED` or `<support>/mcp_inventory/disabled` | Starting MCP servers to list their tools |
| `<support>/codex-daily-aggregates-disabled` | Reading daily usage totals from OpenAI |
| `OTTTO_PATCH_CODEX_DISABLED` | Repair writes and the startup cleanup of Codex settings |
| `OTTTO_PATCH_CLAUDE_CODE_DISABLED` | Repair writes to Claude Code settings |

## Support Bundle

```bash
ottto diagnostics collect --json
```

Upload only with explicit approval, retention disclosure acceptance, and an
active login or support claim. Support claims are authorization material; do
not paste them into issues, chat, diagnostics summaries, or support bundle
content.
