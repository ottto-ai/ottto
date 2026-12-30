# Cloud Connectors

Connect Amazon Bedrock or Google Vertex AI at <https://app.ottto.net/connections>.
The web flow creates a read-only, keyless connection and tests it before
saving. On a paired Mac, you can also use the Ottto app and CLI for sources
where command-line connect is enabled for your workspace.

## Connect Bedrock from the CLI

Use the release Ottto app, AWS CLI v2 with `configure export-credentials`, and
an Ottto workspace where command-line connect is enabled. You need to be a
current workspace admin with a verified email address, and Touch ID or a passkey
to approve the connection.

```bash
ottto cloud connect --source bedrock
ottto cloud connect --source bedrock --profile billing --json --watch
```

The first time, Ottto asks you to confirm this Mac. The Ottto app opens a window
that says a coding agent on this Mac wants to connect AWS. **Continue** opens your
browser to sign in and compare a code, and you type a second code into the app.
The command waits and then carries on. It ends if nobody answers within five
minutes. Choose **I didn't ask for this** if you did not start it. Coding agents
then can't ask again until you choose **Turn on** under **Connections** in the
Ottto app. Before the window opens, the CLI checks your workspace, your admin role
and your AWS sign-in.

The CLI uses your AWS sign-in to create one CloudFormation stack with a read-only
role in `us-east-1`. AWS billing permissions cover more than Bedrock. Ottto
reads Bedrock costs and Bedrock CloudWatch usage numbers in that account, as the
browser setup does; add `--billing-only` to read costs alone. AWS cannot limit
CloudWatch read permission to Bedrock: the role can read every CloudWatch metric
in the account, in every region. If the account is a CloudWatch cross-account
monitoring account, that includes metrics its linked source accounts share with
it. Ottto reads only the `AWS/Bedrock` metrics. Use `--reconnect` to replace a
connected AWS account.

Approve saving the connection with Touch ID in the Ottto app or a passkey in
your browser. Ottto checks access before saving, then emails workspace admins
when a connection is saved from the Mac. If you leave or the wait times out,
run the printed resume command with the same AWS account. It repeats the
request that started the attempt and names that attempt, so Ottto picks it
up, or reports it saved or ended, instead of creating another stack. Include
`--restart` only when you want to replace an open attempt.

`--json` prints the final result. Add `--watch` for NDJSON progress and a final
event. The final result includes the attempt ID, a next action, resume
arguments and a status command for the attempt. A delete command for a stack
appears only after `ottto cloud cancel` (or a restart) has ended its attempt
without saving. When an attempt reads as cancelled or expired, the CLI prints
that cancel command first, because a save may still be finishing. The cancel
command that `ottto cloud connect` prints carries its `--profile`, so the
delete command the cancel prints does too. `ottto cloud status --attempt` takes
no profile; add `--profile NAME` to its cancel command yourself if the stack's
account needs one. A restart that ended an earlier setup reports that setup's
stack as `predecessor_cleanup`, and also as `cleanup` when the new attempt has
no cleanup of its own. Its delete command names your profile only when the
earlier stack is in the same AWS account; otherwise the result names the
account whose credentials it needs. If a resume cannot read its setup, it
prints the same resume command again with the reason; if Ottto no longer has
that setup, it prints no resume command. `--restart` is not a targeted fix for
either: it ends whatever setup is current for this workspace on
this Mac, so check `ottto cloud status --source bedrock` first. If
command-line setup is unavailable, follow the URL, which opens the Ottto
website this Mac is connected to, to complete it in the browser.

If the CLI cannot reach the Ottto service on this Mac, the result's code is
`daemon_unavailable` and its `reason` names what failed, for example
`connect: connection refused (ECONNREFUSED)` or `read: timed out (deadline
passed)`. When the service took the request but did not answer, the next
action is `run_again` rather than `open_app`.
On macOS an unsafe short socket path reports `unsafe_socket_path`. The
command refuses to send the request and marks the error non-retryable.

## Connect Vertex AI from the CLI

Use a paired Mac with the current Ottto app, Touch ID and command-line
connect enabled for your workspace. Sign in with `gcloud` and ensure `jq` is available.
Run `ottto cloud connect --source vertex` to discover a billing export. If
the tools are unavailable or your network requires proxy or CA environment
variables, use the web setup. The CLI runs its bundled setup script without
inheriting your shell environment. If discovery asks you to choose a table or
reports an incomplete search, run the command again with `--table P.D.T`.
The `choices` array can be empty when the search stops early.

The CLI sends Ottto the export table, billing project ID and number, location,
view, pool and provider IDs, script version, requested and granted monitoring
project IDs, and device and approval signatures, but never your gcloud account
email, Google token or gcloud configuration.

### Instructions for agents

For Google Vertex AI, first run `ottto cloud status --source vertex --json`.
Unless `agent_connect.enabled` is `true`, send the person directly to
<https://app.ottto.net/connections> and stop.

Before running `ottto cloud connect --source vertex`, tell the person what
Ottto will create in their Google Cloud project and ask them to confirm.
It creates one identity link with no keys, one read-only view over AI billing
rows, read grants on that view, and permission to run queries in the billing
project. Each requested `--metrics-project P` adds read access to Cloud
Monitoring numbers in that project. Google grants access to all time series
there. Ottto reads Vertex AI usage.

Wait for confirmation, then run `ottto cloud connect --source vertex --json --watch`.
Add `--table P.D.T` to select an export. If the command returns `choices`, ask
which table to use. The person approves saving with Touch ID in the Ottto app.

When an unsaved setup ends, use the printed cancel command to check whether
cleanup is available. Before running `ottto cloud cancel --attempt ID --undo --json`,
explain that it removes the setup's identity link, view, read grants, query
permission and any requested monitoring grants. Ask for separate confirmation
and wait for it. Never run undo automatically.

The CLI checks the export before making changes. It creates access before
the Touch ID prompt. If setup stops after changes begin, Google access may
already exist. To abandon the attempt, run the printed cancel command
(`cleanup.settle_argv` in JSON). Cancelling leaves the Google resources in place.
Only use the undo command printed by a settled cancel reply. It repeats
the check before removing anything. A restart may print a separate cancel
command for the previous attempt. If undo cannot verify ownership, follow the
manual removal instructions in `reason` only after verifying the resources.
If a network error interrupted undo, you can try undo again.

Set `--timeout` to at least 600 seconds for setup. A resume that only waits
for approval or saving can use a shorter timeout. To replace an existing
connection, use `--reconnect`. After setup runs, compare `monitoring.requested`
with `monitoring.granted` in the JSON result to see which grants the script
made. A later status read does not repeat the script result. If the saved
reply includes `older_access_instructions`, follow those instructions to
remove the older access while keeping the new provider.

## Read status or cancel setup

```bash
ottto cloud status --json
ottto cloud status --source bedrock --json
ottto cloud status --source vertex --json
ottto cloud status --attempt <id> --json
ottto cloud cancel --attempt <id> --json
```

If an attempt lookup or cancel fails before the service identifies the source,
the JSON result has `"source": null`. With `--undo` it is `vertex` unless the
service names another source.

Status is read-only. Cancel ends the selected setup from this Mac, or confirms
that it already ended or saved. Any AWS stack remains in your account. When
Ottto confirms the setup ended without saving and knows the stack ARN, the CLI
prints a separate command you can run to delete the stack. Use the full ARN in
that command.

## Retired commands

The earlier `ottto cloud materials`, `plan`, `register`, `test`, and `sync`
commands have been removed. Use `ottto cloud connect` or complete
setup in the web app.
