# Cloud Connectors

Connect Amazon Bedrock or Google Vertex AI at <https://app.ottto.net/connections>.
The web flow creates a read-only, keyless connection and tests it before
saving. Bedrock can also connect through the Ottto app and CLI on a paired Mac.

## Connect Bedrock from the CLI

Use the release Ottto app, AWS CLI v2 with `configure export-credentials`, and
an Ottto workspace where command-line connect is enabled. In the app's
Settings, choose **Set up command-line connect** once. You need to be a current
workspace admin with a verified email address.

```bash
ottto cloud connect --source bedrock
ottto cloud connect --source bedrock --profile billing --json --watch
```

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

## Read status or cancel setup

```bash
ottto cloud status --json
ottto cloud status --source bedrock --json
ottto cloud status --source vertex --json
ottto cloud status --attempt <id> --json
ottto cloud cancel --attempt <id> --json
```

Status is read-only. Cancel ends the selected setup from this Mac, or confirms
that it already ended or saved. Any AWS stack remains in your account. When
Ottto confirms the setup ended without saving and knows the stack ARN, the CLI
prints a separate command you can run to delete the stack. Use the full ARN in
that command.

## Retired commands

The earlier `ottto cloud materials`, `plan`, `register`, `test`, and `sync`
commands have been removed. Use `ottto cloud connect` for Bedrock or complete
setup in the web app.
