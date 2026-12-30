# Changelog

Release notes are available in Ottto.app's update window. Starting with 0.1.267,
each stable release also publishes its notes on the
[GitHub Releases page](https://github.com/ottto-ai/ottto/releases).

This repository's history begins with the source of Ottto 0.1.262, unchanged.
Earlier development history is not published here. Release version numbering
continues across this boundary. Releases up to 0.1.262 can still be verified:
see "Releases before 0.1.262" in docs/release-verification.md.

## Unreleased

- Connecting AWS from a coding agent no longer needs a setting turned on first. On a Mac that is not confirmed yet, the Ottto app asks you to confirm it once in your browser, and the agent's command then carries on. You still approve every connection.
- Redaction of error text covers paths on other disks (`/Volumes/`) and paths with spaces. It can also hide the words after such a path on the same line. In uploaded status reports, a message with a path on another disk is replaced as a whole.
- Codex: a message from another thread that opens a session counts as an agent's message, and the session's start is divided into its parts. Tokens and costs stay the same.
- Codex: every command and connector call that ran inside one result counts as a call of its own, also when it ended after the result came back. Tokens and costs stay the same.
- With Readable labels on, tool calls to a connector added through claude.ai now go by the connector's name in session-day counts and in the daily context totals when the Claude app wrote that name in the session.
- The date an account started on this Mac now also comes from the account's settings. Ottto goes by the later of that date and the one saved on this Mac, also when the saved one is missing or cannot be read.
- Session-day counts that wait to be sent now stay on the Mac after you log out or Ottto ends the connection. Counts from the last 14 days can be sent once the same account connects this Mac again.
- A Codex sign-in that you stop now stays stopped, also when its account check finishes afterwards.
- Pausing Codex now also stops its automatic limit reads. Refresh limits still reads while Codex is paused.
- While Claude Code is paused, Ottto no longer renews its accounts' sign-ins in the background. An account whose sign-in expires during the pause can need a new sign-in.
- Claude Desktop workspace folders with more than 500 session files are now read in full, so a newer session is no longer missed when Ottto picks the current workspace.
- With several Claude Desktop workspaces on one account, a session of another workspace is no longer reported under the current one.
- The first requests of a Claude Desktop session use the account in the Desktop record when they have no account of their own and a later request names another account.
- Plans of Pi's later models are no longer missed because Pi lists many models without a plan first.
- When the settings check at the start of an upload pass fails, session-start sizes, session-day counts and the MCP inventory now wait for the next pass instead of using the last saved Readable labels setting.
- Usage uploads now switch from compressed to uncompressed only when the server
  says it cannot read the compressed data. A general bad-request answer no longer
  does this: the usage stays pending and a later pass sends it again.
- Pausing Codex now stops daily comparisons and their uploads
  for all Codex logins on this Mac. Data, permissions and exclusions stay.
  Requests already sent and commands already running can finish. After Resume,
  Codex can supply daily totals from the pause (up to 120 days).
  Earlier versions can still collect them while paused.
- Pausing an app now also stops its context, footprint, MCP inventory and status uploads that are already running, before their next request. After Resume, the next pass sends what is due then.
- Session-day counts identify listed browser and computer-use providers even with readable labels off.
- Codex now splits shared context growth by token count where available. Measured totals stay the same.
- Claude Code now uses estimated token weights for ToolSearch results and images (in tool results, pasted, or in queued prompts) when dividing shared context growth. Measured input totals and costs stay the same.
- Claude Code now divides shared context growth by an estimated token count of the visible text, made on the Mac. Measured input totals and costs stay the same.
- Pausing an app now stops an uncompressed retry if the server rejects a compressed usage upload. The batch stays pending until you resume.
- Claude Code now estimates automatic additions from recorded text when the rendering is complete, supported and within size limits. It sizes queued images individually and skips some cancelled hooks with no output. Costs and measured input totals, including unplaced growth, stay the same.
- For supported inline images and models, Claude Code and Codex now estimate
  image tokens from dimensions. In our sample, Claude Code image estimates
  averaged about 66% of the previous level. Measured token totals stay the same.
- The lines and characters of Claude Code's `MEMORY.md` are now counted as Claude Code loads the file: without its frontmatter, comment blocks and blank lines at both ends. A file where that cannot be told is counted whole, as before.
