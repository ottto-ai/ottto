# Privacy

Ottto reads your coding tools' records on your Mac and sends usage summaries to Ottto.
That can include usage from before you installed it. This page explains what is sent,
what is not, and how to stop it. The [privacy policy](https://app.ottto.net/privacy)
covers how Ottto uses, shares and keeps data. The source code in this repository shows
exactly what Ottto's background service and command-line tool send.

## Sent while a Mac is connected

No switch below covers these. To stop them, see **How to stop**.

- **Usage and cost.** Tokens, requests and response times by model, and costs your
  tools report.
- **Session details and activity.** Session ids and times, how a session started,
  counts of tool calls and changed files, and one-way codes (hashes) of folder and
  repository paths, which group sessions by project.
- **Device and installation.** The Mac's name, operating system, app versions,
  installation status, an installation id and a one-way code derived from the
  hardware id. Setup also sends your coding tools' reporting settings, which can
  include a server address.
- **Connected provider accounts.** Account ids, email addresses, organization
  names, plans and limits, to match usage to the right account.

## What you can switch off

The switches are in Ottto on the web, under **Settings, Data & privacy**. All four
are on by default. You can turn the first three off for yourself. A workspace admin
can turn any of them off for everyone.

### Names and text

Uploads session titles, folder names and the first words of a prompt. A short prompt
can appear in full. It also covers the names and paths of files your agent used, the
names of skills, custom agents, connectors, other MCP servers and their tools, and the
names and short descriptions of memory notes and scheduled tasks. MCP tool
descriptions and input formats are sent as their authors wrote them.

**When off,** Ottto stores private labels instead and hides the names it already has.
It does not delete them. Built-in names, such as standard tools, common commands and
`CLAUDE.md`, are still sent, and so are codes that group repeated prompts. The Mac's
name still shows. An upload already running when you switch it off can still contain
names. When you turn it on again, names can include earlier activity.

### Context scan

Measures what fills your context, such as instructions, skills and MCP tools, and
reads the settings, memory folders and scheduled tasks of your coding apps. To do
this, Ottto starts your enabled local MCP servers to list their tools. It never calls
a tool. It also runs Claude Code's context command, which can run the startup scripts
of a project you trust.

**When off,** Ottto stores no new data on what fills your context, your memory files or
your scheduled tasks.

### Account reads from Anthropic and OpenAI

Checks your plan, limits and usage with your own sign-in. The Mac asks Anthropic and
OpenAI directly and sends Ottto the results. Your sign-in goes only to the company that
issued it, never to Ottto. This switch also keeps your saved accounts signed in.

**When off,** Ottto asks them nothing about your account. Limits can be missing, and
saved accounts are not kept signed in. Limits your coding apps save on the Mac can
still be sent.

### AI features

Lets Ottto's servers use AI on workspace data. For example, they send the names and
descriptions of MCP tools to Anthropic or OpenAI to count their tokens. The privacy
policy lists the data and the companies.

**When off,** Ottto runs no AI model on the workspace's data.

## Never uploaded

- Session transcripts
- Source code, file contents and diffs, apart from what is listed above
- Model responses, and the output of tools and commands in your sessions
- Prompt text beyond the first words covered by Names and text
- Credentials and other secrets, such as API keys, sign-in tokens, passwords and
  browser cookies

Names, short text and tool descriptions are sent as written. They can contain anything
a person or a tool's author put there.

## How to stop

- **Pause an app** to stop automatic collection for that app on this Mac. A request
  already on its way can finish. After you resume, uploads can include the paused days.
- **Log out** to stop collecting your sessions on this Mac.
- **Disconnect this Mac** in Ottto on the web to stop its uploads. Ottto can still
  read your tools' records on the Mac until you log out or uninstall.
- **Collect usage from Macs in this workspace** is an admin's switch. When off, Macs
  stop sending session usage. They stay connected and still send their status and
  account limits.
- **Uninstall** (`ottto uninstall --confirm`) stops Ottto and deletes its data folder.
  That includes the folders of accounts you added in Ottto, with any session
  transcripts in them. App preferences and changes to your tools' settings can remain.

Logging out or disconnecting this Mac keeps counts that were not sent yet on the Mac.
A new upload of them starts only if the same account connects this Mac again. An upload
already approved can still go out.

Stopping does not delete what was already uploaded. The privacy policy says how long
Ottto keeps it. To delete your account and its data, use **Danger zone** in Ottto's
settings.

## What stays on your Mac

Ottto keeps its own records on the Mac, such as session titles, folder paths, unsent
counts and upload receipts. Pausing, logging out and switching accounts keep them. You
can save a backup of the sync records when you uninstall. It contains titles, prompts
and folder paths, so keep it private.

Collecting usage never changes your transcripts. Setup can change Claude Code's
reporting and status-line settings, and removes old Ottto settings from Codex.

The Mac app itself contacts Ottto for icons, app updates and, when you open a setup
link, the workspace's name. If you installed Ottto with Homebrew, a manual update
check runs Homebrew.

Claude Code can send its activity records to Ottto on this Mac. Ottto uses them for
the usage summaries above and does not forward them.

## Diagnostics

A support file stays on the Mac unless you choose to send it. Status reports can
include short, filtered error messages. Uploads require explicit
approval, retention disclosure acceptance, and either an active login or a
support claim. Redaction covers local paths, secret tokens, account identifiers,
machine identifiers, raw prompts, and command output before display or upload.

## Report a problem

If you think Ottto uploaded something it should not have, email hello@ottto.net. We
treat it as a security issue.
