# Claude MCP notices

In `snapshots[].session_start`, `start_mcp_servers_method` is
`mcp_servers_v2` when the sent `start_mcp_servers[]` list includes any of
the additions below. Other lists keep `mcp_servers_v1`. Receivers must
support both methods before rollout. New fields are optional and omitted
when unknown. Tool and instruction metrics keep their existing definitions.
A notice alone can produce a row.

| Row field | JSON type | Meaning |
| --- | --- | --- |
| `server` | string, up to 128 characters | Existing label, with the spelling in the connection notice. A tool segment matching after ASCII case and separator folding joins the same row. |
| `state` | string | `needs_auth`, `pending` or `failed` at the end of the opening, before the first response. Opening tools resolve the state. A later sign-in contributes to `late_count` and leaves opening state intact. |
| `notice_count` | positive unsigned 64-bit integer | Deltas listing the server for authentication or connection across the **whole session**, including after response one. A failure alone contributes no notice. |
| `notice_chars` | unsigned 64-bit integer | Server share of authentication and connecting text in the **opening only**, summed across opening deltas. Split each block evenly in UTF-16 code units, assigning leftover units in list order. Count once when attributing existing start text. |
| `notice_chars_estimated` | boolean | Present and true if any share uses the Claude Code 2.1.347 template. A matching rendered block in the first request replaces a single listing's estimate. |
| `plugin` | string | Middle component of `plugin:<plugin>:<server>`. |
| `origin` | string | `claude_ai_synced` for a locally synced plugin, otherwise `installed` for an entry in the installation registry. Local presence establishes no account ownership. |

Groups `unnamed` and `other` sum counts and sizes and propagate the estimate
flag. They omit state, plugin and origin. With Readable labels off the daemon
omits the method, list and individual skill rows. Category totals remain.

Claude footprints with `counter_source` of `claude_code_context_v1` or
`claude_code_context_add_dir_v1` also carry optional `skills[].origin` with
the same values for `<plugin>:<skill>` names. The existing `source` is unchanged.

Counts reflect the last delivered snapshot. A session resumed from a legacy
checkpoint counts only subsequent listings. The daemon never rereads history
for notices or resends a snapshot solely because its roster changed.
