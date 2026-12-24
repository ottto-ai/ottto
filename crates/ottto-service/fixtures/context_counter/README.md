# Shared context counter cases

Each `cases/*.json` describes one stream of reader inputs. Require both
`format: 1` (case syntax) and `counting_version: 1`. Cases and by-row bodies
keep `counting_version` 1, while a by-column body carries the rule number
of its typed days, currently 2. Reject missing or unknown versions. `about`
explains the example. Start with an empty window, apply `events` in order,
drain the counter and compare the resulting JSON values with `expect.units`.
Object field order is immaterial. Array order matters.

## Events

Each event is a one-field object such as `{"reply": [1797501600000, null]}`,
or a bare string for an event without arguments. A key is
`[part, tool, command, file_type]`, all strings except that the last three
may be null. The reader supplies lengths. A `?` allows JSON null.

| Field or string | Value | Effect |
| --- | --- | --- |
| `note_time` | `ms?` | Remember the greatest timestamp seen without starting a request. |
| `limit_day` | `day` | Cap request days at the highest limit supplied so far. Days never move backwards. |
| `reply` | `[ms?, model?]` | Start a request. Use the given time or the latest seen, defaulting to zero. A null model keeps the previous string, initially null. |
| `"suspect_request"` | — | Mark a possible repeat on the current day. The request still counts. |
| `measured` | `[input?, output?, thinking?]` | Take the first non-null input and the maximum reported output and thinking for the current request. |
| `entered` | `[key, length]` | Queue an incoming item for the next request. |
| `entered_weighted` | `[key, length, weight]` | Like `entered`, but split shared growth by `weight` instead of `length`. The item keeps `length`. |
| `reply_item` | `[key, length]` | Queue model output for the next request. |
| `tool_result` | `[shares, status, hidden?, whole, images]` | Queue an array of `[key, length]` pairs. Only the first carries the call, status (`ok`, `failed`, `unknown`), hidden tokens and images. Non-null hidden marks a cut. Boolean whole says each inner output was found intact. |
| `tool_list` | array of `[name, size]` | Update tool definitions. Sum duplicate names within the list. |
| `compacted` | `[input?, ms?]` | A supplied input measures the window once more: it takes the next number in the window and counts reads, but adds no request to the day. Record the time, count the compaction for a nonempty window and close it. Keep the clock, day, limit and model for the next window. |
| `"close"` | — | If a request exists, settle its missing measurement, pending calls, tools, uncapped lengths and reads. |

Drain collects credited counts including reads. It never implies `"close"`.
Use explicit close before the final drain to settle pending work in an open
window. The Rust runner also checks saving, idling then saving, or draining
after each event. Reapply the highest limit after each restore because the
reader supplies it on every read and the window does not save it.

## Comparing units

Merge deltas by UTC day and emit days in ascending order as `YYYY-MM-DD`.
Include all nine named counters, even zeros. Sort `tools` by name and emit
`[name, latest_size, windows_first_listing_it_that_day]`. Merge rows by
`(window_start_ms, part, tool, command, file_type, model)` and sort by that
tuple, ascending with null before strings and strings in UTF-8 byte order.
The window start is the first request time, at least 1 ms. Omit rows whose
eleven count cells are all zero. Emit each remaining row in this order.

```text
[part, tool, command, file_type, model, calls, tokens, length, token_reads,
 failed_calls, cut_calls, hidden_tokens, unknown_calls, first_call_request,
 window_start_ms, exact_tokens, images]
```

Omit the final cell when images is zero. Keep the earliest positive first
call request (one-based in the window), or zero if none carried the call.

## Arithmetic

Use lossless integers. Unix milliseconds are signed 64-bit and UTC days since
1970-01-01 are signed 32-bit. Counts, lengths, sizes and token amounts are
unsigned 64-bit. Day and row sums, held lengths and counts, and weighted token
products saturate at the maximum. Growth caps and read calculations use
subtraction floored at zero. Internal request and item increments use plain
addition.

For each proportional split, sum weights per key (an item's length unless it
carries its own weight; reply items always use length) and use window key
insertion order. Compute the weight sum and each `total * weight` in unsigned 128-bit
arithmetic. Divide by the sum, rounding down. Give one extra token per key
in descending remainder order, breaking ties by earlier weight position.
If all weights are zero, use the first key in the first populated group
(previous reply before incoming when combined). With no key, reserved reply
tokens go to `reply_text` and other growth goes to `unplaced_tokens`.

## Start part names

`start_part_names.json` lists `[kinds, raw name, sent name]`. For a start
part of any of the kinds, the sender gives the third value as the name; null
means the part goes without a name. The receiver must take every sent name
for each of its kinds and store it unchanged. A name the receiver refuses
costs the whole unit, so add a case here before a new kind of name is sent.
For `instructions` the name is the file's path inside its repository; only
Claude Code sends it.

The receiver's repository keeps a copy of this file, byte for byte. A test on
each side holds its copy to the same SHA-256 (`START_PART_NAMES_SHA256` here),
so an edit on one side fails that side's test until the digest is changed, and
a digest that differs between the two repositories is the drift to look for.
Change the file, the digest and the receiver's copy together.
