## Summary

<!-- What changes and why. Link the issue this fixes, if any. -->

## Validation

<!-- Commands you ran and their result, for example `cargo fmt --check`,
`cargo test -p <crate>`, `jq empty` on changed JSON, or the script test for the
file you changed. See docs/development.md for the full list. -->

## Compatibility

<!-- Does this change CLI help or JSON output, exit codes, the local-control
protocol, schemas, connector manifests, or release metadata? If yes, list the
fixtures and docs you updated. Otherwise write "None". -->

## AI assistance

<!-- "None", or the tool and what it wrote. Small completions need no note. -->

## Checklist

- [ ] No secrets, tokens, cookies, raw prompts or model output, customer data,
      account or machine identifiers, or paths that include a user name in the
      code, tests, docs, or this description.
- [ ] Tests and docs are updated for any behavior or contract change.
- [ ] Rust changes: this description has a reuse line (see the note below).

<!--
Rust changes need a line that starts with "Reuse:" at the start of the line,
saying what you searched for and which existing code you reused or extended.
CI checks for it. Example (remove the indent when you use it):
  Reuse: searched ottto-core for a redaction helper; extended the existing one.
-->

<!--
No new service size, count, byte or entry limit may refuse, drop or hold data.
Only pacing, wire, safety and display bounds are allowed. For each new or
changed limit or first use in a file, name it and explain what happens at
the boundary so a reviewer can check. Use nonlimit for an incidental match.
Copy the reported path and symbol (or numeric literal) into one line per match.
Caps: crates/ottto-service/src/example.rs::PAGE_LIMIT | pacing | Resume at the next row on the next page.
With no matches, omit the line or write "Caps: none new".
-->
