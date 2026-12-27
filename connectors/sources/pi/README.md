# Pi Source Package

Pi remains an official Ottto app/source with provider-aware attribution. Pi is currently accepted as a local-only source: Ottto reads local session and route metadata, but does not require Pi live telemetry to mark the source healthy.

Collectors:

- `local_sessions`: reads local Pi session JSONL files through `ottto-locald` and uploads aggregate local usage snapshots.
- `live_batches`: disabled by default. It documents the future first-party normalized live usage path, but live telemetry is not an acceptance requirement for Pi.
- `route_status`: describes local route/provider/model observations used for setup verification and billing identity evidence.
- `identity_probe`: parity stub. Pi has no equivalent vendor identity CLI today; the collector emits `not_applicable` heartbeats so the resolver can tell intentional absence from collector failure. Per-turn `gateway_provider` already lives in Pi's `message_end` events, so identity_probe pairing is unnecessary for attribution.

Pi collectors must preserve `billing_provider`, `model_provider`, `billing_channel`, `auth_mode`, `gateway_provider`, and `subscription_product` when evidence exists. Do not collapse Pi usage into Codex, Claude Code, OpenAI, or Anthropic based on provider alone.

Prompt text beyond the first words covered by Names and text, responses, command output, local paths, provider credentials, and API keys must not be uploaded by these collectors. Fresh live telemetry matching must not block Pi setup or stable release acceptance while Pi is in local-only mode.
