//! Claude Code runtime defaults read from the settings file chain.

pub(crate) use ottto_core::bounded_file::{
    Owner as SettingsFileOwner, Refusal as SettingsFileRefusal,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Defensive size ceiling for a Claude Code settings file. Real settings files
/// are a few KiB; anything larger is not a config file we should be parsing.
const MAX_CLAUDE_SETTINGS_FILE_BYTES: usize = 1024 * 1024;

/// Smallest auto-compact window Claude Code accepts: a smaller or non-integer
/// setting is ignored as if unset, a smaller env value is raised to it.
const MIN_CLAUDE_AUTO_COMPACT_WINDOW: u64 = 100_000;

/// The receivers' bound: a larger env value is unusable, never this bound.
const MAX_CLAUDE_AUTO_COMPACT_ENV_WINDOW: u64 = 10_000_000;

/// The one `env` entry read; Claude Code applies it over every window.
const CLAUDE_AUTO_COMPACT_ENV_KEY: &str = "CLAUDE_CODE_AUTO_COMPACT_WINDOW";

/// Agent status limits both maps. The folder inventory limits only windows.
const MAX_CLAUDE_BY_MODEL_ENTRIES: usize = 16;

/// Models that still take the user file's legacy top-level `effortLevel` when
/// nothing else sets their effort, as listed by Claude Code 2.1.300. Newer models
/// ignore that key, so its stale value is never reported for them.
const CLAUDE_LEGACY_EFFORT_MODELS: &[&str] = &[
    "claude-3-5-haiku",
    "claude-3-5-sonnet",
    "claude-3-7-sonnet",
    "claude-haiku-4-5",
    "claude-sonnet-4-0",
    "claude-sonnet-4-5",
    "claude-sonnet-4-6",
    "claude-sonnet-5",
    "claude-opus-4-0",
    "claude-opus-4-1",
    "claude-opus-4-5",
    "claude-opus-4-6",
    "claude-opus-4-7",
    "claude-opus-4-8",
    "claude-opus-5",
    "claude-fable-5",
    "claude-fable-5-1",
    "claude-mythos-5",
    "claude-mythos-5-1",
];

/// Display-safe Claude Code runtime defaults resolved across the settings chain.
///
/// The Codex sibling is `CodexConfigDefaults`; the same rules apply. These are
/// configured defaults, not evidence a session actually ran with them.
/// `selector_context` carries the resolved value per field and
/// `selector_sources` carries the `claude_code.<scope>.<json key path>`
/// provenance of the file that won, so the UI can name the file each value came
/// from instead of implying one global config.
///
/// `reasoning_effort` comes from Claude Code's durable effort setting. Current
/// Claude Code saves `/effort` per model under `modelSettings.<model>.effortLevel`;
/// the user file's top-level `effortLevel` is the legacy key it no longer
/// updates. See `value_for_key` and `resolve_claude_effort` for which value
/// wins. The value is reported exactly as configured; nothing is normalized and
/// no default is invented when the key is absent. `reasoning_effort_by_model` reports every saved per-model effort
/// on its own, so a `/effort` change shows even when no model is saved.
///
/// Only the runtime view fills in Claude Code's Fast default when unset:
/// `false` with the `claude_code.default.fastMode` source.
///
/// `auto_compact_tokens` is the top-level `autoCompactWindow` and
/// `auto_compact_tokens_by_model` the per-model window `/autocompact` saves
/// under `modelSettings.<model>.autoCompactWindow`, resolved like effort (see
/// `value_for_key`). A usable `env.CLAUDE_CODE_AUTO_COMPACT_WINDOW` overrides
/// both, as in Claude Code: it is then `auto_compact_tokens` and the map is
/// empty. `auto_compact_enabled` is `autoCompactEnabled`, which
/// Claude Code's `/config` toggle saves. All three are absent when no file sets
/// them: Claude Code's own default window applies and auto-compact is on. A
/// window of `"auto"` (Claude Code's own window, saved when the user accepts
/// it) still answers for its file, so a lower file's number does not win: a
/// top-level `"auto"` leaves `auto_compact_tokens` absent, and a model whose
/// winning window is `"auto"` is left out of the map, which holds numbers only.
///
/// `idle_compaction_enabled` is `idleCompaction` and
/// `precompute_compaction_enabled` is `precomputeCompactionEnabled`. Like
/// `auto_compact_enabled`, the highest file with a boolean wins, and each is
/// absent when no file sets a boolean: Claude Code's default, on, applies.
/// `Debug` prints no model key or text value; see its impl.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct ClaudeConfigDefaults {
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    /// Canonical `modelSettings` key to its effort; see `claude_value_by_model`.
    pub reasoning_effort_by_model: BTreeMap<String, String>,
    pub approval_policy: Option<String>,
    pub fast_mode_enabled: Option<bool>,
    pub sandbox_mode: Option<String>,
    pub auto_compact_tokens: Option<u64>,
    /// Canonical `modelSettings` key to its window in tokens.
    pub auto_compact_tokens_by_model: BTreeMap<String, u64>,
    pub auto_compact_enabled: Option<bool>,
    pub idle_compaction_enabled: Option<bool>,
    pub precompute_compaction_enabled: Option<bool>,
    pub selector_context: BTreeMap<String, String>,
    pub selector_sources: BTreeMap<String, String>,
}

impl std::fmt::Debug for ClaudeConfigDefaults {
    /// Text values print as `<redacted>` and maps as their entry counts.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = |value: &Option<String>| value.as_ref().map(|_| "<redacted>");
        f.debug_struct("ClaudeConfigDefaults")
            .field("model", &text(&self.model))
            .field("reasoning_effort", &text(&self.reasoning_effort))
            .field(
                "reasoning_effort_by_model",
                &self.reasoning_effort_by_model.len(),
            )
            .field("approval_policy", &text(&self.approval_policy))
            .field("fast_mode_enabled", &self.fast_mode_enabled)
            .field("sandbox_mode", &text(&self.sandbox_mode))
            .field("auto_compact_tokens", &self.auto_compact_tokens)
            .field(
                "auto_compact_tokens_by_model",
                &self.auto_compact_tokens_by_model.len(),
            )
            .field("auto_compact_enabled", &self.auto_compact_enabled)
            .field("idle_compaction_enabled", &self.idle_compaction_enabled)
            .field(
                "precompute_compaction_enabled",
                &self.precompute_compaction_enabled,
            )
            .field("selector_context", &self.selector_context.len())
            .field("selector_sources", &self.selector_sources.len())
            .finish()
    }
}

/// `selector_sources` label for a Fast default that no settings key sets.
const CLAUDE_FAST_MODE_DEFAULT_SOURCE: &str = "claude_code.default.fastMode";

/// Result of reading the Claude Code settings chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClaudeConfigDefaultsOutcome {
    /// At least one settings file parsed cleanly.
    Configured(Box<ClaudeConfigDefaults>),
    /// No settings file in the chain could be read and parsed, so nothing is
    /// reported, not even the Fast default.
    Unreadable,
}

/// One Claude Code settings file in precedence order.
/// No `Debug`: it holds a local path.
#[derive(Clone, Copy)]
pub(crate) struct ClaudeSettingsScope<'a> {
    /// `selector_sources` prefix identifying the file, e.g. `claude_code.settings`.
    pub label: &'a str,
    pub path: &'a Path,
}

/// Raw per-key capture with the scope label that supplied it. Kept separate from
/// `ClaudeConfigDefaults` so a higher-precedence file that sets only one half of
/// a derived pair (for example `sandbox.autoAllowBashIfSandboxed` without
/// `sandbox.enabled`) still wins for the key it actually sets. No `Debug`: it
/// holds model text that is never reported.
#[derive(Clone, Default)]
struct ClaudeSettingsRaw {
    model: Option<(String, String)>,
    /// `modelSettings` key for the highest-precedence `model`, even one too
    /// unusual to display (such as `claude-opus-4-7[1m]`). Used only to look up
    /// a saved effort; never reported.
    model_key: Option<String>,
    /// One entry per readable file, lowest precedence first. Effort is resolved
    /// only after the winning `model` is known, because the per-model key it
    /// selects may come from a different file.
    effort_scopes: Vec<ClaudeModelScope<String>>,
    /// The user file's top-level `effortLevel`, which Claude Code treats as
    /// legacy; see `resolve_claude_effort`.
    legacy_effort: Option<(String, String)>,
    permission_mode: Option<(String, String)>,
    fast_mode: Option<(bool, String)>,
    fast_mode_per_session_opt_in: Option<(bool, String)>,
    sandbox_enabled: Option<(bool, String)>,
    sandbox_auto_allow_bash: Option<(bool, String)>,
    /// One entry per readable file, lowest precedence first.
    auto_compact_scopes: Vec<ClaudeModelScope<ClaudeAutoCompactWindow>>,
    /// The highest file whose `env` holds `CLAUDE_AUTO_COMPACT_ENV_KEY`: its
    /// window (`None` when the value is not usable) and its source label.
    auto_compact_env: Option<(Option<u64>, String)>,
    auto_compact_enabled: Option<(bool, String)>,
    idle_compaction_enabled: Option<(bool, String)>,
    precompute_compaction_enabled: Option<(bool, String)>,
}

/// One `autoCompactWindow` value, top-level or per model: a token count, or
/// `"auto"`, Claude Code's own window for the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaudeAutoCompactWindow {
    Tokens(u64),
    Auto,
}

impl ClaudeAutoCompactWindow {
    fn tokens(self) -> Option<u64> {
        match self {
            Self::Tokens(tokens) => Some(tokens),
            Self::Auto => None,
        }
    }
}

/// One per-model setting from one Claude Code settings file: its top-level
/// value and its `modelSettings.<key>` values. For effort the top-level key is
/// `effortLevel`, except in the user file (see `legacy_effort`). No `Debug`:
/// it holds model keys and text values.
#[derive(Clone)]
struct ClaudeModelScope<T> {
    label: String,
    top_level: Option<T>,
    /// Values by canonical `modelSettings` key.
    by_model: BTreeMap<String, T>,
}

/// Resolve display-safe Claude Code defaults from the settings chain.
///
/// `scopes` must be ordered lowest precedence first, starting with the user file
/// (`~/.claude/settings.json`); each readable file overwrites the keys it sets,
/// so the highest-precedence file wins per key.
/// Only specifically-named keys are ever read: `model`, `effortLevel`,
/// `modelSettings.<model>.effortLevel`, `permissions.defaultMode`, `fastMode`/`fastModePerSessionOptIn`,
/// `sandbox.enabled`/`sandbox.autoAllowBashIfSandboxed`, `autoCompactWindow`,
/// `modelSettings.<model>.autoCompactWindow`, `autoCompactEnabled`,
/// `env.CLAUDE_CODE_AUTO_COMPACT_WINDOW` (parsed to an integer, its text never
/// kept), `idleCompaction`, and `precomputeCompactionEnabled`. Every other
/// `env` entry, `permissions.allow`/`ask`/`deny`, `apiKeyHelper`, `statusLine`,
/// `sandbox.credentials`, and `sandbox.filesystem` are never read, so no path,
/// environment value, token, or permission rule can ride along. The process
/// environment is never consulted either, so `CLAUDE_CODE_EFFORT_LEVEL` cannot
/// leak in through this path, nor `DISABLE_AUTO_COMPACT`.
pub(crate) fn load_claude_settings_defaults(
    scopes: &[ClaudeSettingsScope<'_>],
) -> ClaudeConfigDefaultsOutcome {
    let documents: Vec<Option<Value>> = scopes
        .iter()
        .map(|scope| load_claude_settings_document(scope.path))
        .collect();
    let documents: Vec<(&str, Option<&Value>)> = scopes
        .iter()
        .zip(&documents)
        .map(|(scope, document)| (scope.label, document.as_ref()))
        .collect();
    claude_settings_defaults_from_documents(&documents, ClaudeDefaultsView::Runtime)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaudeDefaultsView {
    /// Include the Fast default and bound each per-model map for agent status.
    Runtime,
    /// Report saved settings only, with every per-model effort.
    Inventory,
}

/// `load_claude_settings_defaults` for files the caller read: `(label,
/// document)` in the same order, `None` for a missing or unreadable file.
pub(crate) fn claude_settings_defaults_from_documents(
    documents: &[(&str, Option<&Value>)],
    view: ClaudeDefaultsView,
) -> ClaudeConfigDefaultsOutcome {
    let mut raw = ClaudeSettingsRaw::default();
    let mut any_readable = false;
    for (index, (label, document)) in documents.iter().enumerate() {
        let Some(document) = document else {
            continue;
        };
        any_readable = true;
        apply_claude_settings_scope(&mut raw, label, index == 0, document);
    }
    if !any_readable {
        return ClaudeConfigDefaultsOutcome::Unreadable;
    }

    let mut defaults = ClaudeConfigDefaults::default();
    let insert = |defaults: &mut ClaudeConfigDefaults, field: &str, value: String, source: &str| {
        defaults.selector_context.insert(field.to_string(), value);
        defaults
            .selector_sources
            .insert(field.to_string(), source.to_string());
    };

    if let Some((model, source)) = raw.model.clone() {
        insert(&mut defaults, "model", model.clone(), &source);
        defaults.model = Some(model);
    }
    // Reported exactly as configured. `low`/`medium`/`high`/`xhigh` persist
    // across sessions; `max` is session-only unless the environment sets it, but
    // if the settings file says `max` then that is what the file says, and the
    // Configuration tab's contract is to show the config file. Normalizing or
    // dropping a value here would misreport the customer's own config.
    if let Some((effort, source)) = resolve_claude_effort(&raw) {
        insert(&mut defaults, "reasoning_effort", effort.clone(), &source);
        defaults.reasoning_effort = Some(effort);
    }
    let effort_limit = (view == ClaudeDefaultsView::Runtime).then_some(MAX_CLAUDE_BY_MODEL_ENTRIES);
    if let Some((by_model, source)) =
        claude_value_by_model(&raw.effort_scopes, "effortLevel", effort_limit, |effort| {
            Some(effort.clone())
        })
    {
        defaults
            .selector_sources
            .insert("reasoning_effort_by_model".to_string(), source);
        defaults.reasoning_effort_by_model = by_model;
    }
    if let Some((mode, source)) = raw.permission_mode.clone() {
        insert(&mut defaults, "approval_policy", mode.clone(), &source);
        defaults.approval_policy = Some(mode);
    }
    // `fastModePerSessionOptIn` means Fast never persists across sessions, so
    // the durable default is off regardless of a stored `fastMode` flag. This
    // mirrors how Codex's `fast_default_opt_out` overrides `[features].fast_mode`.
    let fast_mode = match (&raw.fast_mode_per_session_opt_in, &raw.fast_mode) {
        (Some((true, source)), _) => Some((false, source.as_str())),
        (_, Some((enabled, source))) => Some((*enabled, source.as_str())),
        _ if view == ClaudeDefaultsView::Runtime => Some((false, CLAUDE_FAST_MODE_DEFAULT_SOURCE)),
        _ => None,
    };
    if let Some((enabled, source)) = fast_mode {
        insert(
            &mut defaults,
            "fast_mode_enabled",
            enabled.to_string(),
            source,
        );
        defaults.fast_mode_enabled = Some(enabled);
    }
    // `autoAllowBashIfSandboxed` only means something once the sandbox is on,
    // so an unset `sandbox.enabled` stays quiet rather than guessing a mode.
    let sandbox_mode = match &raw.sandbox_enabled {
        Some((false, source)) => Some(("disabled", source.clone())),
        Some((true, source)) => match &raw.sandbox_auto_allow_bash {
            Some((false, auto_allow_source)) => {
                Some(("regular_permissions", auto_allow_source.clone()))
            }
            // Auto-allow is Claude Code's default once the sandbox is enabled.
            _ => Some(("auto_allow", source.clone())),
        },
        None => None,
    };
    if let Some((mode, source)) = sandbox_mode {
        insert(&mut defaults, "sandbox_mode", mode.to_string(), &source);
        defaults.sandbox_mode = Some(mode.to_string());
    }
    // A usable env value is every model's window, so no per-model window is
    // reported. Otherwise the highest file's top-level window applies to every
    // model without its own; a top-level `"auto"` answers too, so nothing is
    // reported and a lower file's number does not win.
    let env = raw
        .auto_compact_env
        .clone()
        .and_then(|(tokens, source)| Some((tokens?, source)));
    let env_wins = env.is_some();
    if let Some((tokens, source)) = env.or_else(|| {
        raw.auto_compact_scopes
            .iter()
            .rev()
            .find_map(|scope| scope.top_level.map(|window| (window, scope.label.as_str())))
            .and_then(|(window, label)| {
                window
                    .tokens()
                    .map(|tokens| (tokens, format!("{label}.autoCompactWindow")))
            })
    }) {
        insert(
            &mut defaults,
            "auto_compact_tokens",
            tokens.to_string(),
            &source,
        );
        defaults.auto_compact_tokens = Some(tokens);
    }
    let by_model = if env_wins {
        None
    } else {
        claude_value_by_model(
            &raw.auto_compact_scopes,
            "autoCompactWindow",
            Some(MAX_CLAUDE_BY_MODEL_ENTRIES),
            |window| window.tokens(),
        )
    };
    if let Some((by_model, source)) = by_model {
        defaults
            .selector_sources
            .insert("auto_compact_tokens_by_model".to_string(), source);
        defaults.auto_compact_tokens_by_model = by_model;
    }
    if let Some((enabled, source)) = raw.auto_compact_enabled.clone() {
        insert(
            &mut defaults,
            "auto_compact_enabled",
            enabled.to_string(),
            &source,
        );
        defaults.auto_compact_enabled = Some(enabled);
    }
    if let Some((enabled, source)) = raw.idle_compaction_enabled.clone() {
        insert(
            &mut defaults,
            "idle_compaction_enabled",
            enabled.to_string(),
            &source,
        );
        defaults.idle_compaction_enabled = Some(enabled);
    }
    if let Some((enabled, source)) = raw.precompute_compaction_enabled.clone() {
        insert(
            &mut defaults,
            "precompute_compaction_enabled",
            enabled.to_string(),
            &source,
        );
        defaults.precompute_compaction_enabled = Some(enabled);
    }

    ClaudeConfigDefaultsOutcome::Configured(Box::new(defaults))
}

/// A config folder's settings files with their labels, lowest precedence first.
pub(crate) fn claude_settings_chain(
    config_dir: &Path,
    managed: &Path,
) -> [(&'static str, PathBuf); 3] {
    [
        ("claude_code.settings", config_dir.join("settings.json")),
        (
            "claude_code.settings_local",
            config_dir.join("settings.local.json"),
        ),
        ("claude_code.managed_settings", managed.to_path_buf()),
    ]
}

/// Read one Claude Code settings file into JSON; `None` for any failure.
fn load_claude_settings_document(path: &Path) -> Option<Value> {
    match read_claude_settings_document(path) {
        ClaudeSettingsDocument::Parsed(document) => Some(document),
        ClaudeSettingsDocument::Missing
        | ClaudeSettingsDocument::Failed
        | ClaudeSettingsDocument::Malformed => None,
    }
}

/// One Claude Code settings file: absent, present but not readable (not a
/// regular file, oversized, or an I/O error), read but not valid JSON (empty,
/// not UTF-8 or malformed), or parsed. No `Debug` because the
/// parsed document holds every setting, `env` included.
pub(crate) enum ClaudeSettingsDocument {
    Missing,
    Failed,
    Malformed,
    Parsed(Value),
}

/// Parse one of the user's own bounded settings files (see
/// [`read_bounded_settings_file`]).
pub(crate) fn read_claude_settings_document(path: &Path) -> ClaudeSettingsDocument {
    match read_bounded_settings_file(path, SettingsFileOwner::User) {
        Ok(bytes) => parse_claude_settings_bytes(&bytes),
        Err(None) => ClaudeSettingsDocument::Missing,
        Err(Some(_)) => ClaudeSettingsDocument::Failed,
    }
}

/// `Parsed`, or `Malformed` for bytes that are not a JSON document.
pub(crate) fn parse_claude_settings_bytes(bytes: &[u8]) -> ClaudeSettingsDocument {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(document) => ClaudeSettingsDocument::Parsed(document),
        Err(_) => ClaudeSettingsDocument::Malformed,
    }
}

/// The bytes of a settings-sized regular file, read into one buffer on the
/// workers of the path's `owner`. `Err(None)` when absent; otherwise `Err`
/// carries why it was refused.
pub(crate) fn read_bounded_settings_file(
    path: &Path,
    owner: SettingsFileOwner,
) -> Result<Vec<u8>, Option<SettingsFileRefusal>> {
    ottto_core::bounded_file::read(path, MAX_CLAUDE_SETTINGS_FILE_BYTES, owner).map_err(|refusal| {
        match refusal {
            SettingsFileRefusal::Missing => None,
            refusal => Some(refusal),
        }
    })
}

fn apply_claude_settings_scope(
    raw: &mut ClaudeSettingsRaw,
    label: &str,
    user_file: bool,
    document: &Value,
) {
    // The winning `model` both names the model and selects its effort, so a
    // model too unusual to display clears a lower file's model rather than
    // pairing it with this model's effort.
    if let Some(model) = document
        .get("model")
        .and_then(Value::as_str)
        .filter(|model| !model.trim().is_empty())
    {
        raw.model =
            display_safe_config_scalar(model).map(|model| (model, format!("{label}.model")));
        raw.model_key = Some(claude_model_settings_key(model));
    }
    let mut top_level = document
        .get("effortLevel")
        .and_then(Value::as_str)
        .and_then(display_safe_config_scalar);
    if user_file {
        raw.legacy_effort = top_level
            .take()
            .map(|level| (level, format!("{label}.effortLevel")));
    }
    raw.effort_scopes.push(ClaudeModelScope {
        label: label.to_string(),
        top_level,
        by_model: claude_model_settings_values(document, "effortLevel", |value| {
            value.as_str().and_then(display_safe_config_scalar)
        }),
    });
    if let Some(mode) = document
        .get("permissions")
        .and_then(|permissions| permissions.get("defaultMode"))
        .and_then(Value::as_str)
        .and_then(claude_permission_mode_default)
    {
        raw.permission_mode = Some((mode, format!("{label}.permissions.defaultMode")));
    }
    if let Some(fast_mode) = document.get("fastMode").and_then(Value::as_bool) {
        raw.fast_mode = Some((fast_mode, format!("{label}.fastMode")));
    }
    if let Some(opt_in) = document
        .get("fastModePerSessionOptIn")
        .and_then(Value::as_bool)
    {
        raw.fast_mode_per_session_opt_in =
            Some((opt_in, format!("{label}.fastModePerSessionOptIn")));
    }
    apply_claude_auto_compact_scope(raw, label, document);
    if let Some(sandbox) = document.get("sandbox") {
        if let Some(enabled) = sandbox.get("enabled").and_then(Value::as_bool) {
            raw.sandbox_enabled = Some((enabled, format!("{label}.sandbox.enabled")));
        }
        if let Some(auto_allow) = sandbox
            .get("autoAllowBashIfSandboxed")
            .and_then(Value::as_bool)
        {
            raw.sandbox_auto_allow_bash = Some((
                auto_allow,
                format!("{label}.sandbox.autoAllowBashIfSandboxed"),
            ));
        }
    }
}

/// `modelSettings.<key>.<field>` values that `parse` accepts, by canonical
/// display-safe model key. Like Claude Code, a key already in canonical form
/// beats an alias spelling of the same model.
fn claude_model_settings_values<T>(
    document: &Value,
    field: &str,
    parse: impl Fn(&Value) -> Option<T>,
) -> BTreeMap<String, T> {
    let mut by_model = BTreeMap::new();
    let Some(model_settings) = document.get("modelSettings").and_then(Value::as_object) else {
        return by_model;
    };
    for (key, settings) in model_settings {
        let Some(canonical) = display_safe_config_scalar(&claude_model_settings_key(key)) else {
            continue;
        };
        let Some(value) = settings.get(field).and_then(&parse) else {
            continue;
        };
        if *key == canonical || !by_model.contains_key(&canonical) {
            by_model.insert(canonical, value);
        }
    }
    by_model
}

/// Auto-compact and compaction keys from one settings file. Like Claude Code,
/// an invalid window counts as unset, and so does a non-boolean switch. Claude
/// Code merges `env` per entry, so the highest file holding
/// `CLAUDE_AUTO_COMPACT_ENV_KEY` decides it, even with a value it ignores.
fn apply_claude_auto_compact_scope(raw: &mut ClaudeSettingsRaw, label: &str, document: &Value) {
    if let Some(value) = document
        .get("env")
        .and_then(|env| env.get(CLAUDE_AUTO_COMPACT_ENV_KEY))
    {
        let source = format!("{label}.env.{CLAUDE_AUTO_COMPACT_ENV_KEY}");
        raw.auto_compact_env = Some((claude_env_auto_compact_window(value), source));
    }
    raw.auto_compact_scopes.push(ClaudeModelScope {
        label: label.to_string(),
        top_level: document
            .get("autoCompactWindow")
            .and_then(claude_auto_compact_window),
        by_model: claude_model_settings_values(
            document,
            "autoCompactWindow",
            claude_auto_compact_window,
        ),
    });
    if let Some(enabled) = document.get("autoCompactEnabled").and_then(Value::as_bool) {
        raw.auto_compact_enabled = Some((enabled, format!("{label}.autoCompactEnabled")));
    }
    if let Some(enabled) = document.get("idleCompaction").and_then(Value::as_bool) {
        raw.idle_compaction_enabled = Some((enabled, format!("{label}.idleCompaction")));
    }
    if let Some(enabled) = document
        .get("precomputeCompactionEnabled")
        .and_then(Value::as_bool)
    {
        raw.precompute_compaction_enabled =
            Some((enabled, format!("{label}.precomputeCompactionEnabled")));
    }
}

/// A window Claude Code accepts: `"auto"`, or an integer of at least
/// `MIN_CLAUDE_AUTO_COMPACT_WINDOW` tokens.
fn claude_auto_compact_window(value: &Value) -> Option<ClaudeAutoCompactWindow> {
    if value.as_str() == Some("auto") {
        return Some(ClaudeAutoCompactWindow::Auto);
    }
    value
        .as_u64()
        .filter(|tokens| *tokens >= MIN_CLAUDE_AUTO_COMPACT_WINDOW)
        .map(ClaudeAutoCompactWindow::Tokens)
}

/// The env window: digits with an optional `k` or `M` suffix. A JSON number
/// is not usable: Claude Code documents `env` values as strings (unlike
/// `claude_visible_env`, which reads numbers as text for its auth keys).
fn claude_env_auto_compact_window(value: &Value) -> Option<u64> {
    let text = value.as_str()?.trim();
    let (digits, scale) = if let Some(digits) = text.strip_suffix('k') {
        (digits, 1_000)
    } else if let Some(digits) = text.strip_suffix('M') {
        (digits, 1_000_000)
    } else {
        (text, 1)
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let tokens = digits.parse::<u64>().ok()?.checked_mul(scale)?;
    (1..=MAX_CLAUDE_AUTO_COMPACT_ENV_WINDOW)
        .contains(&tokens)
        .then_some(tokens.max(MIN_CLAUDE_AUTO_COMPACT_WINDOW))
}

/// The value Claude Code applies to the model with canonical `modelSettings`
/// key `key`, as Claude Code 2.1.300 resolves effort: the highest file that
/// answers wins, with its entry for `key`, or else its top-level value. The user
/// file's top-level effort is legacy and never answers here. Returns the value,
/// the file's label, and whether the value is the file's per-model entry.
fn value_for_key<'a, T>(
    scopes: &'a [ClaudeModelScope<T>],
    key: &str,
) -> Option<(&'a T, &'a str, bool)> {
    scopes
        .iter()
        .rev()
        .find_map(|scope| match scope.by_model.get(key) {
            Some(value) => Some((value, scope.label.as_str(), true)),
            None => scope
                .top_level
                .as_ref()
                .map(|value| (value, scope.label.as_str(), false)),
        })
}

/// Pick the configured effort and the key that supplied it.
///
/// - With a saved `model`, `value_for_key` for it. If no file answers, the
///   user file's legacy top-level `effortLevel`, but only for the older models
///   Claude Code still applies it to.
/// - Without one, the effort depends on which model Claude Code starts with,
///   which the settings do not say. It is reported only when a top-level
///   `effortLevel` sets every model, that is, when its file is higher than
///   every `modelSettings` entry. Each entry is still reported on its own in
///   `reasoning_effort_by_model`.
fn resolve_claude_effort(raw: &ClaudeSettingsRaw) -> Option<(String, String)> {
    let Some(key) = raw.model_key.as_deref() else {
        for scope in raw.effort_scopes.iter().rev() {
            if !scope.by_model.is_empty() {
                return None;
            }
            if let Some(effort) = &scope.top_level {
                return Some((effort.clone(), format!("{}.effortLevel", scope.label)));
            }
        }
        return None;
    };
    match value_for_key(&raw.effort_scopes, key) {
        Some((effort, label, true)) => Some((
            effort.to_string(),
            format!("{label}.modelSettings.{key}.effortLevel"),
        )),
        Some((effort, label, false)) => Some((effort.to_string(), format!("{label}.effortLevel"))),
        None => raw
            .legacy_effort
            .clone()
            .filter(|_| CLAUDE_LEGACY_EFFORT_MODELS.contains(&key)),
    }
}

/// `value_for_key` for every model with a `modelSettings` entry in any file,
/// mapped through `report` (`None` leaves the model out), plus a source naming
/// each file and field (`modelSettings` or `top_level_field`) that supplied a
/// reported value, lowest precedence first. Keys are canonical `modelSettings`
/// keys, already display-safe. When limited, keep the first keys in sort
/// order. A model `report` leaves out does not use up a slot.
fn claude_value_by_model<T, V>(
    scopes: &[ClaudeModelScope<T>],
    top_level_field: &str,
    limit: Option<usize>,
    report: impl Fn(&T) -> Option<V>,
) -> Option<(BTreeMap<String, V>, String)> {
    let keys: BTreeSet<&str> = scopes
        .iter()
        .flat_map(|scope| scope.by_model.keys().map(String::as_str))
        .collect();
    let mut by_model = BTreeMap::new();
    let mut supplied = BTreeSet::new();
    for key in keys {
        if Some(by_model.len()) == limit {
            break;
        }
        let Some((value, label, per_model)) = value_for_key(scopes, key) else {
            continue;
        };
        if let Some(reported) = report(value) {
            by_model.insert(key.to_string(), reported);
            supplied.insert((label, per_model));
        }
    }
    if by_model.is_empty() {
        return None;
    }
    let mut sources = Vec::new();
    for scope in scopes {
        for (per_model, field) in [(true, "modelSettings"), (false, top_level_field)] {
            if supplied.contains(&(scope.label.as_str(), per_model)) {
                sources.push(format!("{}.{field}", scope.label));
            }
        }
    }
    Some((by_model, sources.join(",")))
}

/// The `modelSettings` key Claude Code uses for a model id.
///
/// Mirrors Claude Code's canonical key: lowercase, without a `[1m]` context
/// suffix, provider path or `<region>.anthropic.` prefix, release date, version,
/// `-latest`, or `-fast` suffix. So `us.anthropic.claude-opus-4-1-20250805-v1:0`
/// and `claude-opus-4-1[1m]` both select `claude-opus-4-1`. Aliases such as
/// `opus` are left as written: what they resolve to depends on the Claude Code
/// version and plan, so they only match a key saved under the alias itself.
fn claude_model_settings_key(model: &str) -> String {
    let lowered = model.trim().to_ascii_lowercase();
    let mut key = lowered.as_str();
    for suffix in ["[1m]", "[2m]"] {
        if let Some(head) = key.strip_suffix(suffix) {
            key = head;
        }
    }
    key = key.rsplit('/').next().unwrap_or_default();
    if let Some(index) = key.find("anthropic.claude-") {
        let region = &key[..index];
        if region.is_empty()
            || region.strip_suffix('.').is_some_and(|region| {
                !region.is_empty() && region.chars().all(|ch| ch.is_ascii_lowercase())
            })
        {
            key = &key[index + "anthropic.".len()..];
        }
    }
    let all_digits = |text: &str, min: usize, max: usize| {
        (min..=max).contains(&text.len()) && text.chars().all(|ch| ch.is_ascii_digit())
    };
    // Bedrock version, e.g. `-v1:0`.
    if let Some((head, version)) = key.rsplit_once("-v") {
        let (major, minor) = version.split_once(':').unwrap_or((version, "0"));
        if all_digits(major, 1, 3) && all_digits(minor, 1, 3) {
            key = head;
        }
    }
    // Release date, e.g. `-20250805` or Vertex `@20250805`.
    if let Some(index) = key.rfind(['-', '@']) {
        if all_digits(&key[index + 1..], 8, 8) {
            key = &key[..index];
        }
    }
    for suffix in ["-latest", "-fast"] {
        if let Some(head) = key.strip_suffix(suffix) {
            key = head;
            break;
        }
    }
    key.to_string()
}

/// Canonical display value for `permissions.defaultMode`.
///
/// `bypassPermissions` is a local safety posture, never a cost-relevant default,
/// so it is dropped rather than uploaded. Unknown values are dropped too: a
/// future mode name is not something we should forward blind.
fn claude_permission_mode_default(value: &str) -> Option<String> {
    match value.trim() {
        // `manual` is the CLI alias for the canonical `default` config value.
        "default" | "manual" => Some("default".to_string()),
        "acceptEdits" => Some("acceptEdits".to_string()),
        "plan" => Some("plan".to_string()),
        "auto" => Some("auto".to_string()),
        "dontAsk" => Some("dontAsk".to_string()),
        _ => None,
    }
}

/// Accept only short, scalar, display-safe config text.
///
/// Anything path-like, URL-like, quoted, whitespace-bearing, or long is dropped
/// instead of forwarded, so free-form settings text can never leak a path, an
/// environment value, or a credential through a config-defaults field. The
/// backend-facing `redacted_for_backend` guard is the second line of defence.
fn display_safe_config_scalar(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests;
