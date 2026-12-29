//! Ottto reads selected T3 Code settings for the Mac app's Claude account
//! rows and the Context scan. It skips provider environments and launch
//! arguments and never caches, saves or logs the settings. From this file,
//! the Context scan uploads only the idle compaction modes in effect for
//! enabled Claude providers.
//!
//! The file is `~/.t3/userdata/settings.json`, T3 Code's production default.
//! The rules mirror T3 Code 0.1.16 (`packages/contracts/src/settings.ts`):
//! the built-in `claudeAgent` provider exists without an entry, either
//! `enabled: false` turns a provider off, an empty "Auto-compact after" sets
//! nothing, and "Compact idle threads" on "Use default" falls to the app-wide
//! setting, then to its older boolean form, then to "When you return".
//!
//! A provider belongs to the account whose Claude login it uses. T3 Code
//! passes a provider's folder to Claude Code as `CLAUDE_CONFIG_DIR`, and
//! Claude Code keys its login on that exact string, so a provider matches a
//! registered account only when that string selects the account's credential
//! service. A provider with no folder inherits T3 Code's environment, so it
//! is shown on the default account as unconfirmed.

use ottto_core::ClaudeConfigDirSlot;
use ottto_protocol::{
    ClaudeAccountsStatusV1, HostAppAutoCompactSourceV1, HostAppAutoCompactV1,
    HostAppCodexAccountV1, HostAppCodexProviderV1, HostAppIdleCompactionModeV1,
    HostAppIdleCompactionSourceV1, HostAppIdleCompactionV1, HostAppMatchBasisV1, HostAppProviderV1,
    HostAppSettingsFileStateV1, HostAppSettingsV1, T3CodeSettingsV1,
};
use serde::de::Visitor;
use serde::de::{value::MapAccessDeserializer, Deserializer, IgnoredAny, MapAccess, SeqAccess};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// T3 Code's settings file under the user's home.
const SETTINGS_PATH: &str = ".t3/userdata/settings.json";
/// T3 Code's driver and built-in provider id for Claude Code.
const CLAUDE_DRIVER: &str = "claudeAgent";
const CODEX_DRIVER: &str = "codex";
/// T3 Code's name for a Claude provider without a display name.
const DEFAULT_CLAUDE_LABEL: &str = "Claude";
/// T3 Code's provider id limit and pattern: `^[a-zA-Z][a-zA-Z0-9_-]*$`, 64.
const MAX_SLUG_CHARS: usize = 64;
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
/// The Context scan runs unattended, so it leaves a larger settings file
/// unread instead of holding it in memory. The scan's other settings files
/// have the same bound.
const SCAN_MAX_BYTES: u64 = 256 * 1024;

/// T3 Code's settings for this machine's Claude accounts, or `None` when the
/// app has no settings file. The caller decides whether reading is allowed
/// (the Claude source approved and not paused).
pub(crate) fn host_app_settings(
    status: &ClaudeAccountsStatusV1,
    home: &Path,
    codex_allowed: bool,
    last_session_at: Option<String>,
) -> Option<HostAppSettingsV1> {
    let mut entry = T3CodeSettingsV1 {
        last_session_at,
        codex_providers: Vec::new(),
        settings_file: HostAppSettingsFileStateV1::Ok,
        observed_at: None,
        background_compaction: None,
        unmatched_providers: 0,
        providers: Vec::new(),
    };
    let Some(parsed) = read_settings(&home.join(SETTINGS_PATH), codex_allowed)? else {
        entry.settings_file = HostAppSettingsFileStateV1::Unreadable;
        return Some(HostAppSettingsV1::T3Code(entry));
    };
    entry.codex_providers = parsed.codex_providers;
    entry.observed_at = parsed.observed_at;
    entry.background_compaction = parsed.background_compaction;
    let accounts = Accounts::new(status, home);
    for provider in parsed.providers {
        let Some((slot_id, match_basis, folder)) = accounts.find(&provider.home) else {
            entry.unmatched_providers = entry.unmatched_providers.saturating_add(1);
            continue;
        };
        let auto_compact_after = match provider.auto_compact {
            AutoCompact::Set(tokens) => HostAppAutoCompactV1 {
                source: HostAppAutoCompactSourceV1::App,
                tokens: Some(tokens),
            },
            AutoCompact::Invalid => HostAppAutoCompactV1 {
                source: HostAppAutoCompactSourceV1::AppInvalid,
                tokens: None,
            },
            AutoCompact::NotSet => claude_settings_window(&folder.join("settings.json")),
        };
        entry.providers.push(HostAppProviderV1 {
            slot_id: slot_id.to_owned(),
            label: provider.label,
            default_provider: provider.default_provider,
            match_basis,
            enabled: provider.enabled,
            enabled_in_projects: provider.enabled_in_projects,
            auto_compact_after,
            compact_idle_threads: provider.idle_compaction,
        });
    }
    // Providers come in id order; the stable sort keeps it per account.
    entry
        .providers
        .sort_by(|left, right| left.slot_id.cmp(&right.slot_id));
    Some(HostAppSettingsV1::T3Code(entry))
}

/// The Context scan includes providers enabled only in a project, even
/// when their Claude account is unknown. Never send a partial list. The
/// file is opened by the scan's own rules: a link, a file still in the
/// cloud, a file on a remote volume or a file over [`SCAN_MAX_BYTES`] is
/// left unread, and the list is left out.
#[cfg(unix)]
pub(crate) fn idle_compaction_modes(home: &Path) -> Option<BTreeSet<&'static str>> {
    use HostAppIdleCompactionModeV1 as Mode;

    let file = crate::context_footprint::open_regular(&home.join(SETTINGS_PATH), false).ok()??;
    let parsed = read_opened(file, false, Some(SCAN_MAX_BYTES))?;
    if !parsed.provider_list_readable {
        return None;
    }
    let mut modes = BTreeSet::new();
    for provider in parsed.providers {
        if !provider.enabled && provider.enabled_in_projects == 0 {
            continue;
        }
        modes.insert(match provider.idle_compaction.mode {
            Mode::BeforeCacheExpires => "before_cache_expires",
            Mode::Off => "off",
            Mode::OnReturn => "on_return",
            Mode::Unknown => return None,
        });
    }
    (!modes.is_empty()).then_some(modes)
}

#[cfg(not(unix))]
pub(crate) fn idle_compaction_modes(_home: &Path) -> Option<BTreeSet<&'static str>> {
    None
}

/// The file's facts.
struct Parsed {
    observed_at: Option<String>,
    background_compaction: Option<bool>,
    /// Claude providers in id order, the built-in one included.
    providers: Vec<Provider>,
    /// False when `providerInstances` is there but is not an object: the
    /// providers above are then only the defaults, not what the file says.
    provider_list_readable: bool,
    codex_providers: Vec<HostAppCodexProviderV1>,
}

/// One T3 Code Claude provider, before it is matched to an account. No
/// `Debug`: it holds local-only values.
struct Provider {
    label: String,
    default_provider: bool,
    home: Home,
    enabled: bool,
    enabled_in_projects: u16,
    auto_compact: AutoCompact,
    idle_compaction: HostAppIdleCompactionV1,
}

/// The provider's `homePath` (`ClaudeHome.ts`).
enum Home {
    /// Empty: T3 Code sets no `CLAUDE_CONFIG_DIR`.
    Unset,
    /// Trimmed, not yet expanded.
    Configured(String),
    /// Not a string.
    Invalid,
}

enum AutoCompact {
    Set(u64),
    NotSet,
    Invalid,
}

/// Open without following a link, require a regular file this user owns,
/// read it whole into a buffer that is zeroed on drop, and parse it.
/// `None`: no file. `Some(None)`: unreadable.
#[cfg(unix)]
fn read_settings(path: &Path, codex_allowed: bool) -> Option<Option<Parsed>> {
    use std::os::unix::fs::OpenOptionsExt;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => return Some(None),
    };
    Some(read_opened(file, codex_allowed, None))
}

/// The checks and the read both readers share. `limit`: a larger file is
/// left unread, before anything is allocated for it.
#[cfg(unix)]
fn read_opened(file: std::fs::File, codex_allowed: bool, limit: Option<u64>) -> Option<Parsed> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    if limit.is_some_and(|limit| metadata.len() > limit) {
        return None;
    }
    let length = usize::try_from(metadata.len()).ok()?;
    // One allocation of the stat size plus one byte: a file that grows or
    // shrinks during the read is unreadable this time, and the buffer never
    // reallocates, which would leave an unzeroed copy behind.
    let mut body = Zeroizing::new(Vec::with_capacity(length.saturating_add(1)));
    let read = file
        .take(metadata.len().saturating_add(1))
        .read_to_end(&mut body);
    if read.ok() != Some(length) {
        return None;
    }
    let observed_at = observed_at(&metadata);
    parse(&body).map(|settings| resolve(settings, observed_at, codex_allowed))
}

#[cfg(not(unix))]
fn read_settings(_path: &Path, _codex_allowed: bool) -> Option<Option<Parsed>> {
    None
}

fn observed_at(metadata: &std::fs::Metadata) -> Option<String> {
    let modified = time::OffsetDateTime::from(metadata.modified().ok()?);
    modified
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// Only the named keys are decoded. serde_json skips every other value,
/// `environment` included, in place without copying it. Anything that is not
/// a JSON object (T3 Code also accepts comments and trailing commas) is
/// unreadable. The error is dropped unread: it can quote input.
fn parse(body: &[u8]) -> Option<Settings> {
    let body = body.strip_prefix(UTF8_BOM).unwrap_or(body);
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let ObjectOr(settings) = ObjectOr::<Settings>::deserialize(&mut deserializer).ok()?;
    deserializer.end().ok()?;
    settings
}

/// The keys read from the file. Every other key is skipped unread.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Settings {
    /// `None`: no such key. `Some(ObjectOr(None))`: there, but not an object.
    #[serde(rename = "providerInstances", deserialize_with = "present")]
    provider_instances: Option<ObjectOr<BTreeMap<String, ObjectOr<Instance>>>>,
    #[serde(rename = "projectSettingsOverrides")]
    project_overrides: ObjectOr<ProjectEnabledCounts>,
    #[serde(rename = "idleCompaction")]
    idle_compaction: Scalar,
    #[serde(rename = "compactIdleThreads")]
    compact_idle_threads: Scalar,
    #[serde(rename = "backgroundCompactionEnabled")]
    background_compaction: Scalar,
}

/// One `providerInstances` entry. `environment`, `accentColor` and
/// `usageAccess` are skipped unread.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Instance {
    driver: Scalar,
    #[serde(rename = "displayName")]
    display_name: Scalar,
    enabled: Scalar,
    config: ObjectOr<ClaudeConfig>,
}

/// A provider's `config`. `launchArgs`, `binaryPath` and `customModels` are
/// skipped unread.
#[derive(Default, Deserialize)]
#[serde(default)]
struct ClaudeConfig {
    enabled: Scalar,
    #[serde(rename = "homePath")]
    home_path: Scalar,
    #[serde(rename = "autoCompactWindow")]
    auto_compact_window: Scalar,
    #[serde(rename = "idleCompaction")]
    idle_compaction: Scalar,
}

/// A project's `providerInstances` overrides; the rest of the project's
/// settings (scripts, MCP servers, instructions) are skipped unread.
#[derive(Default, Deserialize)]
#[serde(default)]
struct ProjectOverride {
    #[serde(rename = "providerInstances")]
    provider_instances: ObjectOr<BTreeMap<String, ObjectOr<ProjectInstance>>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ProjectInstance {
    enabled: Scalar,
}

/// Per provider id, the saved project overrides that switch it on. Project
/// ids are skipped as they are read.
#[derive(Default)]
struct ProjectEnabledCounts(BTreeMap<String, u16>);

impl<'de> Deserialize<'de> for ProjectEnabledCounts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Projects;
        impl<'de> Visitor<'de> for Projects {
            type Value = ProjectEnabledCounts;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("project settings")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut counts = BTreeMap::<String, u16>::new();
                while map.next_key::<IgnoredAny>()?.is_some() {
                    let ObjectOr(project) = map.next_value::<ObjectOr<ProjectOverride>>()?;
                    let Some(instances) = project.and_then(|project| project.provider_instances.0)
                    else {
                        continue;
                    };
                    for (id, ObjectOr(instance)) in instances {
                        if instance
                            .is_some_and(|instance| matches!(instance.enabled, Scalar::Bool(true)))
                        {
                            let count = counts.entry(id).or_default();
                            *count = count.saturating_add(1);
                        }
                    }
                }
                Ok(ProjectEnabledCounts(counts))
            }
        }
        deserializer.deserialize_map(Projects)
    }
}

/// A value of a key we read, kept only when it has a usable type.
#[derive(Default)]
enum Scalar {
    #[default]
    Absent,
    Bool(bool),
    Text(String),
    Other,
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Value;
        impl<'de> Visitor<'de> for Value {
            type Value = Scalar;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a settings value")
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Scalar, E> {
                Ok(Scalar::Bool(value))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Scalar, E> {
                Ok(Scalar::Text(value.to_owned()))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Scalar, E> {
                Ok(Scalar::Other)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Scalar, E> {
                Ok(Scalar::Other)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Scalar, E> {
                Ok(Scalar::Other)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Scalar, E> {
                Ok(Scalar::Other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Scalar, A::Error> {
                drain_seq(seq).map(|()| Scalar::Other)
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Scalar, A::Error> {
                drain_map(map).map(|()| Scalar::Other)
            }
        }
        deserializer.deserialize_any(Value)
    }
}

/// An object decoded as `T`, or `None` for any other JSON type, which is
/// skipped unread.
struct ObjectOr<T>(Option<T>);

impl<T> Default for ObjectOr<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectOr<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
            type Value = ObjectOr<T>;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(|value| ObjectOr(Some(value)))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ObjectOr(None))
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ObjectOr(None))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ObjectOr(None))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ObjectOr(None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ObjectOr(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ObjectOr(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq).map(|()| ObjectOr(None))
            }
        }
        deserializer.deserialize_any(Object(PhantomData))
    }
}

/// A key that is in the file, whatever its value: `null` is not "absent".
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn drain_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

fn drain_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}

/// T3 Code's view of the providers (`deriveProviderInstanceConfigMap`,
/// `resolveProviderInstanceEnabled`, `resolveIdleCompaction`).
fn resolve(settings: Settings, observed_at: Option<String>, codex_allowed: bool) -> Parsed {
    let global = global_idle_compaction(&settings.idle_compaction, &settings.compact_idle_threads);
    let projects = settings.project_overrides.0.unwrap_or_default().0;
    let provider_list_readable = !matches!(settings.provider_instances, Some(ObjectOr(None)));
    let mut instances = settings
        .provider_instances
        .and_then(|instances| instances.0)
        .unwrap_or_default();
    if !instances.contains_key(CLAUDE_DRIVER) {
        let built_in = Instance {
            driver: Scalar::Text(CLAUDE_DRIVER.to_owned()),
            ..Instance::default()
        };
        instances.insert(CLAUDE_DRIVER.to_owned(), ObjectOr(Some(built_in)));
    }
    let mut providers = Vec::new();
    let mut codex_providers = Vec::new();
    for (id, ObjectOr(instance)) in instances {
        let Some(instance) = instance.filter(|_| valid_slug(&id)) else {
            continue;
        };
        let Scalar::Text(driver) = &instance.driver else {
            continue;
        };
        match driver.as_str() {
            CLAUDE_DRIVER => providers.push(provider(&id, instance, global, &projects)),
            CODEX_DRIVER if codex_allowed => {
                codex_providers.push(HostAppCodexProviderV1 {
                    label: instance.label("Codex"),
                    // A folder override already seen by the settings reader
                    // rules out suggesting the default. Never resolve the path.
                    account: (id == CODEX_DRIVER && instance.default_folder_possible())
                        .then_some(HostAppCodexAccountV1::DefaultUnconfirmed),
                    enabled: instance.enabled(),
                });
            }
            _ => {}
        }
    }
    Parsed {
        codex_providers,
        observed_at,
        background_compaction: match settings.background_compaction {
            Scalar::Absent => Some(false),
            Scalar::Bool(enabled) => Some(enabled),
            Scalar::Text(_) | Scalar::Other => None,
        },
        providers,
        provider_list_readable,
    }
}

impl Instance {
    fn label(&self, fallback: &str) -> String {
        match &self.display_name {
            Scalar::Text(name) if !name.trim().is_empty() => name.trim().to_owned(),
            _ => fallback.to_owned(),
        }
    }

    fn default_folder_possible(&self) -> bool {
        match self.config.0.as_ref().map(|config| &config.home_path) {
            None | Some(Scalar::Absent) => true,
            Some(Scalar::Text(value)) => value.trim().is_empty(),
            _ => false,
        }
    }

    fn enabled(&self) -> bool {
        !matches!(self.enabled, Scalar::Bool(false))
            && !self
                .config
                .0
                .as_ref()
                .is_some_and(|config| matches!(config.enabled, Scalar::Bool(false)))
    }
}

fn provider(
    id: &str,
    instance: Instance,
    global: HostAppIdleCompactionV1,
    projects: &BTreeMap<String, u16>,
) -> Provider {
    let enabled = instance.enabled();
    let label = instance.label(DEFAULT_CLAUDE_LABEL);
    let config = instance.config.0.unwrap_or_default();
    let auto_compact = match &config.auto_compact_window {
        Scalar::Absent => AutoCompact::NotSet,
        Scalar::Text(window) if window.trim().is_empty() => AutoCompact::NotSet,
        Scalar::Text(window) => {
            compact_window(window.trim()).map_or(AutoCompact::Invalid, AutoCompact::Set)
        }
        Scalar::Bool(_) | Scalar::Other => AutoCompact::Invalid,
    };
    let home = match &config.home_path {
        Scalar::Absent => Home::Unset,
        Scalar::Text(path) if path.trim().is_empty() => Home::Unset,
        Scalar::Text(path) => Home::Configured(path.trim().to_owned()),
        Scalar::Bool(_) | Scalar::Other => Home::Invalid,
    };
    // T3 Code decodes the provider's whole config and uses the app-wide
    // mode when that fails. Of the keys read here, a bad value fails it.
    let decodes = matches!(config.enabled, Scalar::Absent | Scalar::Bool(_))
        && !matches!(home, Home::Invalid)
        && !matches!(auto_compact, AutoCompact::Invalid)
        && matches!(config.idle_compaction, Scalar::Absent | Scalar::Text(_));
    let idle_compaction = match &config.idle_compaction {
        Scalar::Text(mode) if decodes => {
            idle_mode(mode).map_or(global, |mode| HostAppIdleCompactionV1 {
                mode,
                source: HostAppIdleCompactionSourceV1::Instance,
            })
        }
        _ => global,
    };
    Provider {
        label,
        default_provider: id == CLAUDE_DRIVER,
        home,
        enabled,
        enabled_in_projects: if enabled {
            0
        } else {
            projects.get(id).copied().unwrap_or(0)
        },
        auto_compact,
        idle_compaction,
    }
}

/// `globalIdleCompaction`: `idleCompaction`, else the older
/// `compactIdleThreads` (a mode, or `true` for "before the cache expires"),
/// else "When you return".
fn global_idle_compaction(current: &Scalar, legacy: &Scalar) -> HostAppIdleCompactionV1 {
    use HostAppIdleCompactionModeV1 as Mode;
    use HostAppIdleCompactionSourceV1 as Source;
    let set = |mode| HostAppIdleCompactionV1 {
        mode,
        source: Source::Global,
    };
    match (current, legacy) {
        (Scalar::Text(mode), _) => set(idle_mode(mode).unwrap_or(Mode::Unknown)),
        (Scalar::Bool(_) | Scalar::Other, _) => set(Mode::Unknown),
        (Scalar::Absent, Scalar::Text(mode)) => set(idle_mode(mode).unwrap_or(Mode::Unknown)),
        (Scalar::Absent, Scalar::Bool(true)) => set(Mode::BeforeCacheExpires),
        (Scalar::Absent, Scalar::Other) => set(Mode::Unknown),
        (Scalar::Absent, Scalar::Bool(false) | Scalar::Absent) => HostAppIdleCompactionV1 {
            mode: Mode::OnReturn,
            source: Source::Default,
        },
    }
}

/// A mode T3 Code names, or `None` (including the provider's `default`).
fn idle_mode(mode: &str) -> Option<HostAppIdleCompactionModeV1> {
    match mode {
        "onReturn" => Some(HostAppIdleCompactionModeV1::OnReturn),
        "beforeCacheExpires" => Some(HostAppIdleCompactionModeV1::BeforeCacheExpires),
        "off" => Some(HostAppIdleCompactionModeV1::Off),
        _ => None,
    }
}

/// T3 Code's pattern: 100,000 to 999,999 with no leading zero, or 1,000,000.
fn compact_window(window: &str) -> Option<u64> {
    if window == "1000000" {
        return Some(1_000_000);
    }
    let six_digits = window.len() == 6 && window.bytes().all(|byte| byte.is_ascii_digit());
    (six_digits && !window.starts_with('0'))
        .then(|| window.parse().ok())
        .flatten()
}

/// T3 Code's provider id rule.
fn valid_slug(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_SLUG_CHARS
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// The `CLAUDE_CONFIG_DIR` T3 Code passes for a provider folder: `~` and
/// `~/…` expanded, then Node's `path.resolve`. `None` for a path relative to
/// T3 Code's working directory or a home that is not text.
fn claude_config_dir(configured: &str, home: &Path) -> Option<String> {
    let home = home.to_str()?;
    let expanded = if configured == "~" {
        home.to_owned()
    } else if let Some(rest) = configured
        .strip_prefix("~/")
        .or_else(|| configured.strip_prefix("~\\"))
    {
        format!("{home}/{rest}")
    } else {
        configured.to_owned()
    };
    if !expanded.starts_with('/') {
        return None;
    }
    // POSIX `path.resolve` of an absolute path: drop empty and `.` segments,
    // let `..` remove the previous one, never follow links.
    let mut segments: Vec<&str> = Vec::new();
    for segment in expanded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    Some(format!("/{}", segments.join("/")))
}

/// This machine's Claude accounts, keyed by Claude Code's credential service.
struct Accounts<'a> {
    home: &'a Path,
    default_slot: &'a str,
    default_folder: PathBuf,
    registered: Vec<(&'a str, &'a str, PathBuf)>,
}

impl<'a> Accounts<'a> {
    fn new(status: &'a ClaudeAccountsStatusV1, home: &'a Path) -> Self {
        let registered = status
            .managed_slots
            .iter()
            .chain(&status.external_slots)
            .filter_map(|slot| {
                let folder = PathBuf::from(slot.config_dir.as_deref()?);
                Some((slot.slot_id.as_str(), slot.service_name.as_str(), folder))
            })
            .collect();
        Self {
            home,
            default_slot: &status.default_slot.slot_id,
            default_folder: home.join(".claude"),
            registered,
        }
    }

    /// The account whose login a provider uses, how that was decided, and the
    /// account's Claude folder.
    fn find(&self, home: &Home) -> Option<(&'a str, HostAppMatchBasisV1, &Path)> {
        let configured = match home {
            Home::Unset => {
                return Some((
                    self.default_slot,
                    HostAppMatchBasisV1::DefaultFolderUnconfirmed,
                    self.default_folder.as_path(),
                ));
            }
            Home::Invalid => return None,
            Home::Configured(configured) => configured,
        };
        let service = ClaudeConfigDirSlot::Registered {
            config_dir: claude_config_dir(configured, self.home)?,
        }
        .service_name();
        self.registered
            .iter()
            .find(|(_, slot_service, _)| *slot_service == service)
            .map(|(slot_id, _, folder)| {
                (
                    *slot_id,
                    HostAppMatchBasisV1::ConfiguredFolder,
                    folder.as_path(),
                )
            })
    }
}

/// What Claude Code uses when T3 Code sets no window: `autoCompactWindow` in
/// the account folder's own `settings.json`, read with the Claude source's
/// settings reader, else its default.
fn claude_settings_window(settings: &Path) -> HostAppAutoCompactV1 {
    use crate::snapshots::{
        claude_settings_defaults_from_documents, read_claude_settings_document,
        ClaudeConfigDefaultsOutcome, ClaudeDefaultsView, ClaudeSettingsDocument,
    };
    use HostAppAutoCompactSourceV1 as Source;
    let window = |source, tokens| HostAppAutoCompactV1 { source, tokens };
    let document = match read_claude_settings_document(settings) {
        ClaudeSettingsDocument::Missing => return window(Source::ClaudeDefault, None),
        ClaudeSettingsDocument::Failed | ClaudeSettingsDocument::Malformed => {
            return window(Source::Unknown, None);
        }
        ClaudeSettingsDocument::Parsed(document) => document,
    };
    match claude_settings_defaults_from_documents(
        &[("claude_code.settings", Some(&document))],
        ClaudeDefaultsView::Runtime,
    ) {
        ClaudeConfigDefaultsOutcome::Configured(defaults) => {
            if !defaults.auto_compact_tokens_by_model.is_empty() {
                window(Source::ClaudeSettingsPerModel, defaults.auto_compact_tokens)
            } else if let Some(tokens) = defaults.auto_compact_tokens {
                window(Source::ClaudeSettings, Some(tokens))
            } else {
                window(Source::ClaudeDefault, None)
            }
        }
        ClaudeConfigDefaultsOutcome::Unreadable => window(Source::Unknown, None),
    }
}

#[cfg(test)]
mod tests;
