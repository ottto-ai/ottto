//! CLI control requests and shared cloud-connect wire validation.

use serde::{Deserialize, Serialize};

pub const CLOUD_CONNECT_CONTROL_PROTOCOL_VERSION: u16 = 29;
pub const VERTEX_CONTROL_PROTOCOL_VERSION: u16 = 30;
/// Maximum accepted budget for a command's `timeout_ms` field.
pub const CLOUD_CONNECT_MAX_TIMEOUT_MS: u64 = 90_000;
pub const CLOUD_CONNECT_ATTEMPT_SCHEMA: &str = "cloud_connect_agent.v4";
pub const CLOUD_CONNECT_REGION: &str = "us-east-1";
pub const CLOUD_CONNECT_WEB_URL: &str = "https://app.ottto.net/connections";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudConnectEnsure {
    pub source: String,
    pub reconnect: bool,
    pub restart: bool,
    pub metrics: bool,
    pub client_request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_aws_account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gcp_target: Option<GcpTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum CloudConnectSubmit {
    Aws {
        input_revision: u32,
        account_id: String,
        stack_id: String,
        request_id: String,
    },
    Gcp {
        input_revision: u32,
        request_id: String,
        gcp_result: Box<GcpSetupResult>,
        expect: GcpExpect,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpExpect {
    pub target: GcpTarget,
    pub setup_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    AwsAccount(String),
    Gcp(GcpExpect),
}

impl Expect {
    pub fn source(&self) -> &'static str {
        match self {
            Self::AwsAccount(_) => "bedrock",
            Self::Gcp(_) => "vertex",
        }
    }

    pub fn valid(&self) -> bool {
        match self {
            Self::AwsAccount(id) => cloud_account_id(id),
            Self::Gcp(GcpExpect { target, setup_code }) => target.view(setup_code).is_some(),
        }
    }
}

pub fn gcp_project(id: &str) -> bool {
    (6..=30).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && !id.ends_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Standard or detailed export. The final three groups identify the billing account.
pub fn gcp_export_table(table: &str) -> Option<(&str, String)> {
    let (project, rest) = table.split_once('.')?;
    let (dataset, name) = rest.split_once('.')?;
    let id = name
        .strip_prefix("gcp_billing_export_v1_")
        .or_else(|| name.strip_prefix("gcp_billing_export_resource_v1_"))?;
    (table.len() <= 1100
        && gcp_project(project)
        && (1..=1024).contains(&dataset.len())
        && dataset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && id.len() == 20
        && id.bytes().enumerate().all(|(i, b)| {
            if i == 6 || i == 13 {
                b == b'_'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_lowercase()
            }
        }))
    .then(|| (project, id.replace('_', "-")))
}

fn suffix(code: &str) -> Option<&str> {
    let pin = code.strip_prefix("OTTTO-SETUP-")?;
    (pin.len() == 26
        && pin
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)))
    .then(|| &pin[..8])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpTarget {
    pub export_table: String,
    pub location: String,
    pub metrics_projects: Vec<String>,
}

impl GcpTarget {
    pub fn valid(&self) -> bool {
        gcp_export_table(&self.export_table).is_some()
            && (2..=40).contains(&self.location.len())
            && self.location.as_bytes()[0].is_ascii_alphabetic()
            && self
                .location
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && self.metrics_projects.len() <= 20
            && self.metrics_projects.iter().all(|p| gcp_project(p))
            && self
                .metrics_projects
                .windows(2)
                .all(|pair| pair[0] < pair[1])
    }

    pub fn view(&self, code: &str) -> Option<String> {
        if !self.valid() {
            return None;
        }
        let (project, _) = self.export_table.split_once('.')?;
        let location = self.location.to_ascii_lowercase().replace('-', "_");
        Some(format!(
            "{project}.ottto_ai_billing_{location}.vertex_rows_{}",
            suffix(code)?
        ))
    }

    pub fn matches_resources(&self, code: &str, pool: &str, provider: &str, view: &str) -> bool {
        suffix(code)
            .is_some_and(|p| pool == format!("ottto-{p}") && provider == format!("ottto-aws-{p}"))
            && self.view(code).as_deref() == Some(view)
    }

    pub fn permits_metrics(&self, metrics: &[String]) -> bool {
        metrics.windows(2).all(|pair| pair[0] < pair[1])
            && metrics.iter().all(|p| self.metrics_projects.contains(p))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpSetupResult {
    pub project_id: String,
    pub project_number: String,
    pub pool_id: String,
    pub provider_id: String,
    pub billing_export_table: String,
    pub location: String,
    pub script_version: String,
    pub billing_view: String,
    pub metrics_requested: Vec<String>,
    pub metrics_effective: Vec<String>,
}

impl GcpSetupResult {
    pub fn check(&self, GcpExpect { target, setup_code }: &GcpExpect) -> bool {
        self.script_version == GCP_SCRIPT_PIN.0
            && (1..=20).contains(&self.project_number.len())
            && self.project_number.bytes().all(|b| b.is_ascii_digit())
            && self.billing_export_table == target.export_table
            && target.export_table.split('.').next() == Some(self.project_id.as_str())
            && self.location == target.location
            && self.metrics_requested == target.metrics_projects
            && target.permits_metrics(&self.metrics_effective)
            && target.matches_resources(
                setup_code,
                &self.pool_id,
                &self.provider_id,
                &self.billing_view,
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudTemplatePin {
    pub key: String,
    pub version_id: String,
    pub sha256: String,
}

/// A template chosen by the local cloud connect flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplatePinId {
    BedrockCliReadRoleV1,
}

/// The public bucket Ottto's CloudFormation templates are published to (Object Lock, immutable
/// object versions). CloudFormation reads the pinned version from here.
pub const TEMPLATE_ORIGIN: &str =
    "https://ottto-cloud-connect-templates.s3.us-east-1.amazonaws.com";

pub const GCP_SCRIPT_PIN: (&str, &str) = (
    "v4",
    "5173bdcf1991913e1f6925074a1092d38e267dd3ced539d110496d3ecae208fd",
);

/// Immutable object versions and their digests, published once. An absent pin keeps CLI setup
/// disabled for that template. Bedrock v1 was published on 2026-11-26.
const TEMPLATE_PINS: &[(TemplatePinId, TemplatePin)] = &[(
    TemplatePinId::BedrockCliReadRoleV1,
    TemplatePin {
        key: "aws/bedrock-cli-read-role/v1.yaml",
        version_id: "vUH0V9yZ..edgC8.NbRuKkgm6pONEyCS",
        sha256: "b4b5fd6045ee2c9172c1547f759529bf8c1c1d922735e64f54e42a1cf98bd474",
    },
)];

/// One published template object version and the SHA-256 of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplatePin {
    pub key: &'static str,
    pub version_id: &'static str,
    pub sha256: &'static str,
}

impl TemplatePinId {
    /// The immutable object metadata compiled for this flow.
    pub fn pin(self) -> Option<&'static TemplatePin> {
        TEMPLATE_PINS
            .iter()
            .find_map(|(id, pin)| (*id == self).then_some(pin))
    }

    /// Checks server metadata against the locally selected pin.
    pub fn matches_metadata(self, key: &str, version_id: &str, sha256: &str) -> bool {
        self.pin().is_some_and(|pin| {
            pin.key == key && pin.version_id == version_id && pin.sha256 == sha256
        })
    }
}

impl TemplatePin {
    /// `TEMPLATE_ORIGIN/<key>?versionId=<version_id>`, for a key under `aws/` ending `.yaml`, a
    /// URL-safe version id and a lowercase hex SHA-256, so no pin value can change the host, path
    /// or query. `None` for any other shape.
    pub fn url(&self) -> Option<String> {
        let key_ok = self.key.starts_with("aws/")
            && self.key.ends_with(".yaml")
            && self.key.len() <= 128
            && !self.key.contains("..")
            && !self.key.contains("//")
            && self.key.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"/-_.".contains(&byte)
            });
        let version_ok = !self.version_id.is_empty()
            && self.version_id.len() <= 1024
            && self
                .version_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
        let sha256_ok = self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        (key_ok && version_ok && sha256_ok).then(|| {
            format!(
                "{TEMPLATE_ORIGIN}/{}?versionId={}",
                self.key, self.version_id
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudConnectFailure {
    pub code: String,
    pub message: Box<str>,
    pub next_action: String,
    #[serde(default)]
    pub retryable: bool,
    pub reason: Option<Box<str>>,
    pub connect_url: Option<Box<str>>,
    pub retry_after_seconds: Option<u64>,
}

impl CloudConnectFailure {
    pub fn new(code: &str, message: &str, next_action: &str) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            next_action: next_action.into(),
            retryable: false,
            reason: None,
            connect_url: None,
            retry_after_seconds: None,
        }
    }
}

pub fn cloud_account_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
}

pub fn cloud_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

pub fn cloud_stack_name(value: &str) -> bool {
    value
        .strip_prefix("ottto-read-b-")
        .or_else(|| value.strip_prefix("ottto-read-m-"))
        .is_some_and(|suffix| {
            suffix.len() == 8
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        })
}

pub fn cloud_stack_id(value: &str, account: &str, name: &str) -> bool {
    cloud_account_id(account)
        && cloud_stack_name(name)
        && value
            .strip_prefix(&format!(
                "arn:aws:cloudformation:{CLOUD_CONNECT_REGION}:{account}:stack/{name}/"
            ))
            .is_some_and(cloud_uuid)
}

pub fn cloud_stack_name_from_id<'a>(value: &'a str, account: &str) -> Option<&'a str> {
    let rest = value.strip_prefix(&format!(
        "arn:aws:cloudformation:{CLOUD_CONNECT_REGION}:{account}:stack/"
    ))?;
    let (name, _) = rest.split_once('/')?;
    cloud_stack_id(value, account, name).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(key: &'static str, version_id: &'static str, sha256: &'static str) -> TemplatePin {
        TemplatePin {
            key,
            version_id,
            sha256,
        }
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn template_url_is_built_only_from_a_well_formed_pin() {
        assert_eq!(
            pin("aws/bedrock-cli-read-role-v1.yaml", "v1.A_b-c", SHA).url(),
            Some(format!(
                "{TEMPLATE_ORIGIN}/aws/bedrock-cli-read-role-v1.yaml?versionId=v1.A_b-c"
            )),
        );
        for bad in [
            pin("gcp/role.yaml", "v1", SHA),
            pin("aws/role.json", "v1", SHA),
            pin("aws/../role.yaml", "v1", SHA),
            pin("aws//role.yaml", "v1", SHA),
            pin("aws/Role.yaml", "v1", SHA),
            pin("aws/role.yaml", "", SHA),
            pin("aws/role.yaml", "v1&x=y", SHA),
            pin("aws/role.yaml", "v1", "ABCDEF"),
            pin("aws/role.yaml", "v1", "0123456789abcdef"),
        ] {
            assert_eq!(bad.url(), None, "{bad:?}");
        }
        for (_, compiled) in TEMPLATE_PINS {
            assert!(compiled.url().is_some(), "{compiled:?}");
        }
    }

    #[test]
    fn bedrock_cli_template_is_pinned_to_the_published_version() {
        let id = TemplatePinId::BedrockCliReadRoleV1;
        let key = "aws/bedrock-cli-read-role/v1.yaml";
        let version = "vUH0V9yZ..edgC8.NbRuKkgm6pONEyCS";
        let sha = "b4b5fd6045ee2c9172c1547f759529bf8c1c1d922735e64f54e42a1cf98bd474";
        assert!(id.matches_metadata(key, version, sha));
        assert!(!id.matches_metadata(key, version, SHA));
        assert!(!id.matches_metadata(key, "other", sha));
        assert_eq!(
            id.pin().and_then(TemplatePin::url),
            Some(format!("{TEMPLATE_ORIGIN}/{key}?versionId={version}")),
        );
    }
}

/// [behaviour] Both submit boundaries reject any result outside the pinned grant.
#[test]
fn vertex_result_is_bound() {
    let table = "my-test.ds.gcp_billing_export_v1_AAAAAA_BBBBBB_CCCCCC";
    let expect = GcpExpect {
        target: GcpTarget {
            export_table: table.into(),
            location: "EU".into(),
            metrics_projects: vec!["my-test".into()],
        },
        setup_code: "OTTTO-SETUP-abcdefghijklmnopqrstuvwxyz".into(),
    };
    let good = serde_json::json!({"project_id":"my-test","project_number":"123","pool_id":"ottto-abcdefgh","provider_id":"ottto-aws-abcdefgh","billing_export_table":table,"location":"EU","script_version":"v4","billing_view":"my-test.ottto_ai_billing_eu.vertex_rows_abcdefgh","metrics_requested":["my-test"],"metrics_effective":[]});
    let valid = |value| {
        serde_json::from_value::<GcpSetupResult>(value)
            .unwrap()
            .check(&expect)
    };
    assert!(valid(good.clone()));
    for key in [
        "project_id",
        "project_number",
        "pool_id",
        "provider_id",
        "billing_export_table",
        "location",
        "script_version",
        "billing_view",
        "metrics_requested",
        "metrics_effective",
    ] {
        let mut altered = good.clone();
        altered[key] = if key.starts_with("metrics") {
            serde_json::json!(["another"])
        } else {
            serde_json::json!("invalid")
        };
        assert!(!valid(altered), "{key}");
    }
}
