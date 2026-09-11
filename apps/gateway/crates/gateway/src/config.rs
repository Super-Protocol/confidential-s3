//! Gateway configuration.
//!
//! Loosely derived from `swarm-cloud/apps/swarm-gatekeeper/src/config.rs` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`, minus everything that existed to make
//! that service multi-protocol and config-driven: Confidential S3 serves one protocol,
//! and its routing lives in the database, not in YAML.

use std::time::Duration;

use serde::Deserialize;

use gateway_core::GatewayError;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub evidence: EvidenceConfig,
    /// Fixtures for running the gateway without a control plane.
    ///
    /// Placeholder until the Postgres-backed control plane lands: it is what lets the
    /// data plane be exercised end to end today. A deployment that ships with this
    /// section populated is a bug, so the server says so loudly at startup.
    #[serde(default)]
    pub dev_fixtures: Option<DevFixtures>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
        }
    }
}

impl ServerConfig {
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceConfig {
    /// Fallback evidence service, used when a credential names none of its own.
    #[serde(default)]
    pub default_url: Option<String>,
    #[serde(default = "default_evidence_ttl_seconds")]
    pub ttl_seconds: u64,
    #[serde(default = "default_evidence_max_entries")]
    pub max_entries: u64,
    #[serde(default = "default_evidence_timeout_seconds")]
    pub timeout_seconds: u64,
}

impl Default for EvidenceConfig {
    fn default() -> Self {
        Self {
            default_url: None,
            ttl_seconds: default_evidence_ttl_seconds(),
            max_entries: default_evidence_max_entries(),
            timeout_seconds: default_evidence_timeout_seconds(),
        }
    }
}

impl EvidenceConfig {
    pub fn ttl(&self) -> Duration {
        Duration::from_secs(self.ttl_seconds)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DevFixtures {
    #[serde(default)]
    pub service_accounts: Vec<DevServiceAccount>,
    #[serde(default)]
    pub buckets: Vec<DevBucket>,
    #[serde(default)]
    pub policies: Vec<gateway_policy::PolicyRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DevServiceAccount {
    pub id: String,
    pub workspace_id: String,
    pub salt: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DevBucket {
    /// Name the client uses.
    pub name: String,
    /// Internal id used for routing and as the policy object path.
    pub id: String,
    pub endpoint: String,
    /// Bucket name on the backend; defaults to the internal id.
    #[serde(default)]
    pub backend_bucket: Option<String>,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default = "default_region")]
    pub region: String,
}

fn default_host() -> String {
    "0.0.0.0".to_string()
}
fn default_port() -> u16 {
    9100
}
fn default_region() -> String {
    "us-east-1".to_string()
}
fn default_true() -> bool {
    true
}
fn default_evidence_ttl_seconds() -> u64 {
    300
}
fn default_evidence_max_entries() -> u64 {
    10_000
}
fn default_evidence_timeout_seconds() -> u64 {
    5
}

impl Config {
    pub fn from_yaml(yaml: &str) -> Result<Self, GatewayError> {
        serde_yaml::from_str(yaml)
            .map_err(|e| GatewayError::Config(format!("invalid gateway config: {}", e)))
    }

    pub fn load(path: &str) -> Result<Self, GatewayError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| GatewayError::Config(format!("cannot read {}: {}", path, e)))?;
        Self::from_yaml(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_config_is_valid_and_fully_defaulted() {
        let config = Config::from_yaml("{}").unwrap();
        assert_eq!(config.server.bind_addr(), "0.0.0.0:9100");
        assert_eq!(config.evidence.ttl(), Duration::from_secs(300));
        assert!(config.evidence.default_url.is_none());
        assert!(config.dev_fixtures.is_none());
    }

    #[test]
    fn fixtures_are_parsed_including_policy_conditions() {
        let config = Config::from_yaml(
            r#"
server:
  port: 9200
dev_fixtures:
  service_accounts:
    - id: sa-1
      workspace_id: ws-1
      salt: s3cr3t
  buckets:
    - name: photos
      id: bkt-1
      endpoint: http://garage:3900
      access_key: k
      secret_key: v
  policies:
    - subject: sa-1
      object: /s3/bkt-1/*
      action: read
      effect: allow
      conditions:
        evidenceDigest:
          one_of: ["sha256:abc"]
"#,
        )
        .unwrap();

        assert_eq!(config.server.port, 9200);
        let fixtures = config.dev_fixtures.unwrap();
        assert!(
            fixtures.service_accounts[0].enabled,
            "SAs default to enabled"
        );
        assert_eq!(fixtures.buckets[0].region, "us-east-1");
        assert!(fixtures.buckets[0].backend_bucket.is_none());
        assert_eq!(
            fixtures.policies[0].conditions.as_ref().unwrap()["evidenceDigest"]["one_of"][0],
            "sha256:abc"
        );
    }

    #[test]
    fn malformed_yaml_is_a_config_error() {
        assert!(matches!(
            Config::from_yaml("server: [unclosed"),
            Err(GatewayError::Config(_))
        ));
    }
}
