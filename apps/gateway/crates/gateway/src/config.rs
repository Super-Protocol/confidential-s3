//! Gateway configuration.
//!
//! Loosely derived from `swarm-cloud/apps/swarm-gatekeeper/src/config.rs` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`, minus everything that existed to make
//! that service multi-protocol and config-driven: Confidential S3 serves one protocol,
//! and its routing lives in the database, not in YAML.
//!
//! Secrets — the database URL and the internal engine's credentials — may be left out of
//! the file and supplied through the environment instead, which is how they arrive from
//! a Kubernetes `Secret`. [`Config::resolve`] is where a YAML file and the environment
//! become the one settled set of values the server is built from, so a missing secret is
//! a startup error naming the variable rather than a connection failure later.

use std::time::Duration;

use serde::Deserialize;

use gateway_core::GatewayError;
use gateway_proxy::InternalEngine;

/// How a value that may come from the environment is looked up.
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// The process environment. Pass to [`Config::resolve`] outside tests.
pub fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub internal_engine: InternalEngineConfig,
    pub evidence: EvidenceConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    /// Endpoint domains this deployment answers on, e.g. `s3.my-app.example.com`.
    ///
    /// Listing one enables virtual-host addressing (`bucket.s3.my-app.example.com`),
    /// which is what the AWS SDKs use unless told otherwise. Empty means path style
    /// only: an unlisted domain must never have its first host label read as a bucket.
    pub s3_domains: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 9100,
            s3_domains: Vec::new(),
        }
    }
}

impl ServerConfig {
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    /// Falls back to `DATABASE_URL`.
    pub url: Option<String>,
    pub max_connections: u32,
    pub connect_timeout_seconds: u64,
    /// How long a control-plane read stays cached. Also the delay before a console
    /// change reaches the data plane — see `contracts/schema/README.md`.
    pub cache_ttl_seconds: u64,
    pub cache_max_entries: u64,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: None,
            max_connections: 16,
            connect_timeout_seconds: 10,
            cache_ttl_seconds: 5,
            cache_max_entries: 10_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct InternalEngineConfig {
    /// Falls back to `INTERNAL_ENGINE_ENDPOINT`.
    pub endpoint: Option<String>,
    /// Falls back to `INTERNAL_ENGINE_ACCESS_KEY`.
    pub access_key: Option<String>,
    /// Falls back to `INTERNAL_ENGINE_SECRET_KEY`.
    pub secret_key: Option<String>,
    pub region: String,
    /// How long the gateway remembers that a bucket exists in the engine.
    pub provision_ttl_seconds: u64,
    pub provision_max_entries: u64,
}

impl Default for InternalEngineConfig {
    fn default() -> Self {
        Self {
            endpoint: None,
            access_key: None,
            secret_key: None,
            region: "garage".to_string(),
            provision_ttl_seconds: 3600,
            provision_max_entries: 10_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EvidenceConfig {
    /// Fallback evidence service, used when a credential names none of its own.
    pub default_url: Option<String>,
    pub ttl_seconds: u64,
    pub max_entries: u64,
    pub timeout_seconds: u64,
}

impl Default for EvidenceConfig {
    fn default() -> Self {
        Self {
            default_url: None,
            ttl_seconds: 300,
            max_entries: 10_000,
            timeout_seconds: 5,
        }
    }
}

impl EvidenceConfig {
    pub fn ttl(&self) -> Duration {
        Duration::from_secs(self.ttl_seconds)
    }
}

/// A configuration with every required value present.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub server: ServerConfig,
    pub database_url: String,
    pub database: DatabaseConfig,
    pub engine: InternalEngine,
    pub engine_settings: InternalEngineConfig,
    pub evidence: EvidenceConfig,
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

    /// Settle every value, taking secrets from the environment where the file omits them.
    pub fn resolve(&self, env: EnvLookup<'_>) -> Result<ResolvedConfig, GatewayError> {
        let database_url = required(
            self.database.url.clone(),
            env,
            "DATABASE_URL",
            "database.url",
        )?;
        let endpoint = required(
            self.internal_engine.endpoint.clone(),
            env,
            "INTERNAL_ENGINE_ENDPOINT",
            "internal_engine.endpoint",
        )?;
        let access_key = required(
            self.internal_engine.access_key.clone(),
            env,
            "INTERNAL_ENGINE_ACCESS_KEY",
            "internal_engine.access_key",
        )?;
        let secret_key = required(
            self.internal_engine.secret_key.clone(),
            env,
            "INTERNAL_ENGINE_SECRET_KEY",
            "internal_engine.secret_key",
        )?;

        Ok(ResolvedConfig {
            server: self.server.clone(),
            database_url,
            database: self.database.clone(),
            engine: InternalEngine {
                endpoint,
                access_key,
                secret_key,
                region: self.internal_engine.region.clone(),
            },
            engine_settings: self.internal_engine.clone(),
            evidence: self.evidence.clone(),
        })
    }
}

fn required(
    from_file: Option<String>,
    env: EnvLookup<'_>,
    env_name: &str,
    field: &str,
) -> Result<String, GatewayError> {
    from_file
        .or_else(|| env(env_name))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            GatewayError::Config(format!(
                "{} is not set: give it in the config file or set {}",
                field, env_name
            ))
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn env_from(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const FULL: &str = r#"
server:
  port: 9200
  s3_domains: ["s3.example.com"]
database:
  url: postgres://gateway@db/confidential_s3
  cache_ttl_seconds: 2
internal_engine:
  endpoint: http://garage:3900
  access_key: GK1
  secret_key: SK1
"#;

    #[test]
    fn a_fully_specified_file_needs_no_environment() {
        let env: HashMap<String, String> = HashMap::new();
        let resolved = Config::from_yaml(FULL)
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap();

        assert_eq!(resolved.server.bind_addr(), "0.0.0.0:9200");
        assert_eq!(resolved.server.s3_domains, vec!["s3.example.com"]);
        assert_eq!(resolved.database.cache_ttl_seconds, 2);
        assert_eq!(resolved.engine.endpoint, "http://garage:3900");
        assert_eq!(resolved.engine.access_key, "GK1");
    }

    #[test]
    fn secrets_may_come_from_the_environment_instead_of_the_file() {
        let env = env_from(&[
            ("DATABASE_URL", "postgres://gateway@db/confidential_s3"),
            ("INTERNAL_ENGINE_ENDPOINT", "http://garage:3900"),
            ("INTERNAL_ENGINE_ACCESS_KEY", "GK1"),
            ("INTERNAL_ENGINE_SECRET_KEY", "SK1"),
        ]);
        let resolved = Config::from_yaml("{}")
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap();

        assert_eq!(
            resolved.database_url,
            "postgres://gateway@db/confidential_s3"
        );
        assert_eq!(resolved.engine.secret_key, "SK1");
        // Defaults survive an otherwise empty file.
        assert_eq!(resolved.server.bind_addr(), "0.0.0.0:9100");
        assert_eq!(resolved.database.cache_ttl_seconds, 5);
        assert_eq!(resolved.evidence.ttl(), Duration::from_secs(300));
        assert!(resolved.server.s3_domains.is_empty());
    }

    #[test]
    fn the_file_wins_over_the_environment() {
        let env = env_from(&[("DATABASE_URL", "postgres://wrong@db/other")]);
        let resolved = Config::from_yaml(FULL)
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap();
        assert_eq!(
            resolved.database_url,
            "postgres://gateway@db/confidential_s3"
        );
    }

    #[test]
    fn a_missing_secret_names_the_field_and_the_variable_that_would_supply_it() {
        let env = env_from(&[("INTERNAL_ENGINE_ENDPOINT", "http://garage:3900")]);
        let err = Config::from_yaml("{}")
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("database.url"), "{message}");
        assert!(message.contains("DATABASE_URL"), "{message}");
    }

    #[test]
    fn an_empty_environment_value_counts_as_missing() {
        // An unset Kubernetes secret key surfaces as an empty string, not as an absent
        // variable; treating it as present would start the gateway with no credential.
        let env = env_from(&[
            ("DATABASE_URL", "postgres://gateway@db/confidential_s3"),
            ("INTERNAL_ENGINE_ENDPOINT", "http://garage:3900"),
            ("INTERNAL_ENGINE_ACCESS_KEY", ""),
            ("INTERNAL_ENGINE_SECRET_KEY", "SK1"),
        ]);
        let err = Config::from_yaml("{}")
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap_err();
        assert!(err.to_string().contains("INTERNAL_ENGINE_ACCESS_KEY"));
    }

    #[test]
    fn malformed_yaml_is_a_config_error() {
        assert!(matches!(
            Config::from_yaml("server: [unclosed"),
            Err(GatewayError::Config(_))
        ));
    }
}
