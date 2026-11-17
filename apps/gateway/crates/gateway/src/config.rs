//! Gateway configuration.
//!
//! Loosely derived from `swarm-cloud/apps/swarm-gatekeeper/src/config.rs` at commit
//! `259044550e80cc04dfbc50ea46290082989e4979`, minus everything that existed to make
//! that service multi-protocol and config-driven: Confidential S3 serves one protocol,
//! and its routing lives in the database, not in YAML.
//!
//! Secrets — the database URL, the internal engine's credentials and the app master key
//! — may be left out of the file and supplied through the environment instead, which is
//! how they arrive from a Kubernetes `Secret`. [`Config::resolve`] is where a YAML file
//! and the environment become the one settled set of values the server is built from, so
//! a missing secret is a startup error naming the variable rather than a connection
//! failure later.

use std::time::Duration;

use serde::Deserialize;

use gateway_auth::evidence::{SourceGuard, DEFAULT_MAX_BODY_BYTES};
use gateway_core::{GatewayError, MasterKey};
use gateway_proxy::InternalEngine;

/// How a value that may come from the environment is looked up.
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// The process environment. Pass to [`Config::resolve`] outside tests.
pub fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub internal_engine: InternalEngineConfig,
    pub evidence: EvidenceConfig,
    pub encryption: EncryptionConfig,
    /// The app master key, hex or base64. Falls back to `MASTER_KEY`.
    ///
    /// The same key the control plane holds: it is what opens a registered back
    /// storage's credentials, so an external bucket is unreadable if the two differ.
    /// Required even for a deployment with no external bucket yet — a key that only
    /// appears once one is created is a key nobody notices is wrong until then.
    pub master_key: Option<String>,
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

#[derive(Clone, Deserialize)]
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

impl std::fmt::Debug for DatabaseConfig {
    /// The connection string carries the database password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &self.url.as_ref().map(|_| "<redacted>"))
            .field("max_connections", &self.max_connections)
            .field("connect_timeout_seconds", &self.connect_timeout_seconds)
            .field("cache_ttl_seconds", &self.cache_ttl_seconds)
            .field("cache_max_entries", &self.cache_max_entries)
            .finish()
    }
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

#[derive(Clone, Deserialize)]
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

impl std::fmt::Debug for InternalEngineConfig {
    /// The engine credential reads every tenant's bytes; [`InternalEngine`] redacts it
    /// and so must the config it was read from.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternalEngineConfig")
            .field("endpoint", &self.endpoint)
            .field(
                "access_key",
                &self.access_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "<redacted>"),
            )
            .field("region", &self.region)
            .field("provision_ttl_seconds", &self.provision_ttl_seconds)
            .field("provision_max_entries", &self.provision_max_entries)
            .finish()
    }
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
    /// Accept `http://` evidence sources as well as `https://`.
    ///
    /// Off in a deployment. The evidence document is what decides whether a caller is
    /// admitted, and over plain HTTP anyone on the path writes it. On for the end-to-end
    /// suites, whose stand-in evidence service has no certificate.
    pub allow_http: bool,
    /// Accept an evidence source that resolves to a loopback, link-local, private or
    /// otherwise non-public address.
    ///
    /// Off in a deployment: this is the SSRF guard (SUP-127). The source is
    /// caller-supplied by design (ADR-001 §2), so with this on an authenticated caller
    /// can point the gateway's own HTTP client at the cloud metadata service or at
    /// anything else the confidential environment can reach. Prefer naming the internal
    /// host in `allowed_hosts` over turning this on.
    pub allow_private_addresses: bool,
    /// How much of an evidence response this gateway will read, in bytes.
    ///
    /// The evidence source is caller-supplied (ADR-001 §2), so the endpoint that decides
    /// where the request goes also decides how much comes back. Without a ceiling one
    /// request can hold the gateway's memory and a connection for as long as
    /// `timeout_seconds` allows, as often as a caller repeats it. An attestation
    /// document is a few KiB; the default is far above that and far below a problem.
    pub max_body_bytes: usize,
    /// The only evidence sources this deployment will dereference, as `host` or
    /// `host:port` entries. Empty means any public host.
    ///
    /// The stricter posture: with entries here, a caller cannot name an endpoint the
    /// operator did not. An entry also overrides the address check above — listing
    /// `evidence.internal:8443` is how an operator says their evidence service really is
    /// on the internal network, without opening every other internal address with it.
    pub allowed_hosts: Vec<String>,
}

impl Default for EvidenceConfig {
    fn default() -> Self {
        Self {
            default_url: None,
            ttl_seconds: 300,
            max_entries: 10_000,
            timeout_seconds: 5,
            allow_http: false,
            allow_private_addresses: false,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            allowed_hosts: Vec::new(),
        }
    }
}

impl EvidenceConfig {
    pub fn ttl(&self) -> Duration {
        Duration::from_secs(self.ttl_seconds)
    }

    /// What the evidence client is allowed to dial.
    pub fn guard(&self) -> Result<SourceGuard, GatewayError> {
        SourceGuard::strict()
            .allow_http(self.allow_http)
            .allow_private_addresses(self.allow_private_addresses)
            .with_allowed_hosts(&self.allowed_hosts)
    }
}

/// Envelope encryption, for `external_encrypted` buckets (ADR-001 §5).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EncryptionConfig {
    /// Plaintext bytes per AES-256-GCM chunk, for objects written from now on.
    ///
    /// Only new objects: the size an object was sealed with is recorded with it, so
    /// changing this never makes what is already stored unreadable. Smaller means a
    /// small range GET drags less ciphertext over the wire and costs more tags; 4 MiB is
    /// the ADR's number and the reason it is configurable at all is that the right
    /// trade-off depends on whether a deployment serves whole objects or ranges.
    pub chunk_size: u32,
}

impl Default for EncryptionConfig {
    fn default() -> Self {
        Self {
            chunk_size: gateway_crypto::DEFAULT_CHUNK_SIZE,
        }
    }
}

/// The smallest chunk worth sealing. Below this the 16-byte tag per chunk is a real
/// fraction of the object, and the per-chunk work starts to dominate a large read.
const MIN_CHUNK_SIZE: u32 = 64 * 1024;
/// The largest. A chunk is the unit a range GET fetches *whole*, and it is also the
/// largest buffer the seal and open paths hold.
const MAX_CHUNK_SIZE: u32 = 64 * 1024 * 1024;

/// The smallest evidence body cap a deployment can mean. Anything under this refuses
/// every real attestation document, so it is a typo rather than a policy.
const MIN_EVIDENCE_BODY_BYTES: usize = 1024;

/// A configuration with every required value present.
#[derive(Clone)]
pub struct ResolvedConfig {
    pub server: ServerConfig,
    pub database_url: String,
    pub database: DatabaseConfig,
    pub engine: InternalEngine,
    pub engine_settings: InternalEngineConfig,
    pub evidence: EvidenceConfig,
    pub encryption: EncryptionConfig,
    pub master_key: MasterKey,
}

impl std::fmt::Debug for Config {
    /// The file the config was read from holds every secret the deployment has.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("database", &self.database)
            .field("internal_engine", &self.internal_engine)
            .field("evidence", &self.evidence)
            .field("encryption", &self.encryption)
            .field(
                "master_key",
                &self.master_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl std::fmt::Debug for ResolvedConfig {
    /// Everything the server is built from, and every secret the deployment has.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedConfig")
            .field("server", &self.server)
            .field("database_url", &"<redacted>")
            .field("database", &self.database)
            .field("engine", &self.engine)
            .field("engine_settings", &self.engine_settings)
            .field("evidence", &self.evidence)
            .field("encryption", &self.encryption)
            .field("master_key", &self.master_key)
            .finish()
    }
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
        let master_key = MasterKey::parse(&required(
            self.master_key.clone(),
            env,
            "MASTER_KEY",
            "master_key",
        )?)?;

        // Refused at startup rather than when the first object is written: an encrypted
        // bucket whose chunk size is nonsense is an outage nobody sees until a tenant
        // uploads something.
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.encryption.chunk_size) {
            return Err(GatewayError::Config(format!(
                "encryption.chunk_size must be between {} and {} bytes, not {}",
                MIN_CHUNK_SIZE, MAX_CHUNK_SIZE, self.encryption.chunk_size
            )));
        }

        // Same reason: a malformed `evidence.allowed_hosts` entry would otherwise become
        // an allowlist that refuses every caller, first noticed by a confined tenant.
        self.evidence.guard()?;

        // And a cap too small to hold any real attestation document is the same outage
        // wearing a different hat — every confined account denied, for a reason that
        // only shows up in a fetch-failure log line.
        if self.evidence.max_body_bytes < MIN_EVIDENCE_BODY_BYTES {
            return Err(GatewayError::Config(format!(
                "evidence.max_body_bytes must be at least {} bytes, not {}",
                MIN_EVIDENCE_BODY_BYTES, self.evidence.max_body_bytes
            )));
        }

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
            encryption: self.encryption.clone(),
            master_key,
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
master_key: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
"#;

    /// Test material. A real one is a marketplace `generated` parameter.
    const MASTER_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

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
            ("MASTER_KEY", MASTER_KEY),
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
        let env = env_from(&[
            ("INTERNAL_ENGINE_ENDPOINT", "http://garage:3900"),
            ("MASTER_KEY", MASTER_KEY),
        ]);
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
            ("MASTER_KEY", MASTER_KEY),
        ]);
        let err = Config::from_yaml("{}")
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap_err();
        assert!(err.to_string().contains("INTERNAL_ENGINE_ACCESS_KEY"));
    }

    #[test]
    fn the_master_key_is_required_and_must_be_a_real_key() {
        let base = [
            ("DATABASE_URL", "postgres://gateway@db/confidential_s3"),
            ("INTERNAL_ENGINE_ENDPOINT", "http://garage:3900"),
            ("INTERNAL_ENGINE_ACCESS_KEY", "GK1"),
            ("INTERNAL_ENGINE_SECRET_KEY", "SK1"),
        ];

        // Absent: named like every other secret, so the operator knows what to set.
        let env = env_from(&base);
        let err = Config::from_yaml("{}")
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap_err()
            .to_string();
        assert!(err.contains("MASTER_KEY"), "{err}");

        // Present but too short — a 16-byte "master key" is worse than none, because
        // the deployment starts and the first external bucket fails instead.
        let mut short = base.to_vec();
        short.push(("MASTER_KEY", "00010203"));
        let env = env_from(&short);
        let err = Config::from_yaml("{}")
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap_err()
            .to_string();
        assert!(err.contains("32 bytes"), "{err}");
    }

    #[test]
    fn a_resolved_config_never_prints_a_secret() {
        let env: HashMap<String, String> = HashMap::new();
        let resolved = Config::from_yaml(FULL)
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap();

        // ResolvedConfig is what the whole server is built from, and it carries every
        // secret the deployment has: the database password, the engine credential and
        // the master key that opens every registered backend's credential. Any future
        // error context or debug log that touches it must leak none of them.
        for rendered in [
            format!("{:?}", resolved),
            format!("{:?}", Config::from_yaml(FULL).unwrap()),
        ] {
            assert!(!rendered.contains("SK1"), "{rendered}");
            assert!(!rendered.contains("GK1"), "{rendered}");
            assert!(!rendered.contains(MASTER_KEY), "{rendered}");
            assert!(!rendered.contains("postgres://"), "{rendered}");
        }
    }

    #[test]
    fn malformed_yaml_is_a_config_error() {
        assert!(matches!(
            Config::from_yaml("server: [unclosed"),
            Err(GatewayError::Config(_))
        ));
    }

    #[test]
    fn the_evidence_guard_defaults_to_refusing_the_deployments_own_network() {
        // A file that says nothing about evidence gets the strict posture, not the
        // permissive one the port arrived with (SUP-127).
        let env: HashMap<String, String> = HashMap::new();
        let resolved = Config::from_yaml(FULL)
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap();

        assert!(!resolved.evidence.allow_http);
        assert!(!resolved.evidence.allow_private_addresses);
        assert!(resolved.evidence.allowed_hosts.is_empty());
        assert_eq!(resolved.evidence.max_body_bytes, DEFAULT_MAX_BODY_BYTES);

        let guard = resolved.evidence.guard().unwrap();
        assert!(guard
            .check("http://169.254.169.254/latest/meta-data/x")
            .is_err());
        assert!(guard
            .check("https://evidence.example/v1/evidence/x")
            .is_ok());
    }

    #[test]
    fn the_evidence_relaxations_are_read_from_the_file() {
        let yaml =
            format!("{FULL}evidence:\n  allow_http: true\n  allowed_hosts: ['127.0.0.1:59120']\n");
        let env: HashMap<String, String> = HashMap::new();
        let resolved = Config::from_yaml(&yaml)
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap();

        let guard = resolved.evidence.guard().unwrap();
        assert!(guard.check("http://127.0.0.1:59120/evidence/x").is_ok());
        // The relaxation is exactly as wide as it was written: another port on the same
        // loopback host is still a refused source.
        assert!(guard.check("http://127.0.0.1:59121/evidence/x").is_err());
        assert!(guard.check("http://169.254.169.254/x").is_err());
    }

    #[test]
    fn the_evidence_body_cap_is_read_from_the_file_and_sanity_checked() {
        // The caller names the evidence endpoint, so the endpoint decides how much comes
        // back (SUP-134). A deployment may size the ceiling; it may not remove it, and a
        // ceiling no real attestation document fits under is a typo, caught here rather
        // than by a confined tenant whose every caller is suddenly denied.
        let env: HashMap<String, String> = HashMap::new();
        let resolve = |yaml: &str| {
            Config::from_yaml(yaml)
                .unwrap()
                .resolve(&|name| env.get(name).cloned())
        };

        let resolved = resolve(&format!("{FULL}evidence:\n  max_body_bytes: 65536\n")).unwrap();
        assert_eq!(resolved.evidence.max_body_bytes, 65536);

        for nonsense in [0, 1, MIN_EVIDENCE_BODY_BYTES - 1] {
            let err = resolve(&format!("{FULL}evidence:\n  max_body_bytes: {nonsense}\n"))
                .expect_err("a cap nothing fits under")
                .to_string();
            assert!(err.contains("evidence.max_body_bytes"), "{err}");
        }
    }

    #[test]
    fn a_malformed_evidence_allowlist_is_refused_at_startup() {
        // Otherwise it is an allowlist matching nothing: every confined account starts
        // denying every caller, and the file that did it looks fine.
        let yaml = format!("{FULL}evidence:\n  allowed_hosts: ['https://evidence.example/v1']\n");
        let env: HashMap<String, String> = HashMap::new();
        let err = Config::from_yaml(&yaml)
            .unwrap()
            .resolve(&|name| env.get(name).cloned())
            .unwrap_err()
            .to_string();
        assert!(err.contains("evidence.allowed_hosts"), "{err}");
    }
}
