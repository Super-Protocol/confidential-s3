//! Reads of the control-plane read interface, cached.
//!
//! The gateway sees three relations and nothing else — `gateway_service_accounts`,
//! `gateway_buckets`, `gateway_policy_rules` — which the control plane exposes as views
//! over its own tables. These queries are the whole of the data plane's coupling to the
//! control-plane schema. `apps/gateway/tests/fixtures/control-plane-contract.sql` is the
//! same interface standing alone, for tests.
//!
//! `gateway_buckets` also carries the registered back storage an external bucket routes
//! to, credentials still sealed under the app master key, and the wrapped KEK of an
//! encrypted one. Both are opened here and nowhere else, each into its own cache — so the
//! bucket records the rest of the gateway passes around carry no key material at all.
//!
//! The object index an encrypted bucket is served from lives in [`crate::objects`]. It is
//! the one relation the data plane writes, and the one it does not cache.
//!
//! Every lookup goes through a moka cache whose entries — including "no such thing" —
//! expire after `ttl`. Caching negatives matters as much as caching hits: without it a
//! client looping on a revoked credential turns every retry into a database round trip.
//!
//! The TTL is also how long a console change takes to reach the data plane.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use moka::future::Cache;
use sqlx::postgres::{PgPoolOptions, PgRow};
use sqlx::{PgPool, Row};

use gateway_auth::iam::{BucketStore, ServiceAccount, ServiceAccountStore};
use gateway_core::sealed::{open, MasterKey, SealPurpose};
use gateway_core::{Bucket, BucketLock, BucketMode, GatewayError};
use gateway_crypto::BucketKek;
use gateway_policy::{PolicyRule, PolicyStore};
use gateway_proxy::{BackStorage, BackStorageStore};

/// Postgres rows render their timestamps to exactly the form `ListBuckets` needs, so the
/// gateway never has to carry a date library.
pub(crate) const ISO8601: &str = r#"YYYY-MM-DD"T"HH24:MI:SS.MS"Z""#;

/// Every column the data plane reads out of `gateway_buckets`, in one place so the two
/// queries that read it cannot drift apart — and so `gateway-views.spec.ts` in the control
/// plane has one list to assert the real view against.
///
/// The object-lock columns are ADR-002. The default retention rule is *not* among them:
/// it is mutable through `PUT ?object-lock`, and reading it from a TTL-cached bucket
/// record would mean a rule set by one request is invisible to the `GET` after it. It is
/// read from [`crate::object_lock`] instead, uncached, like everything else the data plane
/// writes.
pub(crate) const BUCKET_COLUMNS: &str = "id, name, workspace_id, mode, back_storage_id, \
     backend_bucket, object_lock_enabled, max_retention_days, \
     to_char(created_at AT TIME ZONE 'UTC', '{ISO8601}') AS created_at";

#[derive(Debug, Clone)]
pub struct StoreConfig {
    pub database_url: String,
    pub max_connections: u32,
    pub ttl: Duration,
    pub max_entries: u64,
    pub connect_timeout: Duration,
    /// Opens the sealed back-storage credentials. The same key the control plane sealed
    /// them with — a deployment where the two differ has unreadable external buckets.
    pub master_key: MasterKey,
}

/// The gateway's read-only view of the control plane.
pub struct PostgresControlPlane {
    pub(crate) pool: PgPool,
    pub(crate) master_key: MasterKey,
    service_accounts: Cache<String, Option<Arc<ServiceAccount>>>,
    buckets_by_name: Cache<(String, String), Option<Arc<Bucket>>>,
    buckets_by_workspace: Cache<String, Arc<Vec<Arc<Bucket>>>>,
    /// Keyed by bucket id, kept apart from the bucket caches: a credential belongs only
    /// in the one place that needs it, which is the proxy resolving a route.
    back_storages: Cache<String, Arc<BackStorage>>,
    /// Keyed by bucket id, kept apart for the same reason: only the code sealing or
    /// opening an object's bytes ever holds a key.
    pub(crate) bucket_keks: Cache<String, Arc<BucketKek>>,
    policies: Cache<String, Arc<Vec<PolicyRule>>>,
    /// Advanced-mode Rego modules, keyed by service account. Its own cache because most
    /// accounts have none and the negative answer is the one worth keeping cheap.
    policy_modules: Cache<String, Option<Arc<String>>>,
}

impl std::fmt::Debug for PostgresControlPlane {
    /// The connection string carries the database password, and the cache holds opened
    /// backend credentials; neither must ever be printable.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresControlPlane")
            .finish_non_exhaustive()
    }
}

impl PostgresControlPlane {
    pub async fn connect(config: &StoreConfig) -> Result<Self, GatewayError> {
        let pool = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .acquire_timeout(config.connect_timeout)
            .connect(&config.database_url)
            .await
            .map_err(|e| {
                // The URL is not interpolated: it holds the database password.
                GatewayError::Config(format!(
                    "cannot connect to the control-plane database: {}",
                    e
                ))
            })?;

        Ok(Self::with_pool(
            pool,
            config.ttl,
            config.max_entries,
            config.master_key.clone(),
        ))
    }

    pub fn with_pool(pool: PgPool, ttl: Duration, max_entries: u64, master_key: MasterKey) -> Self {
        // A closure cannot be generic over the cache's value type, so the builder is
        // spelled out once per cache.
        macro_rules! cache {
            () => {
                Cache::builder()
                    .time_to_live(ttl)
                    .max_capacity(max_entries)
                    .build()
            };
        }
        Self {
            pool,
            master_key,
            service_accounts: cache!(),
            buckets_by_name: cache!(),
            buckets_by_workspace: cache!(),
            back_storages: cache!(),
            bucket_keks: cache!(),
            policies: cache!(),
            policy_modules: cache!(),
        }
    }

    /// Fail fast at startup rather than on the first client request.
    pub async fn ping(&self) -> Result<(), GatewayError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(store_error)
    }

    async fn load_service_account(
        &self,
        sa_id: &str,
    ) -> Result<Option<Arc<ServiceAccount>>, GatewayError> {
        let row = sqlx::query(
            "SELECT id, workspace_id, salt, enabled FROM gateway_service_accounts WHERE id = $1",
        )
        .bind(sa_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;

        Ok(row.map(|row| {
            Arc::new(ServiceAccount {
                id: row.get("id"),
                workspace_id: row.get("workspace_id"),
                salt: row.get("salt"),
                enabled: row.get("enabled"),
            })
        }))
    }

    async fn load_bucket(
        &self,
        workspace_id: &str,
        name: &str,
    ) -> Result<Option<Arc<Bucket>>, GatewayError> {
        let row = sqlx::query(&bucket_query("WHERE workspace_id = $1 AND name = $2"))
            .bind(workspace_id)
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;

        row.map(bucket_from_row).transpose()
    }

    async fn load_workspace_buckets(
        &self,
        workspace_id: &str,
    ) -> Result<Arc<Vec<Arc<Bucket>>>, GatewayError> {
        let rows = sqlx::query(&bucket_query("WHERE workspace_id = $1 ORDER BY name"))
            .bind(workspace_id)
            .fetch_all(&self.pool)
            .await
            .map_err(store_error)?;

        rows.into_iter()
            .map(bucket_from_row)
            .collect::<Result<Vec<_>, _>>()
            .map(Arc::new)
    }

    /// The registered backend an external bucket routes to, credentials opened.
    ///
    /// A bucket whose backend columns are NULL is an internal one (or a row the control
    /// plane left half-written); either way there is nothing to route to, and answering
    /// with the internal engine instead would put one tenant's bytes in shared storage.
    async fn load_back_storage(&self, bucket_id: &str) -> Result<Arc<BackStorage>, GatewayError> {
        let row = sqlx::query(
            "SELECT endpoint, region, force_path_style, access_key_id_enc, secret_access_key_enc \
             FROM gateway_buckets WHERE id = $1",
        )
        .bind(bucket_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?
        .ok_or_else(|| GatewayError::NoSuchBucket(bucket_id.to_string()))?;

        let endpoint: Option<String> = row.get("endpoint");
        let region: Option<String> = row.get("region");
        let access_key_id_enc: Option<String> = row.get("access_key_id_enc");
        let secret_access_key_enc: Option<String> = row.get("secret_access_key_enc");

        let (endpoint, region, access_key_id_enc, secret_access_key_enc) =
            match (endpoint, region, access_key_id_enc, secret_access_key_enc) {
                (Some(endpoint), Some(region), Some(access), Some(secret)) => {
                    (endpoint, region, access, secret)
                }
                _ => {
                    return Err(GatewayError::Backend(format!(
                        "bucket '{}' has no registered back storage",
                        bucket_id
                    )))
                }
            };

        Ok(Arc::new(BackStorage {
            endpoint,
            region,
            // NULL is impossible through the view (the column is NOT NULL on the table),
            // but path style is the safe default: every S3-compatible service supports
            // it, while virtual-host addressing needs DNS the backend may not have.
            force_path_style: row.try_get("force_path_style").unwrap_or(true),
            access_key_id: open(
                &self.master_key,
                SealPurpose::BackStorageAccessKeyId,
                &access_key_id_enc,
            )?,
            secret_access_key: open(
                &self.master_key,
                SealPurpose::BackStorageSecretAccessKey,
                &secret_access_key_enc,
            )?,
        }))
    }

    async fn load_policies(&self, sa_id: &str) -> Result<Arc<Vec<PolicyRule>>, GatewayError> {
        let rows = sqlx::query(
            "SELECT subject, object, action, effect, conditions::text AS conditions \
             FROM gateway_policy_rules WHERE subject = $1",
        )
        .bind(sa_id)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;

        let rules = rows
            .into_iter()
            .map(|row| {
                let conditions: Option<String> = row.get("conditions");
                let conditions = conditions
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(|e| {
                        GatewayError::Policy(format!("unreadable policy conditions: {}", e))
                    })?;
                Ok(PolicyRule {
                    subject: row.get("subject"),
                    object: row.get("object"),
                    action: row.get("action"),
                    effect: row.get("effect"),
                    conditions,
                })
            })
            .collect::<Result<Vec<_>, GatewayError>>()?;

        Ok(Arc::new(rules))
    }

    /// The tenant's own Rego module, for an account confined in advanced mode.
    ///
    /// Simple mode never appears here: its `conditions` travel with the rules, because
    /// they are data the built-in model interprets rather than a module to compile.
    ///
    /// Kept out of [`Self::load_service_account`] and cached separately even though both
    /// read the same view: the identity record is on the path of every request, and a
    /// module is up to 64 KiB of Rego that almost no account has. The `None` answer is
    /// cached too — without it, every request by an unconfined account would cost a
    /// round trip to learn something that never changes.
    async fn load_tenant_rego(&self, sa_id: &str) -> Result<Option<Arc<String>>, GatewayError> {
        let row = sqlx::query(
            "SELECT confinement_rego FROM gateway_service_accounts \
             WHERE id = $1 AND confinement_mode = 'advanced'",
        )
        .bind(sa_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;

        Ok(row
            .and_then(|row| row.get::<Option<String>, _>("confinement_rego"))
            .map(Arc::new))
    }
}

#[async_trait]
impl ServiceAccountStore for PostgresControlPlane {
    async fn resolve_sa(&self, sa_id: &str) -> Result<Arc<ServiceAccount>, GatewayError> {
        let key = sa_id.to_string();
        let found = self
            .service_accounts
            .try_get_with(key, self.load_service_account(sa_id))
            .await
            .map_err(unwrap_cached)?;

        match found {
            // A disabled account is refused here, with the same error an unknown one
            // gets, so the data plane cannot be used to tell them apart.
            Some(sa) if sa.enabled => Ok(sa),
            _ => Err(GatewayError::InvalidAccessKey),
        }
    }
}

#[async_trait]
impl BucketStore for PostgresControlPlane {
    async fn resolve_bucket(
        &self,
        workspace_id: &str,
        name: &str,
    ) -> Result<Arc<Bucket>, GatewayError> {
        let key = (workspace_id.to_string(), name.to_string());
        self.buckets_by_name
            .try_get_with(key, self.load_bucket(workspace_id, name))
            .await
            .map_err(unwrap_cached)?
            .ok_or_else(|| GatewayError::NoSuchBucket(name.to_string()))
    }

    async fn list_buckets(&self, workspace_id: &str) -> Result<Vec<Arc<Bucket>>, GatewayError> {
        let buckets = self
            .buckets_by_workspace
            .try_get_with(
                workspace_id.to_string(),
                self.load_workspace_buckets(workspace_id),
            )
            .await
            .map_err(unwrap_cached)?;
        Ok(buckets.as_ref().clone())
    }
}

#[async_trait]
impl BackStorageStore for PostgresControlPlane {
    async fn resolve_back_storage(
        &self,
        bucket_id: &str,
    ) -> Result<Arc<BackStorage>, GatewayError> {
        self.back_storages
            .try_get_with(bucket_id.to_string(), self.load_back_storage(bucket_id))
            .await
            .map_err(unwrap_cached)
    }
}

#[async_trait]
impl PolicyStore for PostgresControlPlane {
    async fn rules_for_subject(&self, subject: &str) -> Result<Vec<PolicyRule>, GatewayError> {
        let rules = self
            .policies
            .try_get_with(subject.to_string(), self.load_policies(subject))
            .await
            .map_err(unwrap_cached)?;
        Ok(rules.as_ref().clone())
    }

    async fn tenant_rego(&self, subject: &str) -> Result<Option<String>, GatewayError> {
        let module = self
            .policy_modules
            .try_get_with(subject.to_string(), self.load_tenant_rego(subject))
            .await
            .map_err(unwrap_cached)?;
        Ok(module.map(|rego| rego.as_ref().clone()))
    }
}

/// `SELECT <the bucket columns> FROM gateway_buckets <tail>`, with the date format
/// interpolated into the column list.
fn bucket_query(tail: &str) -> String {
    format!(
        "SELECT {} FROM gateway_buckets {}",
        BUCKET_COLUMNS.replace("{ISO8601}", ISO8601),
        tail
    )
}

fn bucket_from_row(row: PgRow) -> Result<Arc<Bucket>, GatewayError> {
    let mode: String = row.get("mode");
    let mode = BucketMode::parse(&mode).ok_or_else(|| {
        // A mode the gateway does not know is not a mode it can serve safely.
        GatewayError::Store(format!("unknown bucket mode '{}'", mode))
    })?;

    Ok(Arc::new(Bucket {
        id: row.get("id"),
        name: row.get("name"),
        workspace_id: row.get("workspace_id"),
        mode,
        back_storage_id: row.get("back_storage_id"),
        backend_bucket: row.get("backend_bucket"),
        created_at: row.get("created_at"),
        lock: BucketLock {
            // Settable only at creation (ADR-002 §10). A NULL cannot reach here through
            // the view — the column is NOT NULL DEFAULT false — but defaulting to `false`
            // is the only safe reading anyway: the alternative is a bucket the gateway
            // believes is locked while the control plane never recorded it.
            enabled: row.try_get("object_lock_enabled").unwrap_or(false),
            // Read per request from the retention store, not from this cached record: a
            // rule set through `PUT ?object-lock` has to be visible to the `GET` after it.
            default_retention: None,
            max_retention_days: row
                .get::<Option<i32>, _>("max_retention_days")
                .map(|days| days as u32),
        },
    }))
}

/// Database failures are transport failures: a 503 the client may retry, never a denial.
pub(crate) fn store_error(err: sqlx::Error) -> GatewayError {
    tracing::error!(error = %err, "control-plane query failed");
    GatewayError::Store(err.to_string())
}

/// moka hands a failed initializer back as an `Arc`, shared by every caller that waited
/// on it. Rebuild the variant so callers can still match on it.
pub(crate) fn unwrap_cached(err: Arc<GatewayError>) -> GatewayError {
    match err.as_ref() {
        GatewayError::Store(detail) => GatewayError::Store(detail.clone()),
        GatewayError::Policy(detail) => GatewayError::Policy(detail.clone()),
        GatewayError::Backend(detail) => GatewayError::Backend(detail.clone()),
        GatewayError::Config(detail) => GatewayError::Config(detail.clone()),
        GatewayError::NoSuchBucket(name) => GatewayError::NoSuchBucket(name.clone()),
        GatewayError::NoSuchUpload(id) => GatewayError::NoSuchUpload(id.clone()),
        other => GatewayError::Store(other.to_string()),
    }
}
