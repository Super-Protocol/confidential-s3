-- The control-plane read interface the S3 data plane depends on, as a standalone
-- implementation for tests and local runs.
--
-- The real objects are three VIEWS created by the control plane's migrations
-- (`apps/api`), over its own tables. The gateway holds SELECT on these and nothing else,
-- so a compromised data plane cannot read a password hash, and the shape the gateway
-- depends on is decoupled from how the control plane lays its tables out.
--
-- This file creates the same three relations as plain tables, so that the gateway's
-- integration tests and `tests/e2e` can run against a real PostgreSQL without the
-- control plane existing. It is a test double for one interface, never a deployment
-- artefact: nothing outside `apps/gateway/**` and `tests/e2e/**` applies it.
--
-- The object index at the end is the exception to "views": it is the one relation the
-- gateway *writes*, so it is the control plane's own tables it writes to, and the
-- definitions below are copies of them rather than of a view.
--
-- Keep the columns, names and types below identical to the control plane's views. They
-- are the contract; the gateway's queries live in
-- `apps/gateway/crates/gateway-store/src/control_plane.rs`. The control plane's
-- `gateway-views` integration suite asserts this file's column set against the real
-- views, so the two cannot drift silently — which is how `gateway_buckets` once shipped
-- without the `created_at` the gateway selects.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Identity. `salt` is what the caller's secret key is derived from (ADR-001 §2).
-- A disabled account must still appear here; the gateway refuses it itself, with the
-- same error an unknown one gets.
--
-- The confinement columns are the gatekeeper stage's (ADR-001 §8); NULL means the
-- account is unconfined, admitting any client, which is the documented default.
-- `confinement_rego` is the tenant's own module in advanced mode, compiled by the
-- gateway and evaluated alongside the built-in one; simple mode leaves it NULL and
-- travels as the `conditions` column of `gateway_policy_rules` instead.
CREATE TABLE IF NOT EXISTS gateway_service_accounts (
    id               TEXT PRIMARY KEY,
    workspace_id     TEXT NOT NULL,
    salt             TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    confinement_mode TEXT,
    confinement_rego TEXT
);

-- Buckets, with the external backend joined in (NULL for internal buckets).
--
-- `created_at` is what `ListBuckets` renders as `<CreationDate>`; the AWS SDKs fail to
-- parse a listing without it.
--
-- The backend columns are the whole of what external mode routes on: `backend_bucket` is
-- the bucket's name on the registered storage, and the two `…_enc` columns are its
-- credentials sealed under the app master key (docs/contracts/control-plane-state.md).
-- The gateway opens them; the view never decrypts.
--
-- `object_lock_enabled` and `max_retention_days` are ADR-002. The bucket's *default
-- retention rule* is not here on purpose: it is mutable through `PUT ?object-lock`, and
-- this view is cached for the control-plane TTL, so the gateway reads the rule from
-- `object_lock_rules` below instead.
CREATE TABLE IF NOT EXISTS gateway_buckets (
    id                    TEXT PRIMARY KEY,
    workspace_id          TEXT NOT NULL,
    name                  TEXT NOT NULL,
    mode                  TEXT NOT NULL
        CHECK (mode IN ('internal', 'external', 'external_encrypted')),
    backend_bucket        TEXT,
    back_storage_id       TEXT,
    wrapped_kek           TEXT,
    endpoint              TEXT,
    region                TEXT,
    force_path_style      BOOLEAN,
    access_key_id_enc     TEXT,
    secret_access_key_enc TEXT,
    object_lock_enabled   BOOLEAN NOT NULL DEFAULT FALSE,
    max_retention_days    INTEGER,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, name)
);

-- Authorization, already in the shape `contracts/policy/rule.schema.json` describes.
--
-- One row per (service account, bucket, action). A bucket grant materializes as
-- `object = '/s3/<bucket id>/**'` — a double star, because the model matches with `/` as
-- a glob delimiter and `/s3/<id>/*` would cover `a.jpg` while silently refusing
-- `2026/a.jpg`. Confinement (ADR-001 §8) rides along in `conditions`: NULL means the
-- grant admits an unattested caller, which is the documented default.
--
-- No rows for a service account means no access at all: the model is default-deny.
CREATE TABLE IF NOT EXISTS gateway_policy_rules (
    subject    TEXT NOT NULL,
    object     TEXT NOT NULL,
    action     TEXT NOT NULL CHECK (
                   action IN ('read', 'write', 'delete', 'list',
                              'lock_read', 'lock_write', 'lock_bypass')
               ),
    effect     TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow')),
    conditions JSONB,
    PRIMARY KEY (subject, object, action)
);

CREATE INDEX IF NOT EXISTS gateway_buckets_workspace_idx ON gateway_buckets (workspace_id);


-- ---------------------------------------------------------------------------
-- The object index of ADR-001 §5, as the control plane's migrations create it.
--
-- Not a view: this is the one thing the gateway writes. An external-encrypted bucket's
-- backend holds opaque keys and ciphertext, so these rows — names, sizes, chunk map,
-- wrapped DEK — are the only record of what the bucket contains, and `ListObjectsV2` is
-- answered from here.
--
-- Keep these in step with `apps/api/src/migrations/*-ControlPlaneSchema.js` and
-- `*-EncryptedObjectIndex.js`; the `gateway-views` integration suite asserts it. The
-- `buckets` foreign key is the one thing dropped — there is no `buckets` table here, and
-- the cascade it provides is the control plane's concern, not the data plane's.

CREATE TABLE IF NOT EXISTS encrypted_objects (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    bucket_id     UUID NOT NULL,
    object_key    TEXT NOT NULL,
    backend_key   TEXT NOT NULL,
    size          BIGINT NOT NULL,
    content_type  TEXT,
    etag          TEXT NOT NULL,
    chunk_size    INTEGER NOT NULL,
    wrapped_dek   TEXT NOT NULL,
    user_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    parts         JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT encrypted_objects_key_uq UNIQUE (bucket_id, object_key),
    CONSTRAINT encrypted_objects_backend_key_uq UNIQUE (bucket_id, backend_key)
);

-- text_pattern_ops so prefix listing uses the index whatever the database collation.
CREATE INDEX IF NOT EXISTS encrypted_objects_prefix_idx
    ON encrypted_objects (bucket_id, object_key text_pattern_ops);

CREATE TABLE IF NOT EXISTS encrypted_uploads (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    bucket_id         UUID NOT NULL,
    object_key        TEXT NOT NULL,
    backend_key       TEXT NOT NULL,
    backend_upload_id TEXT NOT NULL,
    chunk_size        INTEGER NOT NULL,
    wrapped_dek       TEXT NOT NULL,
    content_type      TEXT,
    user_metadata     JSONB NOT NULL DEFAULT '{}'::jsonb,
    next_slot         INTEGER NOT NULL DEFAULT 1,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS encrypted_uploads_bucket_idx
    ON encrypted_uploads (bucket_id, object_key text_pattern_ops);

CREATE TABLE IF NOT EXISTS encrypted_upload_parts (
    upload_id    UUID NOT NULL REFERENCES encrypted_uploads (id) ON DELETE CASCADE,
    part_number  INTEGER NOT NULL CHECK (part_number BETWEEN 1 AND 10000),
    slot         INTEGER NOT NULL,
    plain_size   BIGINT NOT NULL,
    backend_etag TEXT NOT NULL,
    etag         TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (upload_id, part_number)
);


-- ---------------------------------------------------------------------------
-- The Object Lock store of ADR-002, as the control plane's migrations create it.
--
-- Also not views: `PUT ?retention`, `PUT ?legal-hold` and `PUT ?object-lock` are S3 verbs,
-- so a lock can be created without the console ever being involved and the gateway has to
-- write these. Rows exist **only while an object is locked**, which is what keeps
-- `internal` and `external` buckets out of needing the per-object index that only
-- `external_encrypted` has.
--
-- Keep these in step with `apps/api/src/migrations/*-ObjectLock.js`; the `gateway-views`
-- integration suite asserts it. The `buckets` foreign keys are dropped here for the same
-- reason the object index drops its own: there is no `buckets` table in this double.

CREATE TABLE IF NOT EXISTS object_retention (
    bucket_id    UUID NOT NULL,
    object_key   TEXT NOT NULL,
    mode         TEXT CHECK (mode IN ('GOVERNANCE', 'COMPLIANCE')),
    retain_until TIMESTAMPTZ,
    legal_hold   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (bucket_id, object_key),
    CONSTRAINT object_retention_mode_with_date
        CHECK ((mode IS NULL) = (retain_until IS NULL)),
    CONSTRAINT object_retention_not_empty
        CHECK (mode IS NOT NULL OR legal_hold)
);

CREATE TABLE IF NOT EXISTS object_lock_rules (
    bucket_id  UUID PRIMARY KEY,
    mode       TEXT NOT NULL CHECK (mode IN ('GOVERNANCE', 'COMPLIANCE')),
    days       INTEGER CHECK (days > 0),
    years      INTEGER CHECK (years > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT object_lock_rules_days_xor_years
        CHECK ((days IS NULL) <> (years IS NULL))
);

-- Keyed by the client-visible upload id, never by the object name: an intent keyed by
-- name outlives the upload that made it, and the next completion on that key inherits a
-- lock it never asked for. See the migration's own note.
CREATE TABLE IF NOT EXISTS object_lock_upload_intents (
    upload_id    TEXT NOT NULL,
    bucket_id    UUID NOT NULL,
    object_key   TEXT NOT NULL,
    mode         TEXT CHECK (mode IN ('GOVERNANCE', 'COMPLIANCE')),
    retain_until TIMESTAMPTZ,
    legal_hold   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Keyed by bucket as well as id: on `external` the tenant owns the backend and so the
    -- ids it mints, and one unique only within that backend must not collide across
    -- buckets.
    PRIMARY KEY (bucket_id, upload_id),
    CONSTRAINT object_lock_upload_intents_mode_with_date
        CHECK ((mode IS NULL) = (retain_until IS NULL))
);
