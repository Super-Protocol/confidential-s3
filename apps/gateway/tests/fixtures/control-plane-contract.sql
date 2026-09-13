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
-- account admits an unattested caller, which is the documented default.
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
    action     TEXT NOT NULL CHECK (action IN ('read', 'write', 'delete', 'list')),
    effect     TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow')),
    conditions JSONB,
    PRIMARY KEY (subject, object, action)
);

CREATE INDEX IF NOT EXISTS gateway_buckets_workspace_idx ON gateway_buckets (workspace_id);
