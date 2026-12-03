-- The control-plane state the end-to-end suite runs against.
--
-- Ids are fixed so the suite can name them without a round trip, and so a failing run
-- can be inspected by hand afterwards. Everything here is what the control plane's
-- console would write; see `apps/gateway/tests/fixtures/control-plane-contract.sql` for
-- the relations.
--
-- Salts are the per-service-account secrets; the suite derives each client's
-- access/secret key pair from them the way the console would.

TRUNCATE gateway_policy_rules, gateway_buckets, gateway_service_accounts;

INSERT INTO gateway_service_accounts (id, workspace_id, salt, enabled) VALUES
    -- Full access to `photos` and the external buckets, read-only on `archive`.
    ('11111111-1111-4111-8111-111111111111', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-full', TRUE),
    -- Read and list `photos` and `outsourced`, nothing else.
    ('22222222-2222-4222-8222-222222222222', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-readonly', TRUE),
    -- A credential with no grants at all.
    ('33333333-3333-4333-8333-333333333333', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-none', TRUE),
    -- Another tenant, with full access to *its own* bucket called `photos`.
    ('44444444-4444-4444-8444-444444444444', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'salt-other', TRUE),
    -- Issued, then switched off.
    ('55555555-5555-4555-8555-555555555555', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-disabled', FALSE),
    -- Confined in simple mode: admitted only while its caller presents the expected
    -- evidence digest (ADR-001 §8). Its conditions are on the grants, below.
    ('66666666-6666-4666-8666-666666666666', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-confined', TRUE),
    -- A confined account whose condition the policy engine cannot evaluate: `glob` with
    -- a `:` in the pattern, which regorus' matcher rejects. The API's schema refuses to
    -- save one, so it is written straight into the read interface here — this is the
    -- shape that used to answer 500 InternalError instead of denying (SUP-123).
    ('77777777-7777-4777-8777-777777777777', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-broken', TRUE),
    -- Everything the full account has on the lock buckets **except** `lock_bypass`. The
    -- control for every bypass case: a caller that may write, delete and set locks, and
    -- still cannot relax a GOVERNANCE retention (ADR-002 §4).
    ('12121212-1212-4212-8212-121212121212', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-vault-writer', TRUE);

-- Confined in advanced mode: the tenant's own Rego, compiled by the gateway and ANDed
-- with the built-in model. The module is the one the console's template generates.
INSERT INTO gateway_service_accounts (id, workspace_id, salt, enabled, confinement_mode, confinement_rego) VALUES
    ('88888888-8888-4888-8888-888888888888', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-advanced', TRUE, 'advanced',
     E'package sa_policy\n\nimport future.keywords\n\ndefault allow = false\n\nexpected_digests := [\n\t"sha256:9f2c4e1a"\n]\n\nallow {\n\tinput.evidence.evidenceDigest in expected_digests\n\tinput.action != "delete"\n}\n');

INSERT INTO gateway_buckets (id, workspace_id, name, mode, created_at) VALUES
    ('a0000000-0000-4000-8000-000000000001', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'photos', 'internal', '2026-09-01T10:00:00Z'),
    ('a0000000-0000-4000-8000-000000000002', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'archive', 'internal', '2026-09-02T11:00:00Z'),
    -- In the workspace, granted to nobody: it must never appear in a listing.
    ('a0000000-0000-4000-8000-000000000003', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'ungranted', 'internal', '2026-09-03T12:00:00Z'),
    -- The other tenant's bucket, deliberately sharing the name `photos`.
    ('b0000000-0000-4000-8000-000000000001', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'photos', 'internal', '2026-09-04T13:00:00Z');

-- A bucket created with Object Lock on and a 365-day retention ceiling (ADR-002 §10,
-- §6.1). Only a bucket created this way has locking: the flag cannot be turned on
-- afterwards, which is why the suite needs a separate bucket rather than a setup step.
INSERT INTO gateway_buckets (id, workspace_id, name, mode, created_at, object_lock_enabled, max_retention_days) VALUES
    ('a0000000-0000-4000-8000-000000000004', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'vault', 'internal', '2026-09-05T14:00:00Z', TRUE, 365);

-- The external buckets are not here: their rows carry credentials sealed under the master
-- key this run generated, so `bootstrap-external.mjs` emits them and `run.sh` applies
-- them after this file. Their ids live in `src/external-fixture.mjs` and are granted
-- below — a grant is just a row, and it does not care whether the bucket exists yet.

-- Grants, as the control plane materializes them: one rule per (account, bucket, action),
-- over the bucket id, with `**` so nested keys are covered.
INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '11111111-1111-4111-8111-111111111111', '/s3/a0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['read', 'write', 'delete', 'list']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '11111111-1111-4111-8111-111111111111', '/s3/a0000000-0000-4000-8000-000000000002/**', action, 'allow'
FROM unnest(ARRAY['read', 'list']) AS action;

-- The lock actions on `photos`, which has **no** Object Lock. A grant is independent of
-- the bucket's flag (ADR-002 §8), and this is what lets the suite see the answer a lock
-- verb gives on an ordinary bucket — `ObjectLockConfigurationNotFoundError`, or
-- `InvalidRequest` — rather than the `AccessDenied` it would get for want of the grant.
INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '11111111-1111-4111-8111-111111111111', '/s3/a0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['lock_read', 'lock_write']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '22222222-2222-4222-8222-222222222222', '/s3/a0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['read', 'list']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '44444444-4444-4444-8444-444444444444', '/s3/b0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['read', 'write', 'delete', 'list']) AS action;

-- `vault`: the full account gets the ordinary four plus the three lock actions; the
-- read-only account gets the ordinary read and list and *no* lock action, which is how the
-- suite tells "refused for want of lock_read" apart from "refused for want of read"
-- (ADR-002 §8). Nobody is granted `lock_bypass` except the full account.
INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '11111111-1111-4111-8111-111111111111', '/s3/a0000000-0000-4000-8000-000000000004/**', action, 'allow'
FROM unnest(ARRAY['read', 'write', 'delete', 'list', 'lock_read', 'lock_write', 'lock_bypass']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '22222222-2222-4222-8222-222222222222', '/s3/a0000000-0000-4000-8000-000000000004/**', action, 'allow'
FROM unnest(ARRAY['read', 'write', 'list']) AS action;

-- The three lock buckets, one per bucket mode: `vault` (internal, above),
-- `outsourced-vault` (external) and `sealed-vault` (external-encrypted). ADR-002 §9
-- offers Object Lock on all three and the enforcement suite runs against all three, so
-- both accounts are granted on each — the full one with `lock_bypass`, the vault writer
-- with everything but.
INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '11111111-1111-4111-8111-111111111111', object, action, 'allow'
FROM unnest(ARRAY[
        '/s3/c0000000-0000-4000-8000-000000000004/**',
        '/s3/c0000000-0000-4000-8000-000000000005/**'
     ]) AS object,
     unnest(ARRAY['read', 'write', 'delete', 'list', 'lock_read', 'lock_write', 'lock_bypass']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '12121212-1212-4212-8212-121212121212', object, action, 'allow'
FROM unnest(ARRAY[
        '/s3/a0000000-0000-4000-8000-000000000004/**',
        '/s3/c0000000-0000-4000-8000-000000000004/**',
        '/s3/c0000000-0000-4000-8000-000000000005/**'
     ]) AS object,
     unnest(ARRAY['read', 'write', 'delete', 'list', 'lock_read', 'lock_write']) AS action;

-- A rule the disabled account would use if it were not disabled. The control plane's own
-- view filters these out; the gateway refuses the account before it ever looks.
INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '55555555-5555-4555-8555-555555555555', '/s3/a0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['read', 'list']) AS action;

-- The same grants on the external buckets, so the suite proves that routing decides
-- where the bytes go and never who may reach them.
INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '11111111-1111-4111-8111-111111111111', object, action, 'allow'
FROM unnest(ARRAY[
        '/s3/c0000000-0000-4000-8000-000000000001/**',
        '/s3/c0000000-0000-4000-8000-000000000002/**',
        '/s3/c0000000-0000-4000-8000-000000000003/**'
     ]) AS object,
     unnest(ARRAY['read', 'write', 'delete', 'list']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '22222222-2222-4222-8222-222222222222', '/s3/c0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['read', 'list']) AS action;

-- The two lock-enabled external buckets (`vault-external`, `vault-sealed`), granted the
-- same way `vault` is: the lock surface has to answer identically whichever mode a
-- customer picked, and granting them differently would hide a mode-specific refusal
-- behind a mode-specific grant.
INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '11111111-1111-4111-8111-111111111111', object, action, 'allow'
FROM unnest(ARRAY[
        '/s3/c0000000-0000-4000-8000-000000000004/**',
        '/s3/c0000000-0000-4000-8000-000000000005/**'
     ]) AS object,
     unnest(ARRAY['read', 'write', 'delete', 'list', 'lock_read', 'lock_write', 'lock_bypass']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '22222222-2222-4222-8222-222222222222', object, action, 'allow'
FROM unnest(ARRAY[
        '/s3/c0000000-0000-4000-8000-000000000004/**',
        '/s3/c0000000-0000-4000-8000-000000000005/**'
     ]) AS object,
     unnest(ARRAY['read', 'write', 'list']) AS action;


-- ---------------------------------------------------------------------------
-- Caller confinement (ADR-001 §8). Grants are the same rows as any other; what makes
-- them confined is the `conditions` column.

-- Simple mode: the conditions the console generates from a pasted digest.
INSERT INTO gateway_policy_rules (subject, object, action, effect, conditions)
SELECT '66666666-6666-4666-8666-666666666666', '/s3/a0000000-0000-4000-8000-000000000001/**', action, 'allow',
       '{"evidenceDigest": {"one_of": ["sha256:9f2c4e1a"]}}'::jsonb
FROM unnest(ARRAY['read', 'write', 'list']) AS action;

-- The unevaluable condition, on `photos` only. `archive` is granted to the same account
-- with no conditions at all: one broken rule must cost that account the bucket it is on
-- and nothing else.
INSERT INTO gateway_policy_rules (subject, object, action, effect, conditions)
SELECT '77777777-7777-4777-8777-777777777777', '/s3/a0000000-0000-4000-8000-000000000001/**', action, 'allow',
       '{"evidenceDigest": {"glob": "sha256:*"}}'::jsonb
FROM unnest(ARRAY['read', 'list']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '77777777-7777-4777-8777-777777777777', '/s3/a0000000-0000-4000-8000-000000000002/**', action, 'allow'
FROM unnest(ARRAY['read', 'list']) AS action;

-- Advanced mode: the grants carry no conditions — the account's module is what confines
-- it, and the gateway ANDs the two.
INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '88888888-8888-4888-8888-888888888888', '/s3/a0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['read', 'write', 'delete', 'list']) AS action;
