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
    ('55555555-5555-4555-8555-555555555555', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'salt-disabled', FALSE);

INSERT INTO gateway_buckets (id, workspace_id, name, mode, created_at) VALUES
    ('a0000000-0000-4000-8000-000000000001', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'photos', 'internal', '2026-09-01T10:00:00Z'),
    ('a0000000-0000-4000-8000-000000000002', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'archive', 'internal', '2026-09-02T11:00:00Z'),
    -- In the workspace, granted to nobody: it must never appear in a listing.
    ('a0000000-0000-4000-8000-000000000003', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'ungranted', 'internal', '2026-09-03T12:00:00Z'),
    -- The other tenant's bucket, deliberately sharing the name `photos`.
    ('b0000000-0000-4000-8000-000000000001', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'photos', 'internal', '2026-09-04T13:00:00Z');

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

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '22222222-2222-4222-8222-222222222222', '/s3/a0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['read', 'list']) AS action;

INSERT INTO gateway_policy_rules (subject, object, action, effect)
SELECT '44444444-4444-4444-8444-444444444444', '/s3/b0000000-0000-4000-8000-000000000001/**', action, 'allow'
FROM unnest(ARRAY['read', 'write', 'delete', 'list']) AS action;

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
