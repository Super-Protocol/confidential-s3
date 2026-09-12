import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import type TestAgent from 'supertest/lib/agent';
import { DataSource } from 'typeorm';
import { AppModule } from '../src/app.module';
import { BootstrapService } from '../src/bootstrap/bootstrap.service';

export const ADMIN_EMAIL = 'admin@example.com';
export const BOOTSTRAP_TOKEN = 'bootstrap-token-for-tests';
export const ADMIN_PASSWORD = 'admin-password-1';

const DEFAULT_DATABASE_URL = 'postgres://postgres:postgres@localhost:55432/confidential_s3_test';

/** Tables in an order that does not matter — TRUNCATE ... CASCADE handles the graph. */
const TABLES = [
  'encrypted_objects',
  'confinement_policies',
  'service_account_grants',
  'service_accounts',
  'buckets',
  'back_storages',
  'users',
  'workspaces',
];

export type Harness = {
  app: INestApplication;
  dataSource: DataSource;
  /** A fresh supertest agent against the running application. */
  http: () => TestAgent;
  /** Empty every table and re-run the deployment bootstrap, as if freshly installed. */
  reset: () => Promise<void>;
  close: () => Promise<void>;
};

export async function createHarness(overrides: Record<string, string> = {}): Promise<Harness> {
  Object.assign(process.env, {
    DATABASE_URL: process.env.TEST_DATABASE_URL ?? DEFAULT_DATABASE_URL,
    MASTER_KEY: Buffer.alloc(32, 7).toString('base64'),
    BOOTSTRAP_ADMIN_EMAIL: ADMIN_EMAIL,
    BOOTSTRAP_TOKEN,
    BOOTSTRAP_WORKSPACE_NAME: 'Test Workspace',
    ...overrides,
  });

  const moduleRef = await Test.createTestingModule({ imports: [AppModule] }).compile();
  const app = moduleRef.createNestApplication();
  app.setGlobalPrefix('api', { exclude: ['healthz', 'readyz'] });
  await app.init();

  const dataSource = app.get(DataSource);
  const bootstrap = app.get(BootstrapService);

  return {
    app,
    dataSource,
    http: () => request(app.getHttpServer()),
    reset: async () => {
      await dataSource.query(`TRUNCATE ${TABLES.map((t) => `"${t}"`).join(', ')} CASCADE`);
      await bootstrap.onApplicationBootstrap();
    },
    close: () => app.close(),
  };
}

/** Redeem the deployment's bootstrap token and return the admin's session token. */
export async function signInAsAdmin(harness: Harness): Promise<string> {
  const response = await harness
    .http()
    .post('/api/auth/redeem')
    .send({ email: ADMIN_EMAIL, token: BOOTSTRAP_TOKEN, password: ADMIN_PASSWORD })
    .expect(200);

  return response.body.accessToken;
}

/** Create a second member of the workspace and sign them in. */
export async function signInAsMember(harness: Harness, adminToken: string, email: string): Promise<string> {
  const invite = await harness
    .http()
    .post('/api/users')
    .set('Authorization', `Bearer ${adminToken}`)
    .send({ email, role: 'user' })
    .expect(201);

  const session = await harness
    .http()
    .post('/api/auth/redeem')
    .send({ email, token: invite.body.inviteToken, password: 'member-password-1' })
    .expect(200);

  return session.body.accessToken;
}
