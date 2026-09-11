import { ServiceUnavailableException } from '@nestjs/common';
import { getDataSourceToken } from '@nestjs/typeorm';
import { Test } from '@nestjs/testing';
import { HealthController } from './health.controller';

async function controllerWith(query: () => Promise<unknown>): Promise<HealthController> {
  const moduleRef = await Test.createTestingModule({
    controllers: [HealthController],
    providers: [{ provide: getDataSourceToken(), useValue: { query } }],
  }).compile();

  return moduleRef.get(HealthController);
}

describe('HealthController', () => {
  it('answers liveness with the service name, without touching the database', async () => {
    const controller = await controllerWith(() => Promise.reject(new Error('down')));

    expect(controller.live()).toEqual({ status: 'ok', service: 'confidential-s3-api' });
  });

  it('reports ready when the database answers', async () => {
    const controller = await controllerWith(() => Promise.resolve([{ '?column?': 1 }]));

    await expect(controller.ready()).resolves.toEqual({ status: 'ok', service: 'confidential-s3-api' });
  });

  it('reports not-ready when it does not, without leaking why', async () => {
    const controller = await controllerWith(() => Promise.reject(new Error('password authentication failed')));

    // The reason belongs in the logs: `readyz` is unauthenticated.
    await expect(controller.ready()).rejects.toThrow(ServiceUnavailableException);
    await expect(controller.ready()).rejects.not.toThrow(/password/);
  });
});
