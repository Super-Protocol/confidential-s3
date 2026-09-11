import { Test } from '@nestjs/testing';
import { HealthController } from './health.controller';

describe('HealthController', () => {
  it('answers liveness and readiness with the service name', async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [HealthController],
    }).compile();

    const controller = moduleRef.get(HealthController);

    expect(controller.live()).toEqual({ status: 'ok', service: 'confidential-s3-api' });
    expect(controller.ready()).toEqual(controller.live());
  });
});
