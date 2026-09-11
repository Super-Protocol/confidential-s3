import { Controller, Get } from '@nestjs/common';

export type HealthStatus = {
  status: 'ok';
  service: 'confidential-s3-api';
};

/**
 * Liveness and readiness for the control plane.
 *
 * Readiness is deliberately the same answer as liveness today: there are no
 * dependencies to check yet. It becomes a real check when the Postgres connection and
 * the master key land.
 */
@Controller()
export class HealthController {
  @Get('healthz')
  live(): HealthStatus {
    return { status: 'ok', service: 'confidential-s3-api' };
  }

  @Get('readyz')
  ready(): HealthStatus {
    return this.live();
  }
}
