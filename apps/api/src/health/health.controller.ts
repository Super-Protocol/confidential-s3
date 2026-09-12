import { Controller, Get, ServiceUnavailableException } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';
import { Public } from '../auth/public.decorator';

export type HealthStatus = {
  status: 'ok';
  service: 'confidential-s3-api';
};

/**
 * Liveness and readiness for the control plane.
 *
 * They differ now that there is a database: liveness says the process is up, readiness
 * says it can serve — and without Postgres it cannot serve anything at all, since every
 * other endpoint reads or writes the schema this service owns.
 *
 * `@Public()` because a kubelet does not carry a session token — without it the probes
 * fail closed and the deployment never becomes ready.
 */
@Public()
@Controller()
export class HealthController {
  constructor(@InjectDataSource() private readonly dataSource: DataSource) {}

  @Get('healthz')
  live(): HealthStatus {
    return { status: 'ok', service: 'confidential-s3-api' };
  }

  @Get('readyz')
  async ready(): Promise<HealthStatus> {
    try {
      await this.dataSource.query('SELECT 1');
    } catch {
      // The reason belongs in the logs, not in an unauthenticated probe response.
      throw new ServiceUnavailableException('the database is not reachable');
    }
    return this.live();
  }
}
