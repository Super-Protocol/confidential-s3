import { Global, Module } from '@nestjs/common';
import { APP_CONFIG, loadConfig } from './env';

/**
 * Global: almost every module needs some part of the configuration, and a mistyped
 * environment variable should stop the process here — once, at startup — rather than
 * surfacing as a request failure later.
 */
@Global()
@Module({
  providers: [{ provide: APP_CONFIG, useFactory: () => loadConfig() }],
  exports: [APP_CONFIG],
})
export class AppConfigModule {}
