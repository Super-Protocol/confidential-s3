import { Global, Module } from '@nestjs/common';
import { SecretsService } from './secrets.service';

/** Global so no feature module has to remember to import it to seal a secret. */
@Global()
@Module({
  providers: [SecretsService],
  exports: [SecretsService],
})
export class CryptoModule {}
