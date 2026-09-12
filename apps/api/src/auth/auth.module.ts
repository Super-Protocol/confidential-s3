import { Global, Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { TypeOrmModule } from '@nestjs/typeorm';
import { SecretsService } from '../crypto/secrets.service';
import { User } from '../db/entities';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';

/**
 * Global because `AuthGuard` is registered application-wide and needs `JwtService`.
 *
 * The signing key is derived from the app master key here, once, so that no service
 * downstream ever holds the key material itself.
 */
@Global()
@Module({
  imports: [
    TypeOrmModule.forFeature([User]),
    JwtModule.registerAsync({
      inject: [SecretsService],
      useFactory: (secrets: SecretsService) => ({ secret: secrets.sessionKey() }),
    }),
  ],
  controllers: [AuthController],
  providers: [AuthService],
  exports: [JwtModule],
})
export class AuthModule {}
