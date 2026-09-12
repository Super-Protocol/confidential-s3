import { IsEmail, IsString, MinLength } from 'class-validator';
import { MIN_PASSWORD_LENGTH } from '../../crypto/password';

export class LoginDto {
  @IsEmail()
  email: string;

  @IsString()
  password: string;
}

/** First sign-in: redeem a one-time token and choose a password (ADR-001 §7). */
export class RedeemTokenDto {
  @IsEmail()
  email: string;

  @IsString()
  token: string;

  @IsString()
  @MinLength(MIN_PASSWORD_LENGTH)
  password: string;
}

export class ChangePasswordDto {
  @IsString()
  currentPassword: string;

  @IsString()
  @MinLength(MIN_PASSWORD_LENGTH)
  newPassword: string;
}
