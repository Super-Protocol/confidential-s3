import { IsEmail, IsIn, IsOptional } from 'class-validator';
import { USER_ROLES, USER_STATUSES, type UserRole, type UserStatus } from '../../db/entities';

export class CreateUserDto {
  @IsEmail()
  email: string;

  @IsIn(USER_ROLES)
  role: UserRole;
}

export class UpdateUserDto {
  @IsOptional()
  @IsIn(USER_ROLES)
  role?: UserRole;

  /** `invited` is not settable here — re-arm an invite through `POST /users/:id/invite`. */
  @IsOptional()
  @IsIn(USER_STATUSES.filter((status) => status !== 'invited'))
  status?: Exclude<UserStatus, 'invited'>;
}
