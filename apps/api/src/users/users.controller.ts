import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, ParseUUIDPipe, Patch, Post } from '@nestjs/common';
import { CurrentUser } from '../auth/current-user.decorator';
import type { Principal } from '../auth/principal';
import { Roles } from '../auth/roles.guard';
import { CreateUserDto, UpdateUserDto } from './dto/user.dto';
import type { InviteView, UserView } from './user.view';
import { UsersService } from './users.service';

/** Workspace membership. Admin-only throughout — a `user` cannot see or change the roster. */
@Controller('users')
@Roles('admin')
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get()
  list(@CurrentUser() principal: Principal): Promise<UserView[]> {
    return this.users.list(principal);
  }

  @Post()
  create(@CurrentUser() principal: Principal, @Body() dto: CreateUserDto): Promise<InviteView> {
    return this.users.create(principal, dto);
  }

  @Get(':id')
  get(@CurrentUser() principal: Principal, @Param('id', ParseUUIDPipe) id: string): Promise<UserView> {
    return this.users.get(principal, id);
  }

  @Patch(':id')
  update(
    @CurrentUser() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateUserDto,
  ): Promise<UserView> {
    return this.users.update(principal, id, dto);
  }

  /** Issue a fresh one-time token — the invite resend and the password reset in one. */
  @Post(':id/invite')
  reinvite(@CurrentUser() principal: Principal, @Param('id', ParseUUIDPipe) id: string): Promise<InviteView> {
    return this.users.reinvite(principal, id);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(@CurrentUser() principal: Principal, @Param('id', ParseUUIDPipe) id: string): Promise<void> {
    return this.users.remove(principal, id);
  }
}
