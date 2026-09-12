import { Body, Controller, Get, Patch } from '@nestjs/common';
import { CurrentUser } from '../auth/current-user.decorator';
import type { Principal } from '../auth/principal';
import { Roles } from '../auth/roles.guard';
import type { Workspace } from '../db/entities';
import { UpdateWorkspaceDto } from './dto/workspace.dto';
import { WorkspacesService } from './workspaces.service';

@Controller('workspaces')
export class WorkspacesController {
  constructor(private readonly workspaces: WorkspacesService) {}

  @Get('current')
  current(@CurrentUser() principal: Principal): Promise<Workspace> {
    return this.workspaces.current(principal);
  }

  @Patch('current')
  @Roles('admin')
  rename(@CurrentUser() principal: Principal, @Body() dto: UpdateWorkspaceDto): Promise<Workspace> {
    return this.workspaces.rename(principal, dto);
  }
}
