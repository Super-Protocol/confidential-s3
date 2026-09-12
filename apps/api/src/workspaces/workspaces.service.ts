import { Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { Workspace } from '../db/entities';
import type { UpdateWorkspaceDto } from './dto/workspace.dto';

/**
 * A caller only ever sees their own workspace, so there is no list and no id in the
 * route: the workspace comes from the session, which is also what makes every other
 * resource in this API tenant-scoped without a per-endpoint check.
 */
@Injectable()
export class WorkspacesService {
  constructor(@InjectRepository(Workspace) private readonly workspaces: Repository<Workspace>) {}

  async current(principal: Principal): Promise<Workspace> {
    const workspace = await this.workspaces.findOne({ where: { id: principal.workspaceId } });
    if (!workspace) {
      throw new NotFoundException('workspace not found');
    }
    return workspace;
  }

  async rename(principal: Principal, dto: UpdateWorkspaceDto): Promise<Workspace> {
    const workspace = await this.current(principal);
    workspace.name = dto.name;
    return this.workspaces.save(workspace);
  }
}
