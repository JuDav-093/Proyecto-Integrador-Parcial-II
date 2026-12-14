import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
} from '@nestjs/common';

import { Throttle } from '@nestjs/throttler';
import { CreateUserRoleDto } from './dto/create-user-role.dto.js';
import { UserRolesService } from './user-roles.service.js';
import { Roles } from '../auth/decorators/roles/roles.decorator.js';
import { recordAudit } from '../common/audit.js';
import type { AuditRequest } from '../common/audit.js';

@Controller('user-roles')
export class UserRolesController {
  constructor(private readonly userRolesService: UserRolesService) {}

  @Post()
  @Roles('ADMIN')
  @Throttle({
    default: {
      limit: 20,
      ttl: 60_000,
    },
  })
  async create(
    @Body()
    dto: CreateUserRoleDto,
    @Req() request: AuditRequest,
  ) {
    const assignment = await this.userRolesService.create(dto);
    recordAudit(request, 'ROLE_ASSIGNED', 'success', {
      userId: dto.userId, resourceId: assignment.id,
      metadata: { actor_id: request.user?.userId, role_id: dto.roleId },
    });
    return assignment;
  }

  @Get('user/:userId')
  @Roles('ADMIN', 'OPERADOR')
  findByUser(
    @Param(
      'userId',
      new ParseUUIDPipe({
        version: '4',
      }),
    )
    userId: string,
  ) {
    return this.userRolesService.findByUser(userId);
  }

  @Delete(':userId/:roleId')
  @Roles('ADMIN')
  @HttpCode(HttpStatus.NO_CONTENT)
  async remove(
    @Param(
      'userId',
      new ParseUUIDPipe({
        version: '4',
      }),
    )
    userId: string,

    @Param(
      'roleId',
      new ParseUUIDPipe({
        version: '4',
      }),
    )
    roleId: string,
    @Req() request: AuditRequest,
  ): Promise<void> {
    await this.userRolesService.remove(userId, roleId);
    recordAudit(request, 'ROLE_REVOKED', 'success', {
      userId, resourceId: roleId, metadata: { actor_id: request.user?.userId, role_id: roleId },
    });
  }
}
