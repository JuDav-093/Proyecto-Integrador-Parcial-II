import {
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  UnauthorizedException,
} from '@nestjs/common';

import { Throttle } from '@nestjs/throttler';
import { AuthService } from './auth.service.js';
import { Public } from './decorators/public/public.decorator.js';
import { LoginDto } from './dto/login.dto/login.dto.js';
import { CurrentUser } from './decorators/current-user/current-user.decorator.js';
import type { AuthenticatedUser } from './interfaces/authenticated-user/authenticated-user.interface.js';
import { CheckAuthorizationDto } from './dto/check-authorization.dto.js';
import { recordAudit, UUID_PATTERN } from '../common/audit.js';
import type { AuditRequest } from '../common/audit.js';
import { timingSafeEqual } from 'node:crypto';

function matchesCredential(received: string | undefined, expected: string | undefined) {
  if (!received || !expected) return false;
  const candidate = Buffer.from(received);
  const secret = Buffer.from(expected);
  return candidate.length === secret.length && timingSafeEqual(candidate, secret);
}

@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  /*
   * Ruta pública.
   */
  @Public()
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @Throttle({
    default: {
      limit: 5,
      ttl: 60_000,
    },
  })
  async login(
    @Body()
    dto: LoginDto,
    @Req() request: AuditRequest,
  ) {
    try {
      const result = await this.authService.login(dto);
      recordAudit(request, 'LOGIN_SUCCESS', 'success', { userId: result.user.id });
      return result;
    } catch (error) {
      if (error instanceof UnauthorizedException) {
        recordAudit(request, 'LOGIN_FAILED', 'denied', { metadata: { reason: 'invalid_credentials' } });
      }
      throw error;
    }
  }

  /*
   * Requiere JWT.
   *
   * No requiere rol particular.
   */
  @Get('me')
  me(
    @CurrentUser()
    user: AuthenticatedUser,
  ) {
    return user;
  }

  @Post('logout')
  @HttpCode(HttpStatus.NO_CONTENT)
  async logout(
    @CurrentUser()
    user: AuthenticatedUser,
  ): Promise<void> {
    await this.authService.logout(user.userId);
  }

  // <-- CAMBIO APLICADO AQUÍ -->
  // 1. Agregamos el decorador @Public() para evitar que el JwtAuthGuard global bloquee la petición
  // 2. Mantenemos el @Body() dto: CheckAuthorizationDto para recibir el token de STEGO
  // 3. Verificamos la credencial de servicio S2S (X-Service-Credential) para proteger la identidad de STEGO ante AUTH
  @Public()
  @Post('internal/authorization/check')
  @HttpCode(HttpStatus.OK)
  checkAuthorization(
    @Body() dto: CheckAuthorizationDto,
    @Headers('x-service-credential') serviceCredential?: string,
    @Req() request?: AuditRequest,
  ) {
    const isAudit = dto.action === 'audit.read';
    const stegoCredential = process.env.AUTH_SERVICE_CREDENTIAL;
    const auditCredential = process.env.AUDIT_AUTH_CHECK_CREDENTIAL;
    const expectedCredential = isAudit ? auditCredential : stegoCredential;
    if ((auditCredential && auditCredential === stegoCredential)
      || !matchesCredential(serviceCredential, expectedCredential)) {
      if (request) recordAudit(request, 'SERVICE_AUTH_FAILED', 'denied', {
        metadata: { reason: 'invalid_service_credential' },
      });
      throw new UnauthorizedException('Invalid service credential for internal authorization check');
    }
    return this.authService.checkAuthorization(dto).then((decision) => {
      const action = isAudit || ['steganography.analyze', 'steganography.view_result',
        'steganography.results.view'].includes(dto.action) ? dto.action : undefined;
      if (request && (!decision.allowed || !isAudit)) {
        const rejectedToken = ['invalid_or_expired_token', 'session_expired',
          'user_not_found_or_inactive'].includes(decision.reason);
        recordAudit(request,
          decision.allowed ? 'AUTHORIZATION_GRANTED' : rejectedToken ? 'TOKEN_REJECTED' : 'ACCESS_DENIED',
          decision.allowed ? 'success' : 'denied', {
            userId: decision.subject_id ?? undefined,
            resourceId: dto.resource_id && UUID_PATTERN.test(dto.resource_id) ? dto.resource_id : undefined,
            metadata: {
              action,
              reason: decision.allowed ? undefined : rejectedToken ? 'invalid_token' : 'insufficient_permissions',
            },
          });
      }
      return decision;
    });
  }
}
