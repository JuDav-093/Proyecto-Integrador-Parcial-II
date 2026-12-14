import {
  Injectable,
  OnModuleInit,
  UnauthorizedException,
} from '@nestjs/common';

import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import * as argon2 from 'argon2';
import { randomBytes } from 'node:crypto';
import { UsersService } from '../users/users.service.js';
import { LoginDto } from './dto/login.dto/login.dto.js';
import { JwtPayload } from './interfaces/jwt-payload/jwt-payload.interface.js';

// <-- NUEVO: Importamos el DTO que acabamos de crear -->
import { CheckAuthorizationDto } from './dto/check-authorization.dto.js';
import { UUID_PATTERN } from '../common/audit.js';

@Injectable()
export class AuthService implements OnModuleInit {
  private dummyHash = '';

  constructor(
    private readonly usersService: UsersService,
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
  ) {}

  async onModuleInit(): Promise<void> {
    this.dummyHash = await argon2.hash(randomBytes(32).toString('hex'), {
      type: argon2.argon2id,
    });
  }

  async login(dto: LoginDto) {
    const user = await this.usersService.findForAuthentication(dto.identifier);

    const hash = user?.passwordHash ?? this.dummyHash;
    const validPassword = await argon2.verify(hash, dto.password);

    if (!user || !validPassword) {
      throw new UnauthorizedException('Credenciales inválidas');
    }

    const payload: JwtPayload = {
      sub: user.id,
      username: user.username,
      tokenVersion: user.tokenVersion,
      typ: 'access',
    };

    const accessToken = await this.jwtService.signAsync(payload);

    const currentUser = await this.usersService.findActiveWithRoles(user.id);
    const roles =
      currentUser?.userRoles
        ?.filter((userRole) => userRole.estado && userRole.role?.estado)
        .map((userRole) => userRole.role.rol) ?? [];

    return {
      accessToken,
      tokenType: 'Bearer',
      expiresIn:
        this.configService.get<number>('JWT_EXPIRES_IN_SECONDS') ?? 900,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        roles: [...new Set(roles)],
      },
    };
  }

  async logout(userId: string): Promise<void> {
    await this.usersService.incrementTokenVersion(userId);
  }

  async checkAuthorization(dto: CheckAuthorizationDto) {
    const decision = (subject_id: string | null, allowed: boolean, reason: string) => ({
      subject_id, action: dto.action, allowed, reason,
    });

    let payload: JwtPayload & { exp?: number };
    try {
      payload = await this.jwtService.verifyAsync(dto.subject_token, {
        algorithms: ['RS256'],
        issuer: this.configService.getOrThrow<string>('JWT_ISSUER'),
        audience: this.configService.getOrThrow<string>('JWT_AUDIENCE'),
      });
      if (payload.typ !== 'access' || typeof payload.sub !== 'string'
        || !UUID_PATTERN.test(payload.sub) || !Number.isInteger(payload.exp)
        || !Number.isInteger(payload.tokenVersion)) {
        return decision(null, false, 'invalid_or_expired_token');
      }
    } catch {
      return decision(null, false, 'invalid_or_expired_token');
    }

    const user = await this.usersService.findActiveWithRoles(payload.sub);
    if (!user) return decision(payload.sub, false, 'user_not_found_or_inactive');
    if (payload.tokenVersion !== user.tokenVersion) {
      return decision(user.id, false, 'session_expired');
    }

    const roles = user.userRoles
      ?.filter((userRole) => userRole.estado && userRole.role?.estado)
      .map((userRole) => userRole.role.rol.toUpperCase()) ?? [];
    const isAdmin = roles.includes('ADMIN');
    const isStegoAuthorized = isAdmin || roles.includes('ANALYST');
    const grant = 'active_role_grants_permission';
    switch (dto.action) {
      case 'audit.read':
        return decision(user.id, isAdmin, isAdmin ? grant : 'insufficient_permissions');
      case 'steganography.analyze':
        return decision(user.id, isStegoAuthorized, isStegoAuthorized ? grant : 'insufficient_permissions');
      case 'steganography.view_result':
      case 'steganography.results.view':
        return decision(user.id, isStegoAuthorized, isStegoAuthorized ? grant : 'user_role_lacks_permission');
      default:
        return decision(user.id, false, 'unknown_action');
    }
  }
}
