import { Injectable, NestMiddleware } from '@nestjs/common';

import { NextFunction, Request, Response } from 'express';

import { randomUUID } from 'node:crypto';
import { recordAudit, UUID_PATTERN } from '../../audit.js';
import type { AuditRequest } from '../../audit.js';

type RequestWithId = Request & AuditRequest;

@Injectable()
export class RequestIdMiddleware implements NestMiddleware {
  use(req: RequestWithId, res: Response, next: NextFunction): void {
    const received = req.header('x-request-id');

    const requestId = received && UUID_PATTERN.test(received) ? received.toLowerCase() : randomUUID();

    req.requestId = requestId;

    res.setHeader('X-Request-Id', requestId);

    res.once('finish', () => {
      console.log(JSON.stringify({
        event: 'http.request', service: 'auth', correlation_id: requestId,
        method: req.method, http_status: res.statusCode,
      }));
      if (req.auditDenialRecorded) return;
      if (res.statusCode === 401 || res.statusCode === 403) {
        recordAudit(req, res.statusCode === 401 ? 'TOKEN_REJECTED' : 'ACCESS_DENIED', 'denied', {
          userId: req.user?.userId,
        });
      }
    });

    next();
  }
}
