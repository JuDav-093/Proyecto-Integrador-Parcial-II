import { randomUUID } from 'node:crypto';

export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Status = 'success' | 'denied' | 'failure';
type EventOptions = {
  userId?: string;
  resourceId?: string;
  metadata?: {
    actor_id?: string;
    role_id?: string;
    action?: string;
    reason?: string;
  };
};

export type AuditRequest = {
  requestId?: string;
  auditDenialRecorded?: boolean;
  user?: { userId?: string };
};

let inFlight = 0;

export function recordAudit(
  request: AuditRequest, eventType: string, status: Status, options: EventOptions = {},
): void {
  const event = {
    id: randomUUID(),
    event_type: eventType,
    severity: status === 'success' ? 'info' : status === 'denied' ? 'warning' : 'error',
    status,
    correlation_id: request.requestId ?? randomUUID(),
    occurred_at: new Date().toISOString(),
    user_id: options.userId,
    resource_id: options.resourceId,
    metadata: options.metadata ?? {},
  };
  if (status === 'denied') request.auditDenialRecorded = true;
  console.log(JSON.stringify({ event: 'audit.local', service: 'auth', ...event }));

  const url = process.env.AUDIT_EVENTS_URL;
  const credential = process.env.AUDIT_EMIT_CREDENTIAL;
  if (!url) return;
  const warn = (reason: string) => console.warn(JSON.stringify({
    event: 'audit.delivery_failed', event_id: event.id, event_type: eventType,
    correlation_id: event.correlation_id, reason,
  }));
  if (!credential || inFlight >= 32) {
    warn(credential ? 'concurrency_limit' : 'credential_missing');
    return;
  }

  inFlight++;
  void fetch(url, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(750),
    headers: {
      'Content-Type': 'application/json', 'X-Service-Credential': credential,
      'X-Request-ID': event.correlation_id,
    },
    body: JSON.stringify(event),
  }).then(async (response) => {
    await response.body?.cancel();
    if (!response.ok) warn(`http_${response.status}`);
  }).catch(() => warn('transport_error')).finally(() => { inFlight--; });
}
