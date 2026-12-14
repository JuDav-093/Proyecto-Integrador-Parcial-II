/**
 * @file audit.js
 * @description Structured audit log (one JSON line per event) for access and analysis traceability.
 *
 * Secrets cannot leak through it: only an explicit allow-list of fields is ever written, so a
 * JWT, an Authorization header, a password or a file content passed by mistake is dropped.
 */

const { randomUUID } = require('node:crypto');

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_FIELDS = Object.freeze([
  'user_id',
  'analysis_id',
  'sha256',
  'status',
  'action',
  'reason',
  'method',
  'path',
  'http_status',
  'duration_ms',
  'correlation_id',
  'event_id',
  'event_type',
  'severity',
  'result'
]);

const MAX_STRING_LENGTH = 200;

class AuditLogger {
  constructor(sink = (line) => console.log(line)) {
    this.sink = sink;
    this.inFlight = 0;
  }

  /** Replaces the output sink (used by tests to capture or silence the log). */
  setSink(sink) {
    this.sink = sink;
  }

  /**
   * @param {string} event - Dotted event name, e.g. 'analysis.completed'.
   * @param {Object} [fields] - Only keys in ALLOWED_FIELDS are written.
   */
  log(event, fields = {}, occurredAt = new Date().toISOString()) {
    const entry = { ts: occurredAt, event };

    for (const key of ALLOWED_FIELDS) {
      const value = fields[key];
      if (value === undefined || value === null) continue;
      entry[key] = typeof value === 'string' ? value.slice(0, MAX_STRING_LENGTH) : value;
    }

    try {
      this.sink(`[AUDIT] ${JSON.stringify(entry)}`);
    } catch (err) {
      // Auditing must never break the request being audited.
    }
  }

  record(req, eventType, status, { severity, resourceId, metadata, localName, localFields } = {}) {
    const event = {
      id: randomUUID(),
      event_type: eventType,
      correlation_id: req.requestId || randomUUID(),
      occurred_at: new Date().toISOString(),
      user_id: UUID_PATTERN.test(req.user?.id || '') ? req.user.id : undefined,
      resource_id: UUID_PATTERN.test(resourceId || '') ? resourceId : undefined,
      severity: severity || (status === 'denied' ? 'warning' : status === 'failure' ? 'error' : 'info'),
      status,
      metadata
    };
    this.log(localName || eventType, {
      ...localFields,
      user_id: event.user_id,
      analysis_id: event.resource_id,
      correlation_id: event.correlation_id,
      event_id: event.id,
      event_type: event.event_type,
      severity: event.severity,
      result: status,
      action: metadata?.action || localFields?.action,
      reason: metadata?.reason,
      status: metadata?.outcome
    }, event.occurred_at);
    this.deliver(event);
  }

  deliver(event) {
    const url = process.env.AUDIT_EVENTS_URL;
    if (!url) return;
    const credential = process.env.AUDIT_EMIT_CREDENTIAL;
    const warn = (reason) => this.log('audit.delivery_failed', {
      event_id: event.id, event_type: event.event_type, correlation_id: event.correlation_id, reason
    });
    if (!credential || this.inFlight >= 32) {
      warn(credential ? 'concurrency_limit' : 'credential_missing');
      return;
    }
    this.inFlight++;
    void fetch(url, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(750),
      headers: {
        'Content-Type': 'application/json', 'X-Service-Credential': credential,
        'X-Request-ID': event.correlation_id
      },
      body: JSON.stringify(event)
    }).then(async (response) => {
      await response.body?.cancel();
      if (!response.ok) warn(`http_${response.status}`);
    }).catch(() => warn('transport_error')).finally(() => { this.inFlight--; });
  }
}

module.exports = new AuditLogger();
module.exports.AuditLogger = AuditLogger;
module.exports.ALLOWED_FIELDS = ALLOWED_FIELDS;
module.exports.UUID_PATTERN = UUID_PATTERN;
