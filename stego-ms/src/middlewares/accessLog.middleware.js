const audit = require('../utils/audit');
const { randomUUID } = require('node:crypto');

/**
 * Access log: one audit line per finished request (method, matched route, status,
 * duration and the authenticated user id when the request got that far).
 * Headers and bodies are never logged, so JWTs and file contents cannot leak.
 */
function accessLog(req, res, next) {
  const startedAt = process.hrtime.bigint();
  const received = req.get('X-Request-ID');
  req.requestId = received && audit.UUID_PATTERN.test(received) ? received.toLowerCase() : randomUUID();
  res.setHeader('X-Request-ID', req.requestId);

  res.on('finish', () => {
    const route = req.route?.path;
    audit.log('http.request', {
      method: req.method,
      path: route === '/health' ? route : route && `/api/steganography${route}`,
      http_status: res.statusCode,
      correlation_id: req.requestId,
      duration_ms: Number((process.hrtime.bigint() - startedAt) / 1000000n),
      user_id: req.user && req.user.id
    });
  });

  next();
}

module.exports = accessLog;
