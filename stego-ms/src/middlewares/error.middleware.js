const fileStorageService = require('../services/fileStorage.service');
const { AppError } = require('../utils/errors');
const audit = require('../utils/audit');

function recordError(req, statusCode, errorCode) {
  if (statusCode === 401) {
    audit.record(req, 'TOKEN_REJECTED', 'denied', { metadata: { reason: 'invalid_token' } });
  } else if (statusCode === 403 && !req.accessDenialRecorded) {
    audit.record(req, 'ACCESS_DENIED', 'denied', { metadata: { reason: 'insufficient_permissions' } });
  } else if (statusCode === 503 && errorCode.startsWith('AUTH_')) {
    audit.record(req, 'AUTH_SERVICE_UNAVAILABLE', 'failure', { metadata: { reason: 'auth_unavailable' } });
  } else if (req.analysisStarted && !req.analysisFailureRecorded) {
    audit.record(req, 'ANALYSIS_FAILED', 'failure', { metadata: { reason: 'analysis_error' } });
  } else if (req.path === '/api/steganography/analyze' && [400, 413, 415, 422].includes(statusCode)) {
    audit.record(req, 'FILE_REJECTED', 'denied', { metadata: { reason: 'invalid_image' } });
  }
}

/**
 * Centralized error-handling middleware.
 * 
 * Guarantees:
 * 1. Automatic cleanup of temporary files if an upload or processing error occurred.
 * 2. Mapping of known AppErrors to corresponding HTTP status codes:
 *    - 400: Bad Request
 *    - 401: Unauthorized (missing, invalid, expired JWT)
 *    - 403: Forbidden (AUTH denied permission)
 *    - 413: Payload Too Large (exceeds file size limit)
 *    - 415: Unsupported Media Type (invalid extension, MIME or magic bytes)
 *    - 422: Unprocessable Entity (corrupt image, unreadable, dimensions exceeded)
 *    - 500: Internal Server Error
 *    - 503: Service Unavailable (AUTH service offline or response unverifiable)
 * 3. Never leaks internal file paths, stack traces, database details, or credentials to the client.
 */
// eslint-disable-next-line no-unused-vars
async function errorHandler(err, req, res, next) {
  // 1. Safe cleanup of any temporary file generated during this request
  if (req.file && req.file.path) {
    try {
      await fileStorageService.cleanupTemporaryFile(req.file.path);
    } catch {
      console.error('[ErrorHandler] Error during temp file cleanup', req.requestId);
    }
  }

  // 2. Identify status code and error details
  let statusCode = 500;
  let errorCode = 'INTERNAL_SERVER_ERROR';
  let message = 'An internal server error occurred while processing the request';

  if (err instanceof AppError) {
    statusCode = err.statusCode;
    errorCode = err.code;
    message = err.message;
  } else if (err.type === 'entity.parse.failed') {
    // Malformed JSON payload
    statusCode = 400;
    errorCode = 'MALFORMED_JSON';
    message = 'Request body contains invalid JSON';
  } else {
    // Log unexpected internal errors securely (sanitized on server logs)
    console.error('[ErrorHandler] Unhandled Exception', req.requestId, err?.constructor?.name);
  }

  recordError(req, statusCode, errorCode);
  // 3. Send sanitized response to client
  res.status(statusCode).json({
    error: {
      code: errorCode,
      message: message
    }
  });
}

module.exports = errorHandler;

