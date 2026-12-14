const axios = require('axios');
const https = require('https');
const fs = require('fs');
const config = require('../config');
const {
  AppError,
  ForbiddenError,
  UnauthorizedError,
  ServiceUnavailableError
} = require('../utils/errors');

class AuthClientService {
  constructor(customConfig = null) {
    this.config = customConfig || config.auth;

    // Configure optional TLS / mTLS agent for secure inter-service channel
    let httpsAgent = undefined;
    if (this.config.tls) {
      const agentOptions = {};
      if (this.config.tls.caCertPath && fs.existsSync(this.config.tls.caCertPath)) {
        agentOptions.ca = fs.readFileSync(this.config.tls.caCertPath);
      }
      if (this.config.tls.clientCertPath && fs.existsSync(this.config.tls.clientCertPath)) {
        agentOptions.cert = fs.readFileSync(this.config.tls.clientCertPath);
      }
      if (this.config.tls.clientKeyPath && fs.existsSync(this.config.tls.clientKeyPath)) {
        agentOptions.key = fs.readFileSync(this.config.tls.clientKeyPath);
      }
      if (typeof this.config.tls.rejectUnauthorized === 'boolean') {
        agentOptions.rejectUnauthorized = this.config.tls.rejectUnauthorized;
      }
      if (Object.keys(agentOptions).length > 0) {
        httpsAgent = new https.Agent(agentOptions);
      }
    }

    this.client = axios.create({
      baseURL: this.config.baseUrl,
      timeout: this.config.timeoutMs || 5000,
      headers: {
        'Content-Type': 'application/json',
        'X-Service-Credential': this.config.serviceCredential
      },
      httpsAgent
    });
  }

  /**
   * Requests real-time authorization check from AUTH microservice.
   * NO decision caching is implemented: every protected operation verifies active permissions
   * against AUTH to adhere strictly to Zero Trust and immediate role revocation requirements.
   * 
   * Exhaustively verifies that the response corresponds to:
   * 1. The requested action
   * 2. The expected subject ID (from verified JWT claim)
   * 3. The requested resource ID (if applicable)
   *
   * @param {string} subjectToken - The user's JWT received in the request.
   * @param {string} action - Action requested (e.g., 'steganography.analyze', 'steganography.view_result').
   * @param {string|null} resourceId - Optional resource ID if checking specific resource ownership.
   * @param {string|null} expectedSubjectId - Expected user UUID (e.g., from verified JWT sub claim).
   * @returns {Promise<{ allowed: boolean, subjectId: string, action: string, resourceId: string|null, reason: string }>}
   */
  async checkAuthorization(subjectToken, action, resourceId = null, expectedSubjectId = null, requestId = null) {
    if (!subjectToken) {
      throw new UnauthorizedError('Missing subject token for authorization check', 'TOKEN_REQUIRED');
    }

    const payload = {
      subject_token: subjectToken,
      action: action,
      resource_id: resourceId
    };

    const options = requestId ? [{ headers: { 'X-Request-ID': requestId } }] : [];
    try {
      let response;
      try {
        response = await this.client.post('/internal/authorization/check', payload, ...options);
      } catch (postErr) {
        // Resilient fallback: if AUTH has global prefix /api/v1/auth and baseUrl was root
        if (postErr.response && postErr.response.status === 404 && !this.config.baseUrl.includes('/api/v1/auth')) {
          response = await this.client.post('/api/v1/auth/internal/authorization/check', payload, ...options);
        } else {
          throw postErr;
        }
      }

      if (response.status === 200 && response.data) {
        const { allowed, subject_id, reason } = response.data;
        const returnedAction = response.data.action;
        const returnedResourceId = response.data.resource_id;

        if (typeof allowed !== 'boolean') {
          // Unverifiable decision -> Fail secure
          throw new ServiceUnavailableError(
            'Authorization service returned an unverifiable response structure',
            'AUTH_DECISION_UNVERIFIABLE'
          );
        }

        // Exhaustive verification: Validate that AUTH answered for the requested action
        if (returnedAction && returnedAction !== action) {
          throw new ServiceUnavailableError(
            `Authorization decision action mismatch: expected '${action}' but received '${returnedAction}'`,
            'AUTH_DECISION_ACTION_MISMATCH'
          );
        }

        // Exhaustive verification: Validate that AUTH answered for the requested subject identity
        if (expectedSubjectId && subject_id && subject_id !== expectedSubjectId) {
          throw new ServiceUnavailableError(
            `Authorization decision subject mismatch: expected '${expectedSubjectId}' but received '${subject_id}'`,
            'AUTH_DECISION_SUBJECT_MISMATCH'
          );
        }

        // Exhaustive verification: Validate resource correlation if a resourceId was checked
        if (resourceId && returnedResourceId !== undefined && returnedResourceId !== resourceId) {
          throw new ServiceUnavailableError(
            `Authorization decision resource mismatch: expected '${resourceId}' but received '${returnedResourceId}'`,
            'AUTH_DECISION_RESOURCE_MISMATCH'
          );
        }

        if (allowed === true) {
          return {
            allowed: true,
            subjectId: subject_id,
            action: returnedAction || action,
            resourceId: returnedResourceId !== undefined ? returnedResourceId : resourceId,
            reason: reason || 'active_role_grants_permission'
          };
        } else {
          // Explicit denial from AUTH
          throw new ForbiddenError(
            reason || 'Access denied: Active roles do not grant permission for this operation',
            'AUTHORIZATION_DENIED'
          );
        }
      }

      // Any unexpected 2xx status without expected payload
      throw new ServiceUnavailableError(
        'Unexpected response from authorization service',
        'AUTH_RESPONSE_INVALID'
      );
    } catch (err) {
      // Re-throw our explicit domain AppErrors
      if (err instanceof AppError) {
        throw err;
      }

      // Check HTTP error status from Axios
      if (err.response) {
        const status = err.response.status;
        const responseData = err.response.data || {};

        if (status === 401) {
          throw new UnauthorizedError(
            responseData.message || 'Token was rejected by authorization authority',
            'AUTHENTICATION_REJECTED'
          );
        }
        if (status === 403) {
          throw new ForbiddenError(
            responseData.message || responseData.reason || 'Forbidden by authorization authority',
            'AUTHORIZATION_DENIED'
          );
        }

        // 5xx from AUTH or any other code -> Fail secure with 503
        throw new ServiceUnavailableError(
          'Authorization service returned an error status',
          'AUTH_SERVICE_ERROR'
        );
      }

      // Network errors, connection refusal, DNS failure, timeout
      throw new ServiceUnavailableError(
        'Authorization service (AUTH) is unavailable or unreachable',
        'AUTH_SERVICE_UNAVAILABLE'
      );
    }
  }
}

module.exports = new AuthClientService();
module.exports.AuthClientService = AuthClientService;
