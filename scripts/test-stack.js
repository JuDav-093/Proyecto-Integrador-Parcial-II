const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { test } = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');

const base = process.env.DSS_TEST_GATEWAY || 'http://127.0.0.1:8080';
const project = process.env.DSS_TEST_PROJECT || process.env.COMPOSE_PROJECT_NAME;
const password = process.env.DSS_TEST_PASSWORD;
const runOutage = process.env.DSS_TEST_OUTAGE === '1';
const adminName = process.env.DSS_TEST_ADMIN || 'checkadmin';
const clientName = process.env.DSS_TEST_USER || 'checkclient';

async function request(path, { token, json, headers, ...options } = {}) {
  const response = await fetch(base + path, {
    ...options,
    headers: {
      ...(token && { Authorization: `Bearer ${token}` }),
      ...(json && { 'Content-Type': 'application/json' }),
      ...headers
    },
    ...(json && { body: JSON.stringify(json) }),
    redirect: 'manual',
    signal: AbortSignal.timeout(20_000)
  });
  const content = await response.text();
  const body = response.headers.get('content-type')?.includes('application/json') && content
    ? JSON.parse(content) : content;
  return { status: response.status, id: response.headers.get('x-request-id'), headers: response.headers, body };
}

function login(identifier, passwordValue) {
  return request('/api/v1/auth/login', { method: 'POST', json: { identifier, password: passwordValue } });
}

function composeWithInput(input, ...args) {
  const envFile = process.env.DSS_TEST_ENV_FILE;
  const envOptions = envFile ? ['--env-file', envFile] : [];
  return execFileSync('docker', ['compose', ...envOptions, '-p', project, ...args], {
    encoding: 'utf8', timeout: 60_000, input
  }).trim();
}

function compose(...args) {
  return composeWithInput(undefined, ...args);
}

function authProbe(source, input) {
  return composeWithInput(
    JSON.stringify(input), 'exec', '-T', 'auth-ms', 'node', '--input-type=module', '-e', source
  );
}

function upload(token, bytes, filename) {
  const form = new FormData();
  form.append('image', new Blob([bytes]), filename);
  return request('/api/steganography/analyze', { method: 'POST', token, body: form });
}

function validBmp() {
  const width = 24;
  const height = 24;
  const pixels = Buffer.alloc(3 * width * height, 128);
  const header = Buffer.alloc(54);
  header.write('BM');
  header.writeUInt32LE(header.length + pixels.length, 2);
  header.writeUInt32LE(header.length, 10);
  header.writeUInt32LE(40, 14);
  header.writeUInt32LE(width, 18);
  header.writeUInt32LE(height, 22);
  header.writeUInt16LE(1, 26);
  header.writeUInt16LE(24, 28);
  return Buffer.concat([header, pixels]);
}

async function until(check, attempts = 25) {
  for (let attempt = 0; attempt < attempts; attempt++) {
    const result = await check();
    if (result) return result;
    await delay(300);
  }
  assert.fail('Expected service response or correlated events within the polling window');
}

async function eventsFor(token, id, types) {
  assert.match(id, /^[0-9a-f-]{36}$/);
  return until(async () => {
    const result = await request(`/api/audit/events?correlation_id=${id}`, { token });
    assert.equal(result.status, 200, JSON.stringify(result.body));
    if (types.every(type => result.body.items.some(event => event.event_type === type))) {
      assert.ok(result.body.items.every(event => event.correlation_id === id));
      return result.body.items;
    }
    return null;
  });
}

test('Compose, Nginx, AUTH, STEGO and AUDIT', async (t) => {
  assert.ok(project && password, 'Set DSS_TEST_PROJECT and DSS_TEST_PASSWORD for an isolated seeded stack');
  let admin;
  let user;
  let adminToken;
  let userToken;

  await t.test('Nginx routes health checks, protects OpenAPI and blocks internal paths', async () => {
    const supplied = randomUUID();
    const authHealth = await request('/api/v1/health', { headers: { 'X-Request-ID': supplied } });
    assert.equal(authHealth.status, 200);
    assert.equal(authHealth.body.service, 'user-service');
    assert.notEqual(authHealth.id, supplied);
    const blocked = await request('/internal/audit/events', { method: 'POST' });
    for (const response of [authHealth, blocked]) {
      assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(response.headers.get('x-frame-options'), 'DENY');
      assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.equal(response.headers.get('server'), 'nginx');
    }
    assert.equal((await request('/health')).body.service, 'stego-ms');
    assert.equal((await request('/api/audit/openapi.json')).status, 401);
    for (const path of ['/internal/audit/events', '/api/v1/auth/internal/authorization/check',
      '/api/v1/auth/%69nternal/authorization/check', '/storage/quarantine/file.bmp']) {
      assert.equal((await request(path, { method: 'POST' })).status, 404, path);
    }
  });

  await t.test('login emits success and failure and forwards JWT', async () => {
    admin = await login(adminName, password);
    assert.equal(admin.status, 200, JSON.stringify(admin.body));
    adminToken = admin.body.accessToken;
    assert.ok(adminToken);
    const failed = await login(adminName, randomUUID());
    assert.equal(failed.status, 401);
    await eventsFor(adminToken, admin.id, ['LOGIN_SUCCESS']);
    const [denied] = await eventsFor(adminToken, failed.id, ['LOGIN_FAILED']);
    assert.equal(denied.user_id, null);
    assert.equal((await request('/api/v1/auth/me', { token: adminToken })).status, 200);
    const schema = await request('/api/audit/openapi.json', { token: adminToken });
    assert.equal(schema.status, 200);
    assert.ok(schema.body.paths['/api/audit/events']);
    user = await login(clientName, password);
    assert.equal(user.status, 200);
    userToken = user.body.accessToken;
  });

  await t.test('AUTH rejects malformed and correctly signed expired access tokens', async () => {
    const malformed = await request('/api/v1/auth/me', { token: 'invalid.jwt' });
    assert.equal(malformed.status, 401);
    const expired = authProbe(`
      import { readFileSync } from 'node:fs';
      import { JwtService } from '@nestjs/jwt';
      const { sub } = JSON.parse(readFileSync(0, 'utf8'));
      const jwt = new JwtService({
        privateKey: readFileSync(process.env.JWT_PRIVATE_KEY_PATH, 'utf8'),
        signOptions: {
          algorithm: 'RS256', issuer: process.env.JWT_ISSUER,
          audience: process.env.JWT_AUDIENCE, expiresIn: -60,
        },
      });
      console.log(jwt.sign({ sub, typ: 'access', tokenVersion: 0 }));
    `, { sub: user.body.user.id });
    assert.equal((await request('/api/v1/auth/me', { token: expired })).status, 401);
  });

  await t.test('AUDIT queries enforce live role changes and record assignments and revocations', async () => {
    assert.equal((await request('/api/audit/events')).status, 401);
    const denied = await request('/api/audit/events', { token: userToken });
    assert.equal(denied.status, 403);
    await eventsFor(adminToken, denied.id, ['ACCESS_DENIED']);
    const roles = await request('/api/v1/roles', { token: adminToken });
    assert.equal(roles.status, 200);
    const adminRole = (Array.isArray(roles.body) ? roles.body : roles.body.data)
      .find(role => role.rol === 'ADMIN');
    assert.ok(adminRole);
    const userId = user.body.user.id;
    const selfAssignment = await request('/api/v1/user-roles', {
      method: 'POST', token: userToken, json: { userId, roleId: adminRole.id }
    });
    assert.equal(selfAssignment.status, 403);
    const assignment = await request('/api/v1/user-roles', {
      method: 'POST', token: adminToken, json: { userId, roleId: adminRole.id }
    });
    assert.equal(assignment.status, 201, JSON.stringify(assignment.body));
    try {
      assert.equal((await request('/api/audit/summary', { token: userToken })).status, 200);
      await eventsFor(adminToken, assignment.id, ['ROLE_ASSIGNED']);
    } finally {
      const revoked = await request(`/api/v1/user-roles/${userId}/${adminRole.id}`,
        { method: 'DELETE', token: adminToken });
      assert.equal(revoked.status, 204, JSON.stringify(revoked.body));
      await eventsFor(adminToken, revoked.id, ['ROLE_REVOKED']);
    }
    assert.equal((await request('/api/audit/summary', { token: userToken })).status, 403);
    assert.equal((await request('/api/audit/events/invalid-id', { token: adminToken })).status, 422);
    assert.equal((await request(`/api/audit/events/${randomUUID()}`, { token: adminToken })).status, 404);
  });

  await t.test('Nginx forwards upload and STEGO authorization shares correlation with AUTH', async () => {
    const analysis = await upload(adminToken, validBmp(), 'audit-test.bmp');
    assert.equal(analysis.status, 200, JSON.stringify(analysis.body));
    const events = await eventsFor(adminToken, analysis.id, [
      'AUTHORIZATION_GRANTED', 'FILE_RECEIVED', 'ANALYSIS_STARTED', 'ANALYSIS_COMPLETED'
    ]);
    assert.deepEqual([...new Set(events.map(event => event.service))].sort(), ['auth', 'stego']);
    const completion = events.find(event => event.event_type === 'ANALYSIS_COMPLETED');
    assert.equal(completion.resource_id, analysis.body.analysis_id);
    const detail = await request(`/api/audit/events/${completion.id}`, { token: adminToken });
    assert.equal(detail.status, 200);
    assert.equal(detail.body.id, completion.id);
    const result = await request(`/api/steganography/results/${completion.resource_id}`, { token: adminToken });
    assert.equal(result.status, 200);
    const invalid = await upload(adminToken, Buffer.from('invalid image'), 'invalid.png');
    assert.equal(invalid.status, 415);
    await eventsFor(adminToken, invalid.id, ['FILE_REJECTED']);
    const blocked = await upload(userToken, validBmp(), 'audit-test.bmp');
    assert.equal(blocked.status, 403);
    const decisions = await eventsFor(adminToken, blocked.id, ['ACCESS_DENIED']);
    assert.ok(decisions.some(event => event.service === 'auth' || event.service === 'stego'));
    const oversized = await request('/api/steganography/analyze', {
      method: 'POST', token: adminToken, body: Buffer.alloc(6 * 1024 * 1024)
    });
    assert.equal(oversized.status, 413);
  });

  await t.test('ingestion rejects invalid credentials and cross-service identity', () => {
    const probe = [
      'import os, uuid, datetime, httpx',
      'correlation = str(uuid.uuid4())',
      "body = dict(id=str(uuid.uuid4()), event_type='LOGIN_SUCCESS', severity='info', status='success', correlation_id=correlation, occurred_at=datetime.datetime.now(datetime.timezone.utc).isoformat())",
      "url = 'http://127.0.0.1:8000/internal/audit/events'",
      "headers = {'X-Request-ID': correlation, 'X-Service-Credential': 'invalid'}",
      'print(httpx.post(url, json=body, headers=headers).status_code)',
      "headers['X-Service-Credential'] = os.environ['AUDIT_STEGO_CREDENTIAL']",
      'print(httpx.post(url, json=body, headers=headers).status_code)',
      "headers['X-Service-Credential'] = os.environ['AUDIT_AUTH_CREDENTIAL']",
      "print(httpx.post(url, json={**body, 'service': 'stego'}, headers=headers).status_code)"
    ].join('\n');
    assert.deepEqual(compose('exec', '-T', 'audit-service', 'python', '-c', probe).split(/\s+/),
      ['401', '403', '422']);
  });

  await t.test('AUDIT outage yields 503 at Nginx and leaves authorization active',
    { skip: !runOutage && 'Set DSS_TEST_OUTAGE=1 for the dedicated Compose project' }, async () => {
      compose('stop', 'audit-service');
      try {
        assert.equal((await request('/api/audit/summary', { token: adminToken })).status, 503);
        const accepted = await upload(adminToken, validBmp(), 'outage.bmp');
        assert.equal(accepted.status, 200);
        assert.equal((await upload(userToken, validBmp(), 'outage.bmp')).status, 403);
        await until(async () => {
          const logs = compose('logs', '--no-color', '--tail', '120', 'stego-ms');
          return logs.split('\n').some(line => line.includes(accepted.id) && line.includes('audit.delivery_failed'));
        });
      } finally {
        compose('start', 'audit-service');
        await until(async () => (await request('/api/audit/summary', { token: adminToken })).status === 200, 100);
      }
    });

  await t.test('STEGO fails closed and logs AUTH unavailability',
    { skip: !runOutage && 'Set DSS_TEST_OUTAGE=1 for the dedicated Compose project' }, async () => {
      let denied;
      compose('stop', 'auth-ms');
      try {
        denied = await upload(adminToken, validBmp(), 'auth-unavailable.bmp');
        assert.equal(denied.status, 503);
        assert.equal((await request('/api/v1/health')).status, 503);
      } finally {
        compose('start', 'auth-ms');
        await until(async () => (await request('/api/v1/health')).status === 200, 100);
      }
      await eventsFor(adminToken, denied.id, ['AUTH_SERVICE_UNAVAILABLE']);
    });

  await t.test('AUTH enforces S2S credential scope and rejects a revoked session', async () => {
    assert.equal((await request('/api/v1/auth/logout', { method: 'POST', token: userToken })).status, 204);
    assert.equal((await request('/api/v1/auth/me', { token: userToken })).status, 401);
    const decisions = JSON.parse(authProbe(`
      import { readFileSync } from 'node:fs';
      const { admin, revoked } = JSON.parse(readFileSync(0, 'utf8'));
      const stego = process.env.AUTH_SERVICE_CREDENTIAL;
      const audit = process.env.AUDIT_AUTH_CHECK_CREDENTIAL;
      const cases = [
        [undefined, 'steganography.analyze', admin],
        ['invalid-credential', 'steganography.analyze', admin],
        [stego, 'audit.read', admin],
        [audit, 'steganography.analyze', admin],
        [stego, 'steganography.analyze', admin],
        [audit, 'audit.read', admin],
        [stego, 'steganography.analyze', revoked],
      ];
      const results = [];
      for (const [credential, action, token] of cases) {
        const headers = { 'Content-Type': 'application/json' };
        if (credential) headers['X-Service-Credential'] = credential;
        const response = await fetch(
          'http://127.0.0.1:3001/api/v1/auth/internal/authorization/check', {
            method: 'POST', headers, signal: AbortSignal.timeout(5000),
            body: JSON.stringify({ action, subject_token: token }),
          }
        );
        const body = await response.json();
        results.push([response.status, body.allowed ?? null, body.reason ?? null]);
      }
      console.log(JSON.stringify(results));
    `, { admin: adminToken, revoked: userToken }));
    assert.deepEqual(decisions, [
      [401, null, null], [401, null, null], [401, null, null], [401, null, null],
      [200, true, 'active_role_grants_permission'], [200, true, 'active_role_grants_permission'],
      [200, false, 'session_expired'],
    ]);
  });

  await t.test('Nginx applies the login-specific request rate limit', async () => {
    const responses = [];
    for (let index = 0; index < 6; index++) {
      responses.push(await login(adminName, randomUUID()));
    }
    assert.ok(responses.some(response => response.status === 429 && typeof response.body === 'string'),
      'Expected a gateway-generated 429 rather than the JSON error from AUTH');
    assert.ok(responses.every(({ status }) => status === 401 || status === 429));
  });
});
