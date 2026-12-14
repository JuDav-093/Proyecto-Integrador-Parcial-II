const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { test } = require('node:test');
const jwt = require('../../stego-ms/node_modules/jsonwebtoken');
const { startDemoServers } = require('../run-demo-servers');

test('demo runs on loopback with an isolated signer and protects its internal route', async (t) => {
  const { publicKey: otherKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  process.env.AUTH_PUBLIC_KEY = otherKey.export({ type: 'spki', format: 'pem' });
  process.env.AUDIT_EVENTS_URL = 'http://127.0.0.1:1';
  const demo = await startDemoServers({ authPort: 0, stegoPort: 0 });
  t.after(() => demo.close());
  assert.equal(demo.authServer.address().address, '127.0.0.1');
  assert.equal(demo.stegoServer.address().address, '127.0.0.1');
  assert.equal(process.env.AUDIT_EVENTS_URL, '');

  const auth = `http://127.0.0.1:${demo.authServer.address().port}`;
  const stego = `http://127.0.0.1:${demo.stegoServer.address().port}`;
  const login = await fetch(`${auth}/api/v1/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
  });
  assert.equal(login.status, 200);
  assert.equal(login.headers.get('cache-control'), 'no-store');
  const { accessToken } = await login.json();
  const claims = jwt.verify(accessToken, process.env.AUTH_PUBLIC_KEY, { algorithms: ['RS256'] });
  assert.equal(claims.iss, 'dss-demo-auth');
  assert.equal(claims.aud, 'dss-demo-stego');
  assert.throws(() => jwt.verify(accessToken, otherKey, { algorithms: ['RS256'] }));
  const internal = await fetch(`${auth}/internal/authorization/check`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
  });
  assert.equal(internal.status, 401);
  const result = await fetch(`${stego}/api/steganography/results/${claims.sub}`, {
    headers: { Authorization: `Bearer ${accessToken}` }
  });
  assert.equal(result.status, 404, 'The authorized demo reaches its empty in-memory repository');
});
