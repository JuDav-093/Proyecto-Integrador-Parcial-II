/**
 * Local AUTH and STEGO demonstration with process-scoped credentials.
 * Usage: node scripts/run-demo-servers.js
 */

const { generateKeyPairSync, randomBytes, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const express = require('../stego-ms/node_modules/express');
const jwt = require('../stego-ms/node_modules/jsonwebtoken');

const HOST = '127.0.0.1';
const ISSUER = 'dss-demo-auth';
const AUDIENCE = 'dss-demo-stego';
const ROLES = ['ADMIN', 'ANALYST'];
const ACTIONS = new Set(['steganography.analyze', 'steganography.view_result']);

async function listen(app, port) {
  const server = app.listen(port, HOST);
  await once(server, 'listening');
  return server;
}

function authDemo(privateKey, publicKey, credential) {
  const app = express();
  const subject = randomUUID();
  app.use(express.json());

  app.post('/api/v1/auth/login', (req, res) => {
    const username = req.body?.identifier || req.body?.username || 'demo-user';
    const accessToken = jwt.sign({ username, roles: ROLES }, privateKey, {
      algorithm: 'RS256', subject, issuer: ISSUER, audience: AUDIENCE, expiresIn: '4h'
    });
    res.set('Cache-Control', 'no-store').json({
      accessToken, token_type: 'Bearer', expires_in: 14400,
      user: { id: subject, username, roles: ROLES }
    });
  });

  app.post(['/api/v1/auth/internal/authorization/check', '/internal/authorization/check'], (req, res) => {
    if (req.get('X-Service-Credential') !== credential) return res.sendStatus(401);
    const { subject_token, action, resource_id } = req.body || {};
    try {
      jwt.verify(subject_token, publicKey, { algorithms: ['RS256'], issuer: ISSUER, audience: AUDIENCE, subject });
    } catch {
      return res.sendStatus(401);
    }
    return res.json({
      subject_id: subject, action, resource_id,
      allowed: ACTIONS.has(action), reason: 'local_demo_policy'
    });
  });

  return app;
}

async function startDemoServers({ authPort = 3001, stegoPort = 4000 } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const credential = randomBytes(32).toString('hex');
  const storage = mkdtempSync(join(tmpdir(), 'dss-demo-'));
  let authServer;
  let stegoServer;
  async function close() {
    const servers = [authServer, stegoServer].filter(Boolean);
    await Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve))));
    rmSync(storage, { recursive: true, force: true });
  }

  try {
    authServer = await listen(authDemo(privateKey, publicKey, credential), authPort);
    Object.assign(process.env, {
      AUTH_BASE_URL: `http://${HOST}:${authServer.address().port}`,
      AUTH_PUBLIC_KEY: publicKey.export({ type: 'spki', format: 'pem' }),
      AUTH_SERVICE_CREDENTIAL: credential,
      JWT_ISSUER: ISSUER, JWT_AUDIENCE: AUDIENCE, JWT_ALGORITHM: 'RS256',
      NO_PROXY: HOST, no_proxy: HOST, AUDIT_EVENTS_URL: '',
      STORAGE_TEMP_PATH: join(storage, 'temporary'),
      STORAGE_QUARANTINE_PATH: join(storage, 'quarantine')
    });

    const app = require('../stego-ms/src/app');
    const engineService = require('../stego-ms/src/services/steganographyEngine.service');
    const resultsService = require('../stego-ms/src/services/results.service');
    require('../stego-ms/src/services/fileStorage.service').ensureDirectories();
    engineService.registerEngine(require('../stego-ms/src/engine/lsbEngine'));

    const records = new Map();
    resultsService.registerRepository({
      save: async (record) => {
        records.set(record.analysis_id, record);
        return record;
      },
      findById: async (id) => records.get(id) || null
    });

    stegoServer = await listen(app, stegoPort);
    return { authServer, stegoServer, close };
  } catch (error) {
    await close();
    throw error;
  }
}

if (require.main === module) {
  startDemoServers().then(({ authServer, stegoServer, close }) => {
    console.log(`AUTH demo http://${HOST}:${authServer.address().port}/api/v1/auth/login`);
    console.log(`STEGO demo http://${HOST}:${stegoServer.address().port}/health`);
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => { void close(); });
  }).catch((error) => {
    console.error('No se pudo iniciar la demostración:', error.message);
    process.exitCode = 1;
  });
}

module.exports = { startDemoServers };

