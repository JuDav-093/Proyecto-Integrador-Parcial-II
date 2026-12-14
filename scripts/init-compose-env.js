const { generateKeyPairSync, randomBytes } = require('node:crypto');
const { existsSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const args = process.argv.slice(2);
const isolated = args[0] === '--directory';
if (isolated && !args[1]) throw new Error('--directory requires a path');
const destination = isolated ? path.resolve(args[1]) : root;
const envPath = path.join(destination, '.env');
const keysDir = path.join(destination, '.local-keys');
const publicPath = path.join(keysDir, 'jwt_public.pem');
const privatePath = path.join(keysDir, 'jwt_private.pem');
const gatewayPort = (isolated ? args[2] : args[0]) || '8080';
if (args.length > (isolated ? 3 : 1) || !/^\d+$/.test(gatewayPort)
    || Number(gatewayPort) < (isolated ? 0 : 1) || Number(gatewayPort) > 65535) {
  throw new Error('Usage: node scripts/init-compose-env.js [--directory path] [gateway-port]');
}
if (existsSync(envPath)) throw new Error('.env already exists. Configure it using .env.example.');
if (existsSync(privatePath) !== existsSync(publicPath)) throw new Error('Incomplete key pair in .local-keys');

if (!existsSync(privatePath)) {
  mkdirSync(keysDir, { recursive: true, mode: 0o700 });
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 3072,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  writeFileSync(privatePath, privateKey, { flag: 'wx', mode: 0o600 });
  writeFileSync(publicPath, publicKey, { flag: 'wx', mode: 0o644 });
}

const template = readFileSync(path.join(root, '.env.example'), 'utf8');
const contents = template
  .replace(/^([A-Z_]+)=$/gm, (_, name) => `${name}=${randomBytes(32).toString('hex')}`)
  .replace(/^GATEWAY_PORT=8080$/m, `GATEWAY_PORT=${gatewayPort}`);
writeFileSync(envPath, contents, { flag: 'wx', mode: 0o600 });
console.log('Created .env and validated the local key files are present.');
