/**
 * Script de generación y rotación segura de claves criptográficas RS256 (RSA 2048-bit)
 * Multiplataforma (Windows / Linux / macOS) sin requerir OpenSSL instalado.
 *
 * Genera el par criptográfico localmente y distribuye la clave pública a STEGO
 * y el par completo a AUTH. Las claves privadas quedan automáticamente ignoradas
 * por Git (.gitignore) para evitar su publicación en repositorios públicos.
 *
 * Uso: node scripts/generate-keys.js
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const rootDir = path.resolve(__dirname, '..');
const keysDir = path.resolve(rootDir, 'keys');
const authKeysDir = path.resolve(rootDir, 'ms-users-nestjs/src/config/keys');
const stegoKeysDir = path.resolve(rootDir, 'stego-ms/src/config/keys');

// Asegurar existencia de directorios destino
[keysDir, authKeysDir, stegoKeysDir].forEach((dir) => {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
});

console.log('[KEYS] Generando nuevo par de claves RSA 2048-bit (RS256)...');

const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: {
    type: 'spki',
    format: 'pem'
  },
  privateKeyEncoding: {
    type: 'pkcs8',
    format: 'pem'
  }
});

// Guardar en directorio raíz keys/
const privateKeyPath = path.join(keysDir, 'jwt_private.pem');
const publicKeyPath = path.join(keysDir, 'jwt_public.pem');

fs.writeFileSync(privateKeyPath, privateKey, { mode: 0o600 });
fs.writeFileSync(publicKeyPath, publicKey, { mode: 0o644 });

// Distribuir a AUTH (Requiere privada para firmar y pública para verificar)
fs.writeFileSync(path.join(authKeysDir, 'jwt_private.pem'), privateKey, { mode: 0o600 });
fs.writeFileSync(path.join(authKeysDir, 'jwt_public.pem'), publicKey, { mode: 0o644 });

// Distribuir a STEGO (Solo requiere clave pública para verificar firmas)
fs.writeFileSync(path.join(stegoKeysDir, 'auth_public_key.pem'), publicKey, { mode: 0o644 });

console.log('======================================================================');
console.log(' [OK] Claves RS256 generadas y distribuidas exitosamente.');
console.log(`      Clave Privada: ${privateKeyPath} (Protegido por .gitignore)`);
console.log(`      Clave Pública: ${publicKeyPath}`);
console.log('      AUTH  → ms-users-nestjs/src/config/keys/');
console.log('      STEGO → stego-ms/src/config/keys/auth_public_key.pem');
console.log('======================================================================');
console.log(' AVISO DE SEGURIDAD:');
console.log(' Las claves privadas NUNCA deben ser confirmadas a GitHub ni compartidas.');
console.log(' En producción, genere un par nuevo o inyecte las claves mediante Secret Managers.');
console.log('======================================================================\n');
