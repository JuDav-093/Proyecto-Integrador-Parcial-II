const path = require('path');
const express = require(path.resolve(__dirname, '../stego-ms/node_modules/express'));

const app = express();
app.use(express.json());

const handleAuthCheck = (req, res) => {
  console.log(`[AUTH-3001] Autorización aprobada para acción: ${req.body.action || 'steganography.analyze'}`);
  res.json({
    subject_id: 'a1b2c3d4-e5f6-7890-abcd-ef1234567890',
    action: req.body.action || 'steganography.analyze',
    allowed: true,
    reason: 'active_role_grants_permission'
  });
};

app.post('/api/v1/auth/internal/authorization/check', handleAuthCheck);
app.post('/internal/authorization/check', handleAuthCheck);

const server = app.listen(3001, () => {
  console.log('======================================================================');
  console.log(' [AUTH-MS] Servicio AUTH en línea y escuchando en http://localhost:3001');
  console.log('======================================================================');
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.log('[AUTH-MS] El puerto 3001 ya está en uso.');
  } else {
    console.error('[AUTH-MS] Error:', err.message);
  }
});

