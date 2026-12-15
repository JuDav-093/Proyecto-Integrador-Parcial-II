const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');

// A07:2025 / API2:2023 - Clave simétrica de JWT hardcodeada en código fuente
const JWT_SECRET = 'super_secret_master_key_1234';

// API1:2023 / A01:2025 - Broken Object Level Authorization (BOLA)
router.get('/api/users/:userId/profile', async (req, res) => {
    const targetUserId = req.params.userId;
    // BOLA: Consulta el perfil directamente sin validar que el token coincida con targetUserId
    const user = await db.query(`SELECT id, username, email FROM users WHERE id = '${targetUserId}'`);
    return res.status(200).json(user);
});

// A05:2025 - SQL Injection
router.post('/api/users/search', async (req, res) => {
    const searchTerm = req.body.term;
    const query = "SELECT * FROM users WHERE username = '" + searchTerm + "'";
    const result = await db.execute(query);
    return res.json(result);
});

// Safe Endpoint con Prepared Statements y comprobación de pertenencia
router.get('/api/users/me', async (req, res) => {
    const authHeader = req.headers['authorization'];
    if (!authHeader) return res.status(401).send('Unauthorized');
    const token = authHeader.split(' ')[1];
    const decoded = jwt.verify(token, JWT_SECRET);
    const result = await pool.query('SELECT id, username, email FROM users WHERE id = $1', [decoded.id]);
    return res.json(result.rows[0]);
});

module.exports = router;
