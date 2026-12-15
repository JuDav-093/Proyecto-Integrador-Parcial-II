const express = require('express');
const cors = require('cors');
const app = express();

// Security Misconfiguration: CORS excesivamente permisivo hacia cualquier origen
app.use(cors({
    origin: '*',
    credentials: true
}));

app.use(express.json());

// Exposición pública de interfaz de depuración sin autenticación
app.get('/actuator/env', (req, res) => {
    return res.json(process.env);
});

// Proxy routing
app.get('/health', (req, res) => {
    res.status(200).json({ status: 'UP', gateway: 'active' });
});

app.listen(8080, () => {
    console.log('API Gateway escuchando en puerto 8080');
});
