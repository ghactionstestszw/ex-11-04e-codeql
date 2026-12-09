// Intentional vulnerabilities for CodeQL to detect.
const express = require('express');
const { Pool } = require('pg');
const path = require('path');
const { execFile } = require('child_process');

const app = express();
app.use(express.json());
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// 1: SQL injection (CWE-089)
app.get('/users', async (req, res) => {
  const result = await pool.query(`SELECT * FROM users WHERE name = '${req.query.name}'`);
  res.json(result.rows);
});

// 2: Reflected XSS (CWE-079)
app.get('/search', (req, res) => {
  res.send(`<h1>Results for: ${req.query.q}</h1>`);
});

// 3: Path traversal (CWE-022)
app.get('/files/:filename', (req, res) => {
  res.sendFile(path.join('/uploads', req.params.filename));
});

// 4: Hardcoded credentials (CWE-798) — target of the custom query
const DB_PASSWORD_PLACEHOLDER = 'placeholder';
const API_SECRET = 'sk-live-abcdef1234567890';

// 5: Open redirect (CWE-601)
app.get('/redirect', (req, res) => {
  res.redirect(req.query.url);
});

// 6: Command injection (CWE-078)
app.get('/ping', (req, res) => {
  execFile('ping', ['-c', '1', String(req.query.host)], (error, stdout) => res.send(stdout));
});

app.listen(3000);
