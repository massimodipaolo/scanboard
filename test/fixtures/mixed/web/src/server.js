import express from 'express';
import { apiKey } from './config.js';

const app = express();

// deliberate problem, for the scanners to find: input echoed into the page (reflected XSS)
app.get('/hello', (req, res) => {
  res.send(`<p>Hello ${req.query.name}</p>`);
});

app.get('/stock', async (req, res) => {
  const r = await fetch('https://example.invalid/stock', { headers: { 'x-api-key': apiKey } });
  res.json(await r.json());
});

app.listen(3000);
