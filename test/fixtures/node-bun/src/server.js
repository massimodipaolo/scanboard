import express from 'express';

const app = express();

// deliberate problem, for the scanners to find: input echoed into the page (reflected XSS)
app.get('/hello', (req, res) => {
  res.send(`<p>Hello ${req.query.name}</p>`);
});

app.listen(3000);
