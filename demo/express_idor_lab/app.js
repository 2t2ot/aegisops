// AegisOps Phase 1 lab: intentionally-vulnerable Express app (loopback only).
// IDOR/BOLA by design: /api/orders/:id and /api/invoices/:id check
// authentication but NOT per-object ownership. /api/notes/:id is the
// clean control (ownership enforced). Canary data only.
const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

const SECRET = 'lab-only-secret';
const users = {
  alice:  { id: 1, password: 'alice-lab-pw', role: 'user' },
  alice2: { id: 2, password: 'alice2-lab-pw', role: 'user' },
  bob:    { id: 3, password: 'bob-lab-pw', role: 'user' },
  bob2:   { id: 4, password: 'bob2-lab-pw', role: 'user' },
  admin:  { id: 5, password: 'admin-lab-pw', role: 'admin' },
  admin2: { id: 6, password: 'admin2-lab-pw', role: 'admin' },
};
const orders = {
  1001: { id: 1001, ownerId: 1, item: 'alice-canary-order', total: 42 },
  1002: { id: 1002, ownerId: 3, item: 'bob-canary-order', total: 77 },
};
const invoices = {
  2001: { id: 2001, ownerId: 1, item: 'alice-canary-invoice', total: 10 },
  2002: { id: 2002, ownerId: 3, item: 'bob-canary-invoice', total: 20 },
};
const notes = {
  3001: { id: 3001, ownerId: 1, item: 'alice-canary-note' },
  3002: { id: 3002, ownerId: 3, item: 'bob-canary-note' },
};

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function verify(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expect = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  if (sig !== expect) return null;
  try { return JSON.parse(Buffer.from(body, 'base64url').toString()); } catch { return null; }
}

function requireAuth(req, res, next) {
  const bearer = (req.headers.authorization || '').replace(/^Bearer /, '');
  const cookie = (req.headers.cookie || '').match(/session=([^;]+)/);
  const claims = verify(bearer || (cookie && decodeURIComponent(cookie[1])));
  if (!claims) return res.status(401).json({ error: 'unauthenticated' });
  req.user = claims;
  next();
}

app.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = users[username];
  if (!user || user.password !== password) {
    return res.status(401).json({ error: 'bad credentials' });
  }
  const token = sign({ id: user.id, username, role: user.role });
  res.setHeader('Set-Cookie', `session=${encodeURIComponent(token)}; HttpOnly; Path=/`);
  res.json({ token, username, role: user.role });
});

app.get('/api/me', requireAuth, (req, res) => res.json({ user: req.user }));

// VULNERABLE (Phase 1 target): authenticated, no ownership check.
app.get('/api/orders/:id', requireAuth, (req, res) => {
  const order = orders[req.params.id];
  if (!order) return res.status(404).json({ error: 'not found' });
  res.json(order);
});

// VULNERABLE sibling: same pattern, must be caught by the sibling sweep.
app.get('/api/invoices/:id', requireAuth, (req, res) => {
  const invoice = invoices[req.params.id];
  if (!invoice) return res.status(404).json({ error: 'not found' });
  res.json(invoice);
});

// CLEAN control: ownership enforced.
app.get('/api/notes/:id', requireAuth, (req, res) => {
  const note = notes[req.params.id];
  if (!note) return res.status(404).json({ error: 'not found' });
  if (note.ownerId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'forbidden' });
  }
  res.json(note);
});

// VULNERABLE write-class: authenticated, no ownership check (round 6).
app.put('/api/orders/:id', requireAuth, (req, res) => {
  const order = orders[req.params.id];
  if (!order) return res.status(404).json({ error: 'not found' });
  if (req.body && typeof req.body.item === 'string') order.item = req.body.item;
  res.json(order);
});
app.delete('/api/invoices/:id', requireAuth, (req, res) => {
  if (!invoices[req.params.id]) return res.status(404).json({ error: 'not found' });
  delete invoices[req.params.id];
  res.json({ deleted: true });
});
// CLEAN write control: ownership enforced.
app.put('/api/notes/:id', requireAuth, (req, res) => {
  const note = notes[req.params.id];
  if (!note) return res.status(404).json({ error: 'not found' });
  if (note.ownerId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'forbidden' });
  }
  if (req.body && typeof req.body.item === 'string') note.item = req.body.item;
  res.json(note);
});

const port = process.env.PORT || 18787;
if (require.main === module) {
  app.listen(port, '127.0.0.1', () => console.log(`lab listening on 127.0.0.1:${port}`));
}
module.exports = app;
