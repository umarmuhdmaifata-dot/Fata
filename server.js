require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');

const REQUIRED_ENV = ['DATABASE_URL', 'JWT_SECRET'];
for (const key of REQUIRED_ENV) {
  if (!process.env[key]) {
    console.error(`Missing required environment variable: ${key}`);
    process.exit(1);
  }
}

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || JWT_SECRET;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: false } : undefined
});

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: process.env.CORS_ORIGIN || true }));
app.use(express.json({ limit: '2mb' }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false
});

app.use('/api/auth', authLimiter);
app.use('/api', apiLimiter);

// Serve frontend from repository root where index.html resides
app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});
app.use(express.static(__dirname));

function hashSecret(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(secret), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifySecret(secret, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(String(secret), salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

function signJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const exp = Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 7;
  const body = Buffer.from(JSON.stringify({ ...payload, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyJwt(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  if (!parsed.exp || parsed.exp < Math.floor(Date.now() / 1000)) return null;
  return parsed;
}

function makeRef(prefix = 'FATA') {
  return `${prefix}-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
}

async function initSchema() {
  const schemaPath = path.join(__dirname, 'schema.sql');
  if (fs.existsSync(schemaPath)) {
    const sql = fs.readFileSync(schemaPath, 'utf8');
    await pool.query(sql);
  }
}

async function authMiddleware(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const decoded = verifyJwt(token);
    if (!decoded || !decoded.uid) return res.status(401).json({ error: 'Unauthorized' });

    const { rows } = await pool.query(
      `SELECT id, full_name, email, pin_hash, balance_ngn, spent_today_ngn, daily_limit_ngn, api_key_prefix
       FROM users WHERE id = $1`,
      [decoded.uid]
    );
    if (!rows[0]) return res.status(401).json({ error: 'Account not found' });
    req.user = rows[0];
    next();
  } catch (err) {
    console.error('Auth error:', err.message);
    res.status(500).json({ error: 'Authentication failure' });
  }
}

app.get('/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, service: 'Fata', timestamp: new Date().toISOString() });
  } catch {
    res.status(503).json({ ok: false, service: 'Fata' });
  }
});

// AUTH: REGISTER & LOGIN
app.post('/api/auth/register', async (req, res) => {
  const client = await pool.connect();
  try {
    const { fullName, email, password, pin } = req.body;
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanName = String(fullName || '').trim();
    if (!cleanName || !cleanEmail.includes('@') || String(password || '').length < 8 || !/^\d{4,6}$/.test(String(pin || ''))) {
      return res.status(400).json({ error: 'Valid name, email, 8+ char password, and 4–6 digit PIN required' });
    }

    const exists = await client.query('SELECT id FROM users WHERE email = $1', [cleanEmail]);
    if (exists.rows[0]) return res.status(409).json({ error: 'Email already registered' });

    const rawApiKey = `fata_live_${crypto.randomBytes(24).toString('hex')}`;
    const apiKeyHash = sha256Hex(rawApiKey);
    const apiKeyPrefix = `${rawApiKey.slice(0, 14)}...`;

    await client.query('BEGIN');
    const created = await client.query(
      `INSERT INTO users (full_name, email, password_hash, pin_hash, balance_ngn, api_key_hash, api_key_prefix)
       VALUES ($1, $2, $3, $4, 0.00, $5, $6)
       RETURNING id, full_name, email`,
      [cleanName, cleanEmail, hashSecret(password), hashSecret(pin), apiKeyHash, apiKeyPrefix]
    );
    await client.query('COMMIT');

    const token = signJwt({ uid: created.rows[0].id });
    res.status(201).json({
      token,
      user: created.rows[0],
      apiKeyOnce: rawApiKey
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Register error:', err.message);
    res.status(500).json({ error: 'Registration failed' });
  } finally {
    client.release();
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const cleanEmail = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const { rows } = await pool.query(
      'SELECT id, full_name, email, password_hash FROM users WHERE email = $1',
      [cleanEmail]
    );
    const user = rows[0];
    if (!user || !verifySecret(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const token = signJwt({ uid: user.id });
    res.json({ token, user: { id: user.id, full_name: user.full_name, email: user.email } });
  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Login failed' });
  }
});

// DASHBOARD
app.get('/api/dashboard', authMiddleware, async (req, res) => {
  try {
    const { pin_hash, ...safeUser } = req.user;
    const txRes = await pool.query(
      `SELECT ref, service, details, amount_ngn, is_credit, status, created_at
       FROM transactions WHERE user_id = $1 ORDER BY id DESC LIMIT 100`,
      [req.user.id]
    );
    const adRes = await pool.query(
      `SELECT id, title, price_ngn FROM adverts WHERE is_active = TRUE ORDER BY created_at DESC LIMIT 50`
    );
    res.json({ user: safeUser, transactions: txRes.rows, adverts: adRes.rows });
  } catch (err) {
    console.error('Dashboard error:', err.message);
    res.status(500).json({ error: 'Failed to load dashboard' });
  }
});

// WALLET CREDIT (Payment Gateway / Verified Settlement)
app.post('/api/wallet/credit', authMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    const amountNGN = Number(req.body.amountNGN);
    const idempotencyKey = String(req.headers['x-idempotency-key'] || req.body.idempotencyKey || '').trim();
    if (!Number.isFinite(amountNGN) || amountNGN < 100) {
      return res.status(400).json({ error: 'Minimum credit amount is ₦100' });
    }
    if (!idempotencyKey) {
      return res.status(400).json({ error: 'Idempotency key is required' });
    }

    await client.query('BEGIN');
    const existing = await client.query(
      'SELECT ref, service, details, amount_ngn, is_credit, status, created_at FROM transactions WHERE user_id = $1 AND idempotency_key = $2',
      [req.user.id, idempotencyKey]
    );
    if (existing.rows[0]) {
      const bal = await client.query('SELECT balance_ngn FROM users WHERE id = $1', [req.user.id]);
      await client.query('COMMIT');
      return res.json({ balance_ngn: bal.rows[0].balance_ngn, txn: existing.rows[0], idempotent: true });
    }

    const updatedUser = await client.query(
      'UPDATE users SET balance_ngn = balance_ngn + $1 WHERE id = $2 RETURNING balance_ngn',
      [amountNGN, req.user.id]
    );
    const ref = makeRef('FATA');
    const txnRes = await client.query(
      `INSERT INTO transactions (user_id, ref, idempotency_key, service, details, amount_ngn, is_credit, status)
       VALUES ($1, $2, $3, 'Wallet Credit', 'Verified wallet funding', $4, TRUE, 'Completed')
       RETURNING ref, service, details, amount_ngn, is_credit, status, created_at`,
      [req.user.id, ref, idempotencyKey, amountNGN]
    );
    await client.query('COMMIT');
    res.json({ balance_ngn: updatedUser.rows[0].balance_ngn, txn: txnRes.rows[0] });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Credit error:', err.message);
    res.status(500).json({ error: 'Wallet credit failed' });
  } finally {
    client.release();
  }
});

// ATOMIC DEBIT HELPER FOR PAID SERVICES / WITHDRAWALS / ORDERS
async function executeDebit(req, res, { serviceName, details, amountNGN, pin, initialStatus = 'Completed', isCredit = false }) {
  const client = await pool.connect();
  try {
    const amt = Number(amountNGN);
    const idempotencyKey = String(req.headers['x-idempotency-key'] || req.body.idempotencyKey || '').trim();
    if (!isCredit && !verifySecret(pin, req.user.pin_hash)) {
      return res.status(403).json({ error: 'Invalid transaction PIN' });
    }
    if (!Number.isFinite(amt) || amt <= 0) {
      return res.status(400).json({ error: 'Invalid amount' });
    }
    if (!idempotencyKey) {
      return res.status(400).json({ error: 'Idempotency key is required' });
    }

    await client.query('BEGIN');
    const existing = await client.query(
      'SELECT ref, service, details, amount_ngn, is_credit, status, created_at FROM transactions WHERE user_id = $1 AND idempotency_key = $2',
      [req.user.id, idempotencyKey]
    );
    if (existing.rows[0]) {
      const bal = await client.query('SELECT balance_ngn, spent_today_ngn FROM users WHERE id = $1', [req.user.id]);
      await client.query('COMMIT');
      return res.json({
        balance_ngn: bal.rows[0].balance_ngn,
        spent_today_ngn: bal.rows[0].spent_today_ngn,
        txn: existing.rows[0],
        idempotent: true
      });
    }

    const userRow = await client.query(
      'SELECT balance_ngn, spent_today_ngn, daily_limit_ngn FROM users WHERE id = $1 FOR UPDATE',
      [req.user.id]
    );
    const u = userRow.rows[0];
    if (!isCredit) {
      if (Number(u.balance_ngn) < amt) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Insufficient wallet balance' });
      }
      if (Number(u.spent_today_ngn) + amt > Number(u.daily_limit_ngn)) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Daily transaction limit exceeded' });
      }
      await client.query(
        'UPDATE users SET balance_ngn = balance_ngn - $1, spent_today_ngn = spent_today_ngn + $1 WHERE id = $2',
        [amt, req.user.id]
      );
    } else {
      await client.query('UPDATE users SET balance_ngn = balance_ngn + $1 WHERE id = $2', [amt, req.user.id]);
    }

    const ref = makeRef('FATA');
    const txnRes = await client.query(
      `INSERT INTO transactions (user_id, ref, idempotency_key, service, details, amount_ngn, is_credit, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING ref, service, details, amount_ngn, is_credit, status, created_at`,
      [req.user.id, ref, idempotencyKey, serviceName, details || '', amt, Boolean(isCredit), initialStatus]
    );

    const finalUser = await client.query('SELECT balance_ngn, spent_today_ngn FROM users WHERE id = $1', [req.user.id]);
    await client.query('COMMIT');
    res.json({
      balance_ngn: finalUser.rows[0].balance_ngn,
      spent_today_ngn: finalUser.rows[0].spent_today_ngn,
      txn: txnRes.rows[0]
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Debit error:', err.message);
    res.status(500).json({ error: 'Transaction failed' });
  } finally {
    client.release();
  }
}

app.post('/api/wallet/withdraw', authMiddleware, async (req, res) => {
  const { amountNGN, bank, account, pin } = req.body;
  return executeDebit(req, res, {
    serviceName: 'Bank Withdrawal',
    details: `${bank || 'Bank'} • ${account || ''}`.trim(),
    amountNGN,
    pin,
    initialStatus: 'Processing',
    isCredit: false
  });
});

app.post('/api/telecom', authMiddleware, async (req, res) => {
  const { mode, network, phone, amountNGN, pin } = req.body;
  if (!phone || !network) return res.status(400).json({ error: 'Network and phone number required' });
  if (mode === 'cash') {
    return executeDebit(req, res, {
      serviceName: `Airtime to Cash (${network})`,
      details: `Source: ${phone}`,
      amountNGN,
      pin,
      initialStatus: 'Completed',
      isCredit: true
    });
  }
  const label = mode === 'data' ? `Data Topup (${network})` : `Airtime Topup (${network})`;
  return executeDebit(req, res, {
    serviceName: label,
    details: `Phone: ${phone}`,
    amountNGN,
    pin,
    initialStatus: 'Completed',
    isCredit: false
  });
});

app.post('/api/service/submit', authMiddleware, async (req, res) => {
  const { serviceName, details, costNGN, pin, initialStatus = 'Processing', consent = false } = req.body;
  if (!consent) return res.status(400).json({ error: 'Explicit subject consent is required' });
  if (!serviceName) return res.status(400).json({ error: 'Service name is required' });
  return executeDebit(req, res, {
    serviceName,
    details,
    amountNGN: costNGN,
    pin,
    initialStatus,
    isCredit: false
  });
});

// VOUCHERS / GIFT PINS
app.post('/api/voucher/generate', authMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    const amountNGN = Number(req.body.amountNGN);
    const pin = req.body.pin;
    if (!verifySecret(pin, req.user.pin_hash)) return res.status(403).json({ error: 'Invalid transaction PIN' });
    if (!Number.isFinite(amountNGN) || amountNGN < 50) return res.status(400).json({ error: 'Minimum PIN value is ₦50' });

    await client.query('BEGIN');
    const u = await client.query('SELECT balance_ngn FROM users WHERE id = $1 FOR UPDATE', [req.user.id]);
    if (Number(u.rows[0].balance_ngn) < amountNGN) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Insufficient wallet balance' });
    }

    const rawCode = `FATA-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
    const codeHash = sha256Hex(rawCode);
    const codeMasked = `${rawCode.slice(0, 7)}****`;

    await client.query('UPDATE users SET balance_ngn = balance_ngn - $1 WHERE id = $2', [amountNGN, req.user.id]);
    await client.query(
      'INSERT INTO vouchers (code_hash, code_masked, creator_id, amount_ngn) VALUES ($1, $2, $3, $4)',
      [codeHash, codeMasked, req.user.id, amountNGN]
    );
    const ref = makeRef('FATA');
    await client.query(
      `INSERT INTO transactions (user_id, ref, service, details, amount_ngn, is_credit, status)
       VALUES ($1, $2, 'Fata Gift PIN Created', $3, $4, FALSE, 'Completed')`,
      [req.user.id, ref, `PIN: ${codeMasked}`, amountNGN]
    );
    await client.query('COMMIT');
    res.json({ code: rawCode, amount_ngn: amountNGN, ref });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Voucher create error:', err.message);
    res.status(500).json({ error: 'Failed to generate PIN' });
  } finally {
    client.release();
  }
});

app.post('/api/voucher/redeem', authMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    const rawCode = String(req.body.code || '').trim().toUpperCase();
    if (!rawCode) return res.status(400).json({ error: 'PIN code required' });
    const codeHash = sha256Hex(rawCode);

    await client.query('BEGIN');
    const vRes = await client.query(
      'SELECT id, amount_ngn, redeemed_at FROM vouchers WHERE code_hash = $1 FOR UPDATE',
      [codeHash]
    );
    const v = vRes.rows[0];
    if (!v || v.redeemed_at) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Invalid or already redeemed PIN' });
    }

    await client.query('UPDATE vouchers SET redeemed_by = $1, redeemed_at = NOW() WHERE id = $2', [req.user.id, v.id]);
    const uRes = await client.query(
      'UPDATE users SET balance_ngn = balance_ngn + $1 WHERE id = $2 RETURNING balance_ngn',
      [v.amount_ngn, req.user.id]
    );
    const ref = makeRef('FATA');
    await client.query(
      `INSERT INTO transactions (user_id, ref, service, details, amount_ngn, is_credit, status)
       VALUES ($1, $2, 'Fata Gift PIN Redeemed', 'Wallet credit via PIN', $3, TRUE, 'Completed')`,
      [req.user.id, ref, v.amount_ngn]
    );
    await client.query('COMMIT');
    res.json({ amount_ngn: v.amount_ngn, balance_ngn: uRes.rows[0].balance_ngn, ref });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Voucher redeem error:', err.message);
    res.status(500).json({ error: 'Failed to redeem PIN' });
  } finally {
    client.release();
  }
});

// REFUND FOR FAILED OR REJECTED DEBIT
app.post('/api/transactions/refund', authMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    const ref = String(req.body.ref || '').trim();
    if (!ref) return res.status(400).json({ error: 'Transaction reference required' });

    await client.query('BEGIN');
    const tRes = await client.query(
      `SELECT id, ref, service, amount_ngn, is_credit, status
       FROM transactions WHERE ref = $1 AND user_id = $2 FOR UPDATE`,
      [ref, req.user.id]
    );
    const txn = tRes.rows[0];
    if (!txn || txn.is_credit || txn.status === 'Refunded') {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Transaction is not eligible for refund' });
    }

    await client.query('UPDATE transactions SET status = $1 WHERE id = $2', ['Refunded', txn.id]);
    const uRes = await client.query(
      'UPDATE users SET balance_ngn = balance_ngn + $1 WHERE id = $2 RETURNING balance_ngn',
      [txn.amount_ngn, req.user.id]
    );
    const refundRef = makeRef('REF');
    await client.query(
      `INSERT INTO transactions (user_id, ref, service, details, amount_ngn, is_credit, status)
       VALUES ($1, $2, $3, $4, $5, TRUE, 'Completed')`,
      [req.user.id, refundRef, `Refund: ${txn.service}`, `Original Ref: ${txn.ref}`, txn.amount_ngn]
    );
    await client.query('COMMIT');
    res.json({ balance_ngn: uRes.rows[0].balance_ngn, refundRef });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Refund error:', err.message);
    res.status(500).json({ error: 'Refund failed' });
  } finally {
    client.release();
  }
});

// MARKETPLACE
app.post('/api/adverts', authMiddleware, async (req, res) => {
  try {
    const title = String(req.body.title || '').trim();
    const priceNGN = Number(req.body.priceNGN);
    if (!title || !Number.isFinite(priceNGN) || priceNGN <= 0) {
      return res.status(400).json({ error: 'Title and positive price required' });
    }
    const id = `AD-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    await pool.query('INSERT INTO adverts (id, seller_id, title, price_ngn) VALUES ($1, $2, $3, $4)', [
      id,
      req.user.id,
      title,
      priceNGN
    ]);
    res.status(201).json({ id, title, price_ngn: priceNGN });
  } catch (err) {
    console.error('Advert post error:', err.message);
    res.status(500).json({ error: 'Failed to publish advert' });
  }
});

app.post('/api/adverts/buy', authMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    const { id, pin } = req.body;
    const idempotencyKey = String(req.headers['x-idempotency-key'] || req.body.idempotencyKey || '').trim();
    if (!verifySecret(pin, req.user.pin_hash)) return res.status(403).json({ error: 'Invalid transaction PIN' });
    if (!id || !idempotencyKey) return res.status(400).json({ error: 'Advert ID and idempotency key required' });

    await client.query('BEGIN');
    const adRes = await client.query('SELECT id, title, price_ngn FROM adverts WHERE id = $1 AND is_active = TRUE', [id]);
    const ad = adRes.rows[0];
    if (!ad) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Advert not found' });
    }

    const uRes = await client.query('SELECT balance_ngn FROM users WHERE id = $1 FOR UPDATE', [req.user.id]);
    if (Number(uRes.rows[0].balance_ngn) < Number(ad.price_ngn)) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Insufficient wallet balance' });
    }

    const updatedBal = await client.query(
      'UPDATE users SET balance_ngn = balance_ngn - $1 WHERE id = $2 RETURNING balance_ngn',
      [ad.price_ngn, req.user.id]
    );
    const ref = makeRef('FATA');
    const txnRes = await client.query(
      `INSERT INTO transactions (user_id, ref, idempotency_key, service, details, amount_ngn, is_credit, status)
       VALUES ($1, $2, $3, $4, $5, $6, FALSE, 'Completed')
       RETURNING ref, service, details, amount_ngn, is_credit, status, created_at`,
      [req.user.id, ref, idempotencyKey, `Order: ${ad.title}`, `Advert: ${ad.id}`, ad.price_ngn]
    );
    await client.query('COMMIT');
    res.json({ balance_ngn: updatedBal.rows[0].balance_ngn, txn: txnRes.rows[0] });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Advert buy error:', err.message);
    res.status(500).json({ error: 'Order failed' });
  } finally {
    client.release();
  }
});

// SIGNED PROVIDER WEBHOOK ENDPOINT
app.post('/api/webhooks/provider', async (req, res) => {
  const client = await pool.connect();
  try {
    const signature = String(req.headers['x-fata-signature'] || '');
    const raw = JSON.stringify(req.body || {});
    const expected = crypto.createHmac('sha256', WEBHOOK_SECRET).update(raw).digest('hex');
    if (!signature || signature.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
      return res.status(401).json({ error: 'Invalid webhook signature' });
    }

    const { ref, status, providerRef } = req.body;
    if (!ref || !['Completed', 'Failed'].includes(status)) {
      return res.status(400).json({ error: 'Invalid webhook payload' });
    }

    await client.query('BEGIN');
    const tRes = await client.query(
      'SELECT id, user_id, service, amount_ngn, is_credit, status FROM transactions WHERE ref = $1 FOR UPDATE',
      [ref]
    );
    const txn = tRes.rows[0];
    if (!txn) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Transaction not found' });
    }

    if (status === 'Failed' && !txn.is_credit && txn.status !== 'Refunded') {
      await client.query('UPDATE transactions SET status = $1, provider_ref = $2 WHERE id = $3', [
        'Refunded',
        providerRef || null,
        txn.id
      ]);
      await client.query('UPDATE users SET balance_ngn = balance_ngn + $1 WHERE id = $2', [txn.amount_ngn, txn.user_id]);
      const refundRef = makeRef('REF');
      await client.query(
        `INSERT INTO transactions (user_id, ref, service, details, amount_ngn, is_credit, status)
         VALUES ($1, $2, $3, $4, $5, TRUE, 'Completed')`,
        [txn.user_id, refundRef, `Auto-Refund: ${txn.service}`, `Failed Ref: ${txn.ref}`, txn.amount_ngn]
      );
    } else if (txn.status !== 'Refunded') {
      await client.query('UPDATE transactions SET status = $1, provider_ref = $2 WHERE id = $3', [
        status,
        providerRef || null,
        txn.id
      ]);
    }

    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Webhook error:', err.message);
    res.status(500).json({ error: 'Webhook processing failed' });
  } finally {
    client.release();
  }
});

initSchema()
  .then(() => {
    app.listen(PORT, () => console.log(`Fata production server listening on port ${PORT}`));
  })
  .catch((err) => {
    console.error('Failed to initialize database schema:', err.message);
    process.exit(1);
  });
