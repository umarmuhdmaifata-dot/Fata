const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET || 'fata_default_jwt_secret_change_in_prod';
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || 'fata_default_webhook_secret';
const USE_SSL = String(process.env.DATABASE_SSL || 'true').toLowerCase() === 'true';

if (!DATABASE_URL) {
  console.error('Missing required environment variable: DATABASE_URL');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: USE_SSL ? { rejectUnauthorized: false } : false,
});

// Farashi masu rahusa (NGN) — ana iya canzawa ta Environment Variables
const SERVICE_CATALOG = {
  NIN: {
    label: 'NIN Verification',
    category: 'verification',
    price: Number(process.env.PRICE_NIN || 100),
    endpointEnv: 'PROVIDER_NIN_URL',
  },
  BVN: {
    label: 'BVN Verification',
    category: 'verification',
    price: Number(process.env.PRICE_BVN || 120),
    endpointEnv: 'PROVIDER_BVN_URL',
  },
  JAMB: {
    label: 'JAMB Result / Slip',
    category: 'exam',
    price: Number(process.env.PRICE_JAMB || 350),
    endpointEnv: 'PROVIDER_JAMB_URL',
  },
  WAEC: {
    label: 'WAEC Result Checker',
    category: 'exam',
    price: Number(process.env.PRICE_WAEC || 600),
    endpointEnv: 'PROVIDER_WAEC_URL',
  },
  NECO: {
    label: 'NECO Result Token',
    category: 'exam',
    price: Number(process.env.PRICE_NECO || 550),
    endpointEnv: 'PROVIDER_NECO_URL',
  },
  AIRTIME: {
    label: 'Airtime Top-Up',
    category: 'vtu',
    price: null,
    endpointEnv: 'PROVIDER_VTU_URL',
  },
  DATA: {
    label: 'Data Bundle',
    category: 'vtu',
    price: null,
    endpointEnv: 'PROVIDER_VTU_URL',
  },
};

const PROVIDER_API_KEY = process.env.PROVIDER_API_KEY || '';
const DAILY_LIMIT = Number(process.env.DAILY_SPENDING_LIMIT || 500000);

app.use(express.json());
app.use(express.static(__dirname));
app.use(express.static(path.join(__dirname, 'public')));

function sendIndexHtml(res) {
  const rootIndex = path.join(__dirname, 'index.html');
  const publicIndex = path.join(__dirname, 'public', 'index.html');

  if (fs.existsSync(rootIndex)) {
    return res.sendFile(rootIndex);
  }
  if (fs.existsSync(publicIndex)) {
    return res.sendFile(publicIndex);
  }
  return res.status(404).send('index.html not found in repository.');
}

app.get('/', (req, res) => {
  return sendIndexHtml(res);
});

function signToken(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(
    JSON.stringify({ ...payload, iat: Math.floor(Date.now() / 1000) })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  const parts = (token || '').split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  const user = verifyToken(token);
  if (!user || !user.userId) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  req.user = user;
  next();
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, originalHash] = (stored || '').split(':');
  if (!salt || !originalHash) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const original = Buffer.from(originalHash, 'hex');
  if (derived.length !== original.length) return false;
  return crypto.timingSafeEqual(derived, original);
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      full_name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      wallet_balance NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      idempotency_key TEXT UNIQUE NOT NULL,
      reference TEXT UNIQUE NOT NULL,
      service_code TEXT NOT NULL,
      service_label TEXT NOT NULL,
      target_value TEXT,
      amount NUMERIC(14, 2) NOT NULL,
      status TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'sandbox',
      provider_ref TEXT,
      receipt_token TEXT NOT NULL,
      meta JSONB DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

async function executeExternalService(serviceCode, targetValue, amount) {
  const item = SERVICE_CATALOG[serviceCode];
  const endpointUrl = process.env[item.endpointEnv];

  if (endpointUrl && PROVIDER_API_KEY) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch(endpointUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${PROVIDER_API_KEY}`,
        },
        body: JSON.stringify({
          service: serviceCode,
          target: targetValue,
          amount,
        }),
        signal: controller.signal,
      });
      clearTimeout(timeout);
      const data = await response.json().catch(() => ({}));
      if (!response.ok || data.status === 'failed' || data.ok === false) {
        return {
          status: 'REFUNDED',
          mode: 'live_api',
          providerRef: data.reference || `PRV-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
          detail: data.message || 'Provider rejected or failed request; refunded to wallet.',
        };
      }
      return {
        status: 'SUCCESS',
        mode: 'live_api',
        providerRef: data.reference || `PRV-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
        detail: data.message || `${item.label} completed for ${targetValue}`,
        tokenOrPin: data.token || data.pin || data.result || null,
      };
    } catch (err) {
      clearTimeout(timeout);
      return {
        status: 'REFUNDED',
        mode: 'live_api',
        providerRef: `ERR-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
        detail: 'Provider timeout or network error; instant refund applied.',
      };
    }
  }

  return {
    status: 'SUCCESS',
    mode: 'sandbox_ready',
    providerRef: `FATA-SBX-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    detail: `${item.label} processed in fast mode for ${targetValue} (connect ${item.endpointEnv} + PROVIDER_API_KEY for live provider).`,
    tokenOrPin: ['JAMB', 'WAEC', 'NECO'].includes(serviceCode)
      ? `PIN-${crypto.randomInt(10000000, 99999999)}`
      : null,
  };
}

app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({
      ok: true,
      service: 'Fata',
      database: 'connected',
      services: Object.keys(SERVICE_CATALOG),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: 'Database unavailable' });
  }
});

app.get('/api/catalog', (req, res) => {
  res.json({
    ok: true,
    dailyLimit: DAILY_LIMIT,
    services: SERVICE_CATALOG,
  });
});

app.post('/api/auth/register', async (req, res) => {
  const { fullName, email, password } = req.body || {};
  const cleanName = String(fullName || '').trim() || 'Fata User';
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const cleanPass = String(password || '');

  if (!normalizedEmail || !normalizedEmail.includes('@') || cleanPass.length < 4) {
    return res.status(400).json({
      ok: false,
      error: 'Enter a valid email and password (at least 4 characters)',
    });
  }

  try {
    const existing = await pool.query('SELECT id FROM users WHERE email = $1', [normalizedEmail]);
    if (existing.rows.length > 0) {
      return res.status(409).json({
        ok: false,
        error: 'This email already has an account. Click Login instead.',
      });
    }
    const created = await pool.query(
      `INSERT INTO users (full_name, email, password_hash, wallet_balance)
       VALUES ($1, $2, $3, 0.00)
       RETURNING id, full_name, email, wallet_balance`,
      [cleanName, normalizedEmail, hashPassword(cleanPass)]
    );
    const u = created.rows[0];
    const token = signToken({ userId: u.id, email: u.email });
    res.status(201).json({
      ok: true,
      token,
      user: {
        id: u.id,
        fullName: u.full_name,
        email: u.email,
        walletBalance: Number(u.wallet_balance),
      },
    });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ ok: false, error: 'Could not create account right now' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const cleanPass = String(password || '');

  if (!normalizedEmail || !cleanPass) {
    return res.status(400).json({ ok: false, error: 'Please enter both email and password' });
  }

  try {
    const found = await pool.query(
      'SELECT id, full_name, email, password_hash, wallet_balance FROM users WHERE email = $1',
      [normalizedEmail]
    );
    if (found.rows.length === 0) {
      return res.status(401).json({
        ok: false,
        error: 'Account not found for this email. Click Register to create one.',
      });
    }
    if (!verifyPassword(cleanPass, found.rows[0].password_hash)) {
      return res.status(401).json({ ok: false, error: 'Incorrect password. Try again.' });
    }
    const u = found.rows[0];
    const token = signToken({ userId: u.id, email: u.email });
    res.json({
      ok: true,
      token,
      user: {
        id: u.id,
        fullName: u.full_name,
        email: u.email,
        walletBalance: Number(u.wallet_balance),
      },
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ ok: false, error: 'Login service error' });
  }
});

app.get('/api/dashboard', authMiddleware, async (req, res) => {
  try {
    const userRes = await pool.query(
      'SELECT id, full_name, email, wallet_balance FROM users WHERE id = $1',
      [req.user.userId]
    );
    if (userRes.rows.length === 0) {
      return res.status(404).json({ ok: false, error: 'User not found' });
    }

    const spentRes = await pool.query(
      `SELECT COALESCE(SUM(amount), 0) AS spent_today
       FROM transactions
       WHERE user_id = $1
         AND status = 'SUCCESS'
         AND service_code <> 'WALLET_CREDIT'
         AND created_at >= date_trunc('day', NOW())`,
      [req.user.userId]
    );

    const txRes = await pool.query(
      `SELECT id, reference, service_code, service_label, target_value, amount, status, mode, provider_ref, receipt_token, meta, created_at
       FROM transactions
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 25`,
      [req.user.userId]
    );

    const u = userRes.rows[0];
    res.json({
      ok: true,
      user: {
        id: u.id,
        fullName: u.full_name,
        email: u.email,
        walletBalance: Number(u.wallet_balance),
      },
      spentToday: Number(spentRes.rows[0].spent_today),
      dailyLimit: DAILY_LIMIT,
      services: SERVICE_CATALOG,
      transactions: txRes.rows,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: 'Failed to load dashboard' });
  }
});

app.post('/api/wallet/credit', authMiddleware, async (req, res) => {
  const amount = Number(req.body?.amount);
  const idempotencyKey = String(req.headers['idempotency-key'] || req.body?.idempotencyKey || '').trim();

  if (!Number.isFinite(amount) || amount <= 0 || amount > 5000000) {
    return res.status(400).json({ ok: false, error: 'Enter a valid amount between 1 and 5,000,000' });
  }
  if (!idempotencyKey) {
    return res.status(400).json({ ok: false, error: 'Idempotency-Key is required' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const dup = await client.query('SELECT * FROM transactions WHERE idempotency_key = $1', [idempotencyKey]);
    if (dup.rows.length > 0) {
      await client.query('COMMIT');
      const bal = await client.query('SELECT wallet_balance FROM users WHERE id = $1', [req.user.userId]);
      return res.json({
        ok: true,
        duplicate: true,
        walletBalance: Number(bal.rows[0].wallet_balance),
        transaction: dup.rows[0],
      });
    }

    const updatedUser = await client.query(
      'UPDATE users SET wallet_balance = wallet_balance + $1 WHERE id = $2 RETURNING wallet_balance',
      [amount.toFixed(2), req.user.userId]
    );

    const reference = `FTW-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const receiptToken = crypto
      .createHmac('sha256', WEBHOOK_SECRET)
      .update(`${reference}:${amount}`)
      .digest('hex')
      .slice(0, 16);

    const tx = await client.query(
      `INSERT INTO transactions
        (user_id, idempotency_key, reference, service_code, service_label, target_value, amount, status, mode, provider_ref, receipt_token)
       VALUES ($1, $2, $3, 'WALLET_CREDIT', 'Wallet Top-Up', 'Fata Wallet', $4, 'SUCCESS', 'wallet_topup', $3, $5)
       RETURNING *`,
      [req.user.userId, idempotencyKey, reference, amount.toFixed(2), receiptToken]
    );

    await client.query('COMMIT');
    res.json({
      ok: true,
      walletBalance: Number(updatedUser.rows[0].wallet_balance),
      transaction: tx.rows[0],
    });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ ok: false, error: 'Wallet credit failed' });
  } finally {
    client.release();
  }
});

app.post('/api/services/execute', authMiddleware, async (req, res) => {
  const serviceCode = String(req.body?.serviceCode || '').trim().toUpperCase();
  const targetValue = String(req.body?.targetValue || '').trim();
  const idempotencyKey = String(req.headers['idempotency-key'] || req.body?.idempotencyKey || '').trim();
  const catalogItem = SERVICE_CATALOG[serviceCode];

  if (!catalogItem) {
    return res.status(400).json({
      ok: false,
      error: `Unsupported service. Available: ${Object.keys(SERVICE_CATALOG).join(', ')}`,
    });
  }
  if (!targetValue) {
    return res.status(400).json({ ok: false, error: 'Target number/ID/phone is required' });
  }
  if (!idempotencyKey) {
    return res.status(400).json({ ok: false, error: 'Idempotency-Key is required' });
  }

  const amount =
    catalogItem.price !== null ? Number(catalogItem.price) : Number(req.body?.amount);

  if (!Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ ok: false, error: 'Valid amount is required' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const dup = await client.query('SELECT * FROM transactions WHERE idempotency_key = $1', [idempotencyKey]);
    if (dup.rows.length > 0) {
      await client.query('COMMIT');
      const bal = await client.query('SELECT wallet_balance FROM users WHERE id = $1', [req.user.userId]);
      return res.json({
        ok: true,
        duplicate: true,
        walletBalance: Number(bal.rows[0].wallet_balance),
        transaction: dup.rows[0],
      });
    }

    const spentRes = await client.query(
      `SELECT COALESCE(SUM(amount), 0) AS spent_today
       FROM transactions
       WHERE user_id = $1
         AND status = 'SUCCESS'
         AND service_code <> 'WALLET_CREDIT'
         AND created_at >= date_trunc('day', NOW())`,
      [req.user.userId]
    );
    if (Number(spentRes.rows[0].spent_today) + amount > DAILY_LIMIT) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Daily spending limit exceeded' });
    }

    const debited = await client.query(
      `UPDATE users
       SET wallet_balance = wallet_balance - $1
       WHERE id = $2 AND wallet_balance >= $1
       RETURNING wallet_balance`,
      [amount.toFixed(2), req.user.userId]
    );

    if (debited.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Insufficient wallet balance' });
    }

    const execResult = await executeExternalService(serviceCode, targetValue, amount);
    let finalBalance = Number(debited.rows[0].wallet_balance);

    if (execResult.status === 'REFUNDED') {
      const refundedBal = await client.query(
        'UPDATE users SET wallet_balance = wallet_balance + $1 WHERE id = $2 RETURNING wallet_balance',
        [amount.toFixed(2), req.user.userId]
      );
      finalBalance = Number(refundedBal.rows[0].wallet_balance);
    }

    const reference = `FTS-${Date.now()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const receiptToken = crypto
      .createHmac('sha256', WEBHOOK_SECRET)
      .update(`${reference}:${serviceCode}:${amount}:${execResult.status}`)
      .digest('hex')
      .slice(0, 16);

    const tx = await client.query(
      `INSERT INTO transactions
        (user_id, idempotency_key, reference, service_code, service_label, target_value, amount, status, mode, provider_ref, receipt_token, meta)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)
       RETURNING *`,
      [
        req.user.userId,
        idempotencyKey,
        reference,
        serviceCode,
        catalogItem.label,
        targetValue,
        amount.toFixed(2),
        execResult.status,
        execResult.mode,
        execResult.providerRef,
        receiptToken,
        JSON.stringify({
          detail: execResult.detail,
          tokenOrPin: execResult.tokenOrPin,
        }),
      ]
    );

    await client.query('COMMIT');
    res.json({
      ok: true,
      walletBalance: finalBalance,
      transaction: tx.rows[0],
    });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ ok: false, error: 'Service execution failed' });
  } finally {
    client.release();
  }
});

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ ok: false, error: 'Endpoint not found' });
  }
  return sendIndexHtml(res);
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Fata production server listening on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
