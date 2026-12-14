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
const USE_SSL = String(process.env.DATABASE_SSL || 'true').toLowerCase() !== 'false';

if (!DATABASE_URL) {
  console.error('Missing required environment variable: DATABASE_URL');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: USE_SSL ? { rejectUnauthorized: false } : false,
});

const PROVIDER_API_KEY = process.env.PROVIDER_API_KEY || '';
const DAILY_LIMIT = Number(process.env.DAILY_SPENDING_LIMIT || 500000);

const SERVICE_CATALOG = {
  NIN: {
    label: 'NIN Verification (NIN No.)',
    category: 'identity',
    price: Number(process.env.PRICE_NIN || 150),
    placeholder: 'Enter 11-digit NIN',
    endpointEnv: 'PROVIDER_NIN_URL',
    options: [
      { id: 'PREMIUM', label: 'Premium Slip', price: Number(process.env.PRICE_NIN_PREMIUM || 170) },
      { id: 'STANDARD', label: 'Standard Slip', price: Number(process.env.PRICE_NIN_STANDARD || 170) },
      { id: 'REGULAR', label: 'Regular Slip', price: Number(process.env.PRICE_NIN_REGULAR || 170) },
      { id: 'INFO', label: 'Information Slip', price: Number(process.env.PRICE_NIN_INFO || 150) },
    ],
  },
  NIN_PHONE: {
    label: 'NIN With Phone Number',
    category: 'identity',
    price: Number(process.env.PRICE_NIN_PHONE || 150),
    placeholder: 'Enter linked Phone Number (e.g. +23480...)',
    endpointEnv: 'PROVIDER_NIN_PHONE_URL',
    options: [
      { id: 'PREMIUM', label: 'Premium Slip', price: Number(process.env.PRICE_NIN_PHONE_PREMIUM || 170) },
      { id: 'STANDARD', label: 'Standard Slip', price: Number(process.env.PRICE_NIN_PHONE_STANDARD || 170) },
      { id: 'INFO', label: 'Information Slip', price: Number(process.env.PRICE_NIN_PHONE_INFO || 150) },
    ],
  },
  NIN_DEMO: {
    label: 'NIN Demographic Search',
    category: 'identity',
    price: Number(process.env.PRICE_NIN_DEMO || 160),
    placeholder: 'Enter Full Name / DOB / ID details',
    endpointEnv: 'PROVIDER_NIN_DEMO_URL',
  },
  BVN: {
    label: 'BVN Verification (BVN No.)',
    category: 'identity',
    price: Number(process.env.PRICE_BVN || 170),
    placeholder: 'Enter 11-digit BVN',
    endpointEnv: 'PROVIDER_BVN_URL',
    options: [
      { id: 'BASIC', label: 'Basic Details', price: Number(process.env.PRICE_BVN_BASIC || 170) },
      { id: 'ADVANCED', label: 'Advanced Details', price: Number(process.env.PRICE_BVN_ADVANCED || 200) },
    ],
  },
  BVN_PHONE: {
    label: 'BVN With Phone Number',
    category: 'identity',
    price: Number(process.env.PRICE_BVN_PHONE || 170),
    placeholder: 'Enter Phone Number linked to BVN',
    endpointEnv: 'PROVIDER_BVN_PHONE_URL',
    options: [
      { id: 'BASIC', label: 'Basic Details', price: Number(process.env.PRICE_BVN_PHONE_BASIC || 170) },
      { id: 'ADVANCED', label: 'Advanced Details', price: Number(process.env.PRICE_BVN_PHONE_ADVANCED || 200) },
    ],
  },
  RETRIEVE_NIN: {
    label: 'Retrieve Lost NIN Number',
    category: 'identity',
    price: Number(process.env.PRICE_RETRIEVE_NIN || 150),
    placeholder: 'Enter Phone or Name/DOB details',
    endpointEnv: 'PROVIDER_RETRIEVE_NIN_URL',
  },
  RETRIEVE_BVN: {
    label: 'Retrieve Lost BVN Number',
    category: 'identity',
    price: Number(process.env.PRICE_RETRIEVE_BVN || 170),
    placeholder: 'Enter Phone or Name/DOB details',
    endpointEnv: 'PROVIDER_RETRIEVE_BVN_URL',
  },
  PERSONALIZATION: {
    label: 'Personalization',
    category: 'identity',
    price: Number(process.env.PRICE_PERSONALIZATION || 250),
    placeholder: 'Enter Tracking ID / NIN / Details',
    endpointEnv: 'PROVIDER_PERSONALIZATION_URL',
  },
  IPE_CLEARANCE: {
    label: 'IPE Clearance',
    category: 'identity',
    price: Number(process.env.PRICE_IPE || 350),
    placeholder: 'Enter Tracking ID',
    endpointEnv: 'PROVIDER_IPE_URL',
  },
  VALIDATION: {
    label: 'Validation',
    category: 'identity',
    price: Number(process.env.PRICE_VALIDATION || 200),
    placeholder: 'Enter ID / Number / Ref ID',
    endpointEnv: 'PROVIDER_VALIDATION_URL',
  },
  JAMB_ORIGINAL: {
    label: 'Original JAMB Result',
    category: 'exams',
    price: Number(process.env.PRICE_JAMB_ORIGINAL || 900),
    placeholder: 'Enter JAMB Reg No / Profile Code',
    endpointEnv: 'PROVIDER_JAMB_URL',
  },
  JAMB_ADMISSION: {
    label: 'JAMB Admission Letter',
    category: 'exams',
    price: Number(process.env.PRICE_JAMB_ADMISSION || 900),
    placeholder: 'Enter JAMB Reg No',
    endpointEnv: 'PROVIDER_JAMB_URL',
  },
  JAMB_CAPS: {
    label: 'CAPS',
    category: 'exams',
    price: Number(process.env.PRICE_JAMB_CAPS || 700),
    placeholder: 'Enter JAMB Reg No',
    endpointEnv: 'PROVIDER_JAMB_URL',
  },
  JAMB_UPLOAD: {
    label: 'JAMB Upload (O-Level / Code)',
    category: 'exams',
    price: Number(process.env.PRICE_JAMB_UPLOAD || 850),
    placeholder: 'Enter JAMB Reg No + Exam Year',
    endpointEnv: 'PROVIDER_JAMB_URL',
  },
  JAMB_CHANGE_COURSE: {
    label: 'Change of Course',
    category: 'exams',
    price: Number(process.env.PRICE_JAMB_COURSE || 1200),
    placeholder: 'Enter JAMB Reg No & New Course/Inst.',
    endpointEnv: 'PROVIDER_JAMB_URL',
  },
  JAMB_REPRINT: {
    label: 'JAMB Re-Printing Services',
    category: 'exams',
    price: Number(process.env.PRICE_JAMB_REPRINT || 800),
    placeholder: 'Enter JAMB Reg No',
    endpointEnv: 'PROVIDER_JAMB_URL',
  },
  PIN_VENDING: {
    label: 'PIN Vending',
    category: 'exams',
    price: Number(process.env.PRICE_PIN_VENDING || 1500),
    placeholder: 'Enter Phone / Email for PIN',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  WAEC_CHECKER: {
    label: 'WAEC Result Checker',
    category: 'exams',
    price: Number(process.env.PRICE_WAEC || 1800),
    placeholder: 'Enter Candidate No / Year',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  WAEC_GCE: {
    label: 'WAEC GCE',
    category: 'exams',
    price: Number(process.env.PRICE_WAEC_GCE || 1800),
    placeholder: 'Enter Exam No / Year',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  WAEC_NYSC: {
    label: 'WAEC Verification (NYSC)',
    category: 'exams',
    price: Number(process.env.PRICE_WAEC_NYSC || 2200),
    placeholder: 'Enter Candidate No / Year',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  NECO_CHECKER: {
    label: 'NECO Result Checker',
    category: 'exams',
    price: Number(process.env.PRICE_NECO || 1200),
    placeholder: 'Enter Exam No / Year',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  NECO_EVERIFY: {
    label: 'NECO e-Verification Token',
    category: 'exams',
    price: Number(process.env.PRICE_NECO_EVERIFY || 1500),
    placeholder: 'Enter Exam No / School / Year',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  NABTEB_CHECKER: {
    label: 'NABTEB Result Checker',
    category: 'exams',
    price: Number(process.env.PRICE_NABTEB || 1100),
    placeholder: 'Enter Candidate No / Year',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  NABTEB_GCE: {
    label: 'NABTEB GCE',
    category: 'exams',
    price: Number(process.env.PRICE_NABTEB_GCE || 1100),
    placeholder: 'Enter Candidate No / Year',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  NBAIS_CHECKER: {
    label: 'NBAIS Result Checker',
    category: 'exams',
    price: Number(process.env.PRICE_NBAIS || 1100),
    placeholder: 'Enter Candidate No / Year',
    endpointEnv: 'PROVIDER_EXAM_URL',
  },
  DATA: {
    label: 'Direct Data / Data Subscriptions',
    category: 'utilities',
    price: null,
    placeholder: 'Enter Phone Number (e.g. +234803...)',
    endpointEnv: 'PROVIDER_VTU_URL',
  },
  AIRTIME: {
    label: 'Airtime Top-Up',
    category: 'utilities',
    price: null,
    placeholder: 'Enter Phone Number (e.g. +234803...)',
    endpointEnv: 'PROVIDER_VTU_URL',
  },
  ELECTRICITY: {
    label: 'Electricity Bill',
    category: 'utilities',
    price: null,
    placeholder: 'Enter Meter Number',
    endpointEnv: 'PROVIDER_UTILITY_URL',
  },
  TV: {
    label: 'TV Subscription',
    category: 'utilities',
    price: null,
    placeholder: 'Enter IUC / Smartcard Number',
    endpointEnv: 'PROVIDER_UTILITY_URL',
  },
};

function resolvePrice(serviceCode, optionId) {
  const item = SERVICE_CATALOG[serviceCode];
  if (!item) return null;
  if (Array.isArray(item.options) && item.options.length > 0) {
    const foundOpt = item.options.find((o) => o.id === optionId) || item.options[0];
    return Number(foundOpt.price);
  }
  return item.price !== null ? Number(item.price) : null;
}

app.use(express.json());
app.use(express.static(__dirname));
app.use(express.static(path.join(__dirname, 'public')));

function sendIndexHtml(res) {
  const rootIndex = path.join(__dirname, 'index.html');
  const publicIndex = path.join(__dirname, 'public', 'index.html');
  if (fs.existsSync(rootIndex)) return res.sendFile(rootIndex);
  if (fs.existsSync(publicIndex)) return res.sendFile(publicIndex);
  return res.status(404).send('index.html not found.');
}

app.get('/', (req, res) => sendIndexHtml(res));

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
    return res.status(401).json({ ok: false, error: 'Session expired. Please login again.' });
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
      phone TEXT,
      password_hash TEXT NOT NULL,
      pin_hash TEXT NOT NULL DEFAULT 'default_pin_hash',
      api_key_hash TEXT NOT NULL DEFAULT 'default_api_key_hash',
      wallet_balance NUMERIC(14, 2) NOT NULL DEFAULT 0.00,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name TEXT NOT NULL DEFAULT 'Fata User';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT NOT NULL DEFAULT '';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS pin_hash TEXT NOT NULL DEFAULT 'default_pin_hash';
    ALTER TABLE users ALTER COLUMN pin_hash SET DEFAULT 'default_pin_hash';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS api_key_hash TEXT NOT NULL DEFAULT 'default_api_key_hash';
    ALTER TABLE users ALTER COLUMN api_key_hash SET DEFAULT 'default_api_key_hash';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS wallet_balance NUMERIC(14, 2) NOT NULL DEFAULT 0.00;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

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

async function executeExternalService(serviceCode, optionId, targetValue, amount) {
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
          option: optionId || null,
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
          detail: data.message || 'Provider failed; refunded to wallet.',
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
        detail: 'Provider timeout; instant refund applied.',
      };
    }
  }

  const needsCode =
    item.category === 'exams' ||
    ['RETRIEVE_NIN', 'RETRIEVE_BVN', 'BVN', 'BVN_PHONE', 'NIN', 'NIN_PHONE'].includes(serviceCode);

  return {
    status: 'SUCCESS',
    mode: 'sandbox_ready',
    providerRef: `FATA-SBX-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    detail: `${item.label}${optionId ? ' (' + optionId + ')' : ''} processed for ${targetValue}`,
    tokenOrPin: needsCode ? `FATA-${crypto.randomInt(10000000, 99999999)}` : null,
  };
}

app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, service: 'Fata', database: 'connected' });
  } catch (err) {
    res.status(500).json({ ok: false, error: 'Database unavailable' });
  }
});

app.get('/api/catalog', (req, res) => {
  res.json({ ok: true, dailyLimit: DAILY_LIMIT, services: SERVICE_CATALOG });
});

app.post('/api/auth/register', async (req, res) => {
  const cleanName = String(req.body?.fullName || '').trim() || 'Fata User';
  const normalizedEmail = String(req.body?.email || '').trim().toLowerCase();
  const cleanPhone = String(req.body?.phone || '').trim() || null;
  const cleanPass = String(req.body?.password || '').trim();

  if (!normalizedEmail || !cleanPass) {
    return res.status(400).json({
      ok: false,
      error: 'Please type your Email and Password.',
    });
  }

  try {
    const existing = await pool.query(
      'SELECT id, full_name, email, phone, password_hash, wallet_balance FROM users WHERE email = $1',
      [normalizedEmail]
    );
    if (existing.rows.length > 0) {
      const u = existing.rows[0];
      if (verifyPassword(cleanPass, u.password_hash)) {
        const token = signToken({ userId: u.id, email: u.email });
        return res.json({
          ok: true,
          token,
          user: {
            id: u.id,
            fullName: u.full_name,
            email: u.email,
            phone: u.phone,
            walletBalance: Number(u.wallet_balance || 0),
          },
        });
      }
      return res.status(409).json({
        ok: false,
        error: 'This email is already registered. Use your password and click Login.',
      });
    }

    const passHash = hashPassword(cleanPass);
    const pinHash = hashPassword('0000');
    const apiKeyHash = crypto.createHash('sha256').update(crypto.randomBytes(24)).digest('hex');

    const created = await pool.query(
      `INSERT INTO users (full_name, email, phone, password_hash, pin_hash, api_key_hash, wallet_balance)
       VALUES ($1, $2, $3, $4, $5, $6, 0.00)
       RETURNING id, full_name, email, phone, wallet_balance`,
      [cleanName, normalizedEmail, cleanPhone, passHash, pinHash, apiKeyHash]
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
        phone: u.phone,
        walletBalance: Number(u.wallet_balance || 0),
      },
    });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ ok: false, error: `Database error: ${err.message}` });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const normalizedEmail = String(req.body?.email || '').trim().toLowerCase();
  const cleanPass = String(req.body?.password || '').trim();

  if (!normalizedEmail || !cleanPass) {
    return res.status(400).json({ ok: false, error: 'Please type your Email and Password.' });
  }

  try {
    const found = await pool.query(
      'SELECT id, full_name, email, phone, password_hash, wallet_balance FROM users WHERE email = $1',
      [normalizedEmail]
    );
    if (found.rows.length === 0) {
      return res.status(401).json({
        ok: false,
        error: 'No account found with this email. Tap Create account to register.',
      });
    }
    if (!verifyPassword(cleanPass, found.rows[0].password_hash)) {
      return res.status(401).json({ ok: false, error: 'Wrong password for this account.' });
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
        phone: u.phone,
        walletBalance: Number(u.wallet_balance || 0),
      },
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ ok: false, error: `Database error: ${err.message}` });
  }
});

app.get('/api/dashboard', authMiddleware, async (req, res) => {
  try {
    const userRes = await pool.query(
      'SELECT id, full_name, email, phone, wallet_balance FROM users WHERE id = $1',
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
       LIMIT 30`,
      [req.user.userId]
    );

    const u = userRes.rows[0];
    res.json({
      ok: true,
      user: {
        id: u.id,
        fullName: u.full_name,
        email: u.email,
        phone: u.phone,
        walletBalance: Number(u.wallet_balance || 0),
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
    return res.status(400).json({ ok: false, error: 'Enter valid amount' });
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
        walletBalance: Number(bal.rows[0].wallet_balance || 0),
        transaction: dup.rows[0],
      });
    }

    const updatedUser = await client.query(
      'UPDATE users SET wallet_balance = COALESCE(wallet_balance, 0) + $1 WHERE id = $2 RETURNING wallet_balance',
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
      walletBalance: Number(updatedUser.rows[0].wallet_balance || 0),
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
  const optionId = String(req.body?.optionId || '').trim().toUpperCase();
  const targetValue = String(req.body?.targetValue || '').trim();
  const idempotencyKey = String(req.headers['idempotency-key'] || req.body?.idempotencyKey || '').trim();
  const catalogItem = SERVICE_CATALOG[serviceCode];

  if (!catalogItem) {
    return res.status(400).json({ ok: false, error: 'Unsupported service' });
  }
  if (!targetValue) {
    return res.status(400).json({ ok: false, error: 'Enter target number/ID/phone' });
  }
  if (!idempotencyKey) {
    return res.status(400).json({ ok: false, error: 'Idempotency-Key is required' });
  }

  const fixedOrOptionPrice = resolvePrice(serviceCode, optionId);
  const amount =
    fixedOrOptionPrice !== null ? Number(fixedOrOptionPrice) : Number(req.body?.amount);

  if (!Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ ok: false, error: 'Enter valid amount' });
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
        walletBalance: Number(bal.rows[0].wallet_balance || 0),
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
       SET wallet_balance = COALESCE(wallet_balance, 0) - $1
       WHERE id = $2 AND COALESCE(wallet_balance, 0) >= $1
       RETURNING wallet_balance`,
      [amount.toFixed(2), req.user.userId]
    );

    if (debited.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ ok: false, error: 'Insufficient wallet balance' });
    }

    const execResult = await executeExternalService(serviceCode, optionId, targetValue, amount);
    let finalBalance = Number(debited.rows[0].wallet_balance || 0);

    if (execResult.status === 'REFUNDED') {
      const refundedBal = await client.query(
        'UPDATE users SET wallet_balance = COALESCE(wallet_balance, 0) + $1 WHERE id = $2 RETURNING wallet_balance',
        [amount.toFixed(2), req.user.userId]
      );
      finalBalance = Number(refundedBal.rows[0].wallet_balance || 0);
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
        optionId ? `${catalogItem.label} (${optionId})` : catalogItem.label,
        targetValue,
        amount.toFixed(2),
        execResult.status,
        execResult.mode,
        execResult.providerRef,
        receiptToken,
        JSON.stringify({
          optionId: optionId || null,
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
