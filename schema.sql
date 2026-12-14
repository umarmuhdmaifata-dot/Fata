CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  full_name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  phone TEXT,
  state TEXT,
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
