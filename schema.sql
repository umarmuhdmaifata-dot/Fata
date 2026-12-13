CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  full_name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  pin_hash TEXT NOT NULL,
  balance_ngn NUMERIC(14, 2) NOT NULL DEFAULT 0.00 CHECK (balance_ngn >= 0),
  spent_today_ngn NUMERIC(14, 2) NOT NULL DEFAULT 0.00 CHECK (spent_today_ngn >= 0),
  daily_limit_ngn NUMERIC(14, 2) NOT NULL DEFAULT 500000.00,
  api_key_hash TEXT UNIQUE NOT NULL,
  api_key_prefix TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS transactions (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ref TEXT UNIQUE NOT NULL,
  idempotency_key TEXT,
  service TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  amount_ngn NUMERIC(14, 2) NOT NULL CHECK (amount_ngn > 0),
  is_credit BOOLEAN NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('Pending', 'Processing', 'Completed', 'Failed', 'Refunded')),
  provider_ref TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (user_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS vouchers (
  id BIGSERIAL PRIMARY KEY,
  code_hash TEXT UNIQUE NOT NULL,
  code_masked TEXT NOT NULL,
  creator_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount_ngn NUMERIC(14, 2) NOT NULL CHECK (amount_ngn >= 50),
  redeemed_by BIGINT REFERENCES users(id),
  redeemed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS adverts (
  id TEXT PRIMARY KEY,
  seller_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  price_ngn NUMERIC(14, 2) NOT NULL CHECK (price_ngn > 0),
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_transactions_user_created ON transactions(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_adverts_active_created ON adverts(is_active, created_at DESC);
