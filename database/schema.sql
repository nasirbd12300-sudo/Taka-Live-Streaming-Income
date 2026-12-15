-- Taka Live Streaming Income
-- Complete PostgreSQL Database Schema

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SEQUENCE IF NOT EXISTS member_id_seq
START WITH 100001;

-- Countries
CREATE TABLE IF NOT EXISTS countries (
  code CHAR(2) PRIMARY KEY,
  name TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  currency CHAR(3),
  legal_reviewed_at TIMESTAMPTZ
);

-- Users
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id TEXT UNIQUE DEFAULT (
    'TL' || nextval('member_id_seq')::TEXT
  ),
  email TEXT UNIQUE,
  phone TEXT UNIQUE,
  password_hash TEXT,
  display_name TEXT NOT NULL,
  country_code CHAR(2) REFERENCES countries(code),
  preferred_language TEXT NOT NULL DEFAULT 'bn',
  referral_code TEXT NOT NULL UNIQUE,
  referred_by UUID REFERENCES users(id),
  phone_verified_at TIMESTAMPTZ,
  kyc_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (kyc_status IN ('pending','verified','rejected','restricted')),
  account_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (account_status IN ('pending','active','suspended','closed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS member_id TEXT;

UPDATE users
SET member_id = 'TL' || nextval('member_id_seq')::TEXT
WHERE member_id IS NULL;

SELECT setval(
  'member_id_seq',
  GREATEST(
    100000,
    COALESCE(
      (
        SELECT MAX(SUBSTRING(member_id FROM 3)::BIGINT)
        FROM users
        WHERE member_id ~ '^TL[0-9]+$'
      ),
      100000
    ),
    (
      SELECT CASE WHEN is_called THEN last_value ELSE 100000 END
      FROM member_id_seq
    )
  ),
  TRUE
);

ALTER TABLE users
ALTER COLUMN member_id
SET DEFAULT ('TL' || nextval('member_id_seq')::TEXT);

CREATE UNIQUE INDEX IF NOT EXISTS users_member_id_unique
ON users(member_id);

-- OTP
CREATE TABLE IF NOT EXISTS phone_otps (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  phone TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  attempts SMALLINT NOT NULL DEFAULT 0
    CHECK (attempts BETWEEN 0 AND 10),
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_phone_otps_phone
ON phone_otps(phone, created_at DESC);

-- Live streaming sessions
CREATE TABLE IF NOT EXISTS live_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  host_user_id UUID NOT NULL REFERENCES users(id),
  title VARCHAR(100) NOT NULL,
  room_name TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'live'
    CHECK (status IN ('live','ended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ended_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_live_sessions_status_created
ON live_sessions(status, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_one_live_per_host
ON live_sessions(host_user_id)
WHERE status = 'live';

-- Products and services
CREATE TABLE IF NOT EXISTS products_services (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  seller_user_id UUID REFERENCES users(id),
  name TEXT NOT NULL,
  description TEXT,
  country_code CHAR(2) REFERENCES countries(code),
  currency CHAR(3) NOT NULL,
  active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Sales
CREATE TABLE IF NOT EXISTS sales (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  buyer_user_id UUID REFERENCES users(id),
  seller_user_id UUID REFERENCES users(id),
  product_service_id UUID REFERENCES products_services(id),
  country_code CHAR(2) REFERENCES countries(code),
  currency CHAR(3) NOT NULL,
  gross_amount NUMERIC(18,2) NOT NULL CHECK (gross_amount >= 0),
  refunds NUMERIC(18,2) NOT NULL DEFAULT 0 CHECK (refunds >= 0),
  fees_and_tax NUMERIC(18,2) NOT NULL DEFAULT 0 CHECK (fees_and_tax >= 0),
  eligible_commission_base NUMERIC(18,2) NOT NULL DEFAULT 0
    CHECK (eligible_commission_base >= 0),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','paid','refunded','chargeback','cancelled')),
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Commission plans
CREATE TABLE IF NOT EXISTS commission_plans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  country_code CHAR(2) REFERENCES countries(code),
  currency CHAR(3) NOT NULL,
  active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS commission_rates (
  plan_id UUID NOT NULL REFERENCES commission_plans(id),
  level SMALLINT NOT NULL CHECK (level BETWEEN 1 AND 10),
  rate_percent NUMERIC(5,2) NOT NULL
    CHECK (rate_percent >= 0 AND rate_percent <= 100),
  PRIMARY KEY (plan_id, level)
);

-- Commission ledger
CREATE TABLE IF NOT EXISTS commission_ledger (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  sale_id UUID NOT NULL REFERENCES sales(id),
  beneficiary_user_id UUID NOT NULL REFERENCES users(id),
  source_user_id UUID REFERENCES users(id),
  level SMALLINT NOT NULL CHECK (level BETWEEN 1 AND 10),
  currency CHAR(3) NOT NULL,
  amount NUMERIC(18,2) NOT NULL,
  entry_type TEXT NOT NULL
    CHECK (entry_type IN ('credit','reversal','adjustment')),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','paid','void')),
  idempotency_key TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Withdrawals
CREATE TABLE IF NOT EXISTS withdrawal_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id),
  country_code CHAR(2) REFERENCES countries(code),
  currency CHAR(3) NOT NULL,
  amount NUMERIC(18,2) NOT NULL CHECK (amount > 0),
  payout_method TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'requested'
    CHECK (status IN ('requested','under_review','approved','rejected','paid')),
  reviewed_by UUID REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  reviewed_at TIMESTAMPTZ
);

-- Admin audit log
CREATE TABLE IF NOT EXISTS admin_audit_log (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_user_id UUID REFERENCES users(id),
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE admin_audit_log
ALTER COLUMN admin_user_id DROP NOT NULL;

-- Indexes
CREATE INDEX IF NOT EXISTS idx_users_referrer
ON users(referred_by);

CREATE INDEX IF NOT EXISTS idx_sales_status
ON sales(status);

CREATE INDEX IF NOT EXISTS idx_commission_beneficiary
ON commission_ledger(beneficiary_user_id, created_at);

CREATE INDEX IF NOT EXISTS idx_withdrawal_status
ON withdrawal_requests(status);

CREATE INDEX IF NOT EXISTS idx_admin_audit_target
ON admin_audit_log(target_type, target_id, created_at DESC);

-- Security:
-- Never store plaintext passwords or OTP codes.
-- Never pay commissions for recruitment, joining fees,
-- membership purchases or deposits.
