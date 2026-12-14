-- Initial PostgreSQL schema for Taka Live Global MLM.
-- Apply only after review by a qualified backend engineer.

CREATE TABLE countries (
  code CHAR(2) PRIMARY KEY,
  name TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  currency CHAR(3),
  legal_reviewed_at TIMESTAMPTZ
);

CREATE TABLE users (
  id UUID PRIMARY KEY,
  email TEXT UNIQUE,
  phone TEXT UNIQUE,
  display_name TEXT NOT NULL,
  country_code CHAR(2) REFERENCES countries(code),
  preferred_language TEXT NOT NULL DEFAULT 'en',
  referral_code TEXT NOT NULL UNIQUE,
  referred_by UUID REFERENCES users(id),
  kyc_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (kyc_status IN ('pending','verified','rejected','restricted')),
  account_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (account_status IN ('pending','active','suspended','closed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE products_services (
  id UUID PRIMARY KEY,
  seller_user_id UUID REFERENCES users(id),
  name TEXT NOT NULL,
  description TEXT,
  country_code CHAR(2) REFERENCES countries(code),
  currency CHAR(3) NOT NULL,
  active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE sales (
  id UUID PRIMARY KEY,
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

CREATE TABLE commission_plans (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  country_code CHAR(2) REFERENCES countries(code),
  currency CHAR(3) NOT NULL,
  active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE commission_rates (
  plan_id UUID NOT NULL REFERENCES commission_plans(id),
  level SMALLINT NOT NULL CHECK (level BETWEEN 1 AND 10),
  rate_percent NUMERIC(5,2) NOT NULL CHECK (rate_percent >= 0 AND rate_percent <= 100),
  PRIMARY KEY (plan_id, level)
);

CREATE TABLE commission_ledger (
  id UUID PRIMARY KEY,
  sale_id UUID NOT NULL REFERENCES sales(id),
  beneficiary_user_id UUID NOT NULL REFERENCES users(id),
  source_user_id UUID REFERENCES users(id),
  level SMALLINT NOT NULL CHECK (level BETWEEN 1 AND 10),
  currency CHAR(3) NOT NULL,
  amount NUMERIC(18,2) NOT NULL,
  entry_type TEXT NOT NULL CHECK (entry_type IN ('credit','reversal','adjustment')),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','paid','void')),
  idempotency_key TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE withdrawal_requests (
  id UUID PRIMARY KEY,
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

CREATE TABLE admin_audit_log (
  id UUID PRIMARY KEY,
  admin_user_id UUID NOT NULL REFERENCES users(id),
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_users_referrer ON users(referred_by);
CREATE INDEX idx_sales_status ON sales(status);
CREATE INDEX idx_commission_beneficiary ON commission_ledger(beneficiary_user_id, created_at);
CREATE INDEX idx_withdrawal_status ON withdrawal_requests(status);
