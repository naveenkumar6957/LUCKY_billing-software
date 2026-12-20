-- Seller License & Payment Server Schema (SQLite)

CREATE TABLE IF NOT EXISTS licenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key TEXT UNIQUE NOT NULL,
    plan_code TEXT NOT NULL,                    -- TRIAL | MONTHLY | QUARTERLY | YEARLY | LIFETIME
    duration_days INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'issued',      -- issued | active | expired | revoked
    tenant_id TEXT,
    fingerprint TEXT,                           -- Bound hardware fingerprint SHA-256 prefix
    shop_name TEXT,
    customer_name TEXT,
    phone TEXT,
    email TEXT,
    issued_at TEXT NOT NULL,
    activated_at TEXT,
    expires_at TEXT,                            -- ISO-8601 UTC (NULL for LIFETIME)
    last_checkin_at TEXT,
    revoked_at TEXT,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS tenants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    license_key TEXT,
    shop_name TEXT,
    owner_name TEXT,
    phone TEXT,
    email TEXT,
    plan_code TEXT,
    expires_at TEXT,
    last_checkin_at TEXT,
    status TEXT DEFAULT 'active',
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reference_code TEXT UNIQUE NOT NULL,
    tenant_id TEXT,
    fingerprint TEXT,
    license_key TEXT,
    plan_code TEXT NOT NULL,
    amount REAL NOT NULL,
    currency TEXT NOT NULL DEFAULT 'INR',
    payment_mode TEXT NOT NULL DEFAULT 'manual', -- manual | gateway
    gateway_provider TEXT,                       -- razorpay | cashfree | phonepe
    gateway_payment_id TEXT,
    utr TEXT UNIQUE,                             -- Duplicate UTR prevention!
    shop_name TEXT,
    phone TEXT,
    email TEXT,
    status TEXT NOT NULL DEFAULT 'pending',      -- pending | approved | rejected
    submitted_at TEXT NOT NULL,
    reviewed_at TEXT,
    reviewed_by TEXT,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS reminders_sent (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key TEXT NOT NULL,
    reminder_type TEXT NOT NULL,                 -- 7_day | 1_day
    channel TEXT NOT NULL,                       -- whatsapp | email | telegram
    sent_at TEXT NOT NULL,
    UNIQUE(license_key, reminder_type, channel)
);

CREATE TABLE IF NOT EXISTS admin_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    actor TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_licenses_key ON licenses(license_key);
CREATE INDEX IF NOT EXISTS idx_licenses_fp ON licenses(fingerprint);
CREATE INDEX IF NOT EXISTS idx_payments_status ON payments(status);
CREATE INDEX IF NOT EXISTS idx_payments_utr ON payments(utr);
CREATE INDEX IF NOT EXISTS idx_tenants_expiry ON tenants(expires_at);
