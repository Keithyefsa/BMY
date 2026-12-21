-- BMY migration: new tables only. Existing tables are not changed. Safe to run more than once.
CREATE TABLE IF NOT EXISTS quotes (
    quote_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL REFERENCES businesses(business_id),
    customer_id BIGINT,
    quote_date DATE DEFAULT CURRENT_DATE NOT NULL,
    valid_days INTEGER DEFAULT 14 NOT NULL,
    status VARCHAR(20) DEFAULT 'open' NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_quote_status CHECK (status IN ('open','converted','rejected')),
    CONSTRAINT uq_quotes_business_quote UNIQUE (business_id, quote_id),
    CONSTRAINT fk_quotes_customer FOREIGN KEY (business_id, customer_id)
        REFERENCES customers(business_id, customer_id)
);
CREATE TABLE IF NOT EXISTS quote_items (
    quote_item_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    quote_id BIGINT NOT NULL,
    business_id BIGINT NOT NULL,
    product_id BIGINT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    unit_price NUMERIC(12,2) NOT NULL,
    unit_cost NUMERIC(14,2),
    CONSTRAINT fk_quote_items_quote FOREIGN KEY (business_id, quote_id)
        REFERENCES quotes(business_id, quote_id),
    CONSTRAINT fk_quote_items_product FOREIGN KEY (business_id, product_id)
        REFERENCES products(business_id, product_id)
);
CREATE TABLE IF NOT EXISTS attendance (
    attendance_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL,
    employee_id BIGINT NOT NULL,
    attendance_date DATE DEFAULT CURRENT_DATE NOT NULL,
    status VARCHAR(20) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_attendance_status CHECK (status IN ('present','late','absent')),
    CONSTRAINT uq_attendance_day UNIQUE (business_id, employee_id, attendance_date),
    CONSTRAINT fk_attendance_employee FOREIGN KEY (business_id, employee_id)
        REFERENCES employees(business_id, employee_id)
);
CREATE TABLE IF NOT EXISTS leave_requests (
    leave_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL,
    employee_id BIGINT NOT NULL,
    leave_type VARCHAR(30) NOT NULL,
    start_date DATE NOT NULL,
    end_date DATE NOT NULL,
    status VARCHAR(20) DEFAULT 'pending' NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_leave_dates CHECK (end_date >= start_date),
    CONSTRAINT chk_leave_status CHECK (status IN ('pending','approved','rejected')),
    CONSTRAINT fk_leave_employee FOREIGN KEY (business_id, employee_id)
        REFERENCES employees(business_id, employee_id)
);
CREATE INDEX IF NOT EXISTS idx_sales_business_date ON sales (business_id, sale_date);
CREATE INDEX IF NOT EXISTS idx_sale_items_sale ON sale_items (sale_id);
CREATE INDEX IF NOT EXISTS idx_purchase_items_purchase ON purchase_items (purchase_id);

-- Platform console: lets the platform admin activate or deactivate a business
ALTER TABLE businesses ADD COLUMN IF NOT EXISTS is_active BOOLEAN DEFAULT TRUE NOT NULL;

-- ---- v2: plans, receipts, payroll settings, permissions, assets, returns, audit, password requests
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS tax_number VARCHAR(50);
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS payment_details TEXT;
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS receipt_footer TEXT;
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS payroll_nssf_pct NUMERIC(5,2) DEFAULT 5 NOT NULL;
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS payroll_paye VARCHAR(10) DEFAULT 'uganda' NOT NULL;

CREATE TABLE IF NOT EXISTS role_permissions (
    business_id BIGINT NOT NULL REFERENCES businesses(business_id),
    role VARCHAR(30) NOT NULL,
    module VARCHAR(30) NOT NULL,
    level SMALLINT NOT NULL,
    PRIMARY KEY (business_id, role, module),
    CONSTRAINT chk_permission_level CHECK (level BETWEEN 0 AND 2)
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL REFERENCES businesses(business_id),
    asset_tag VARCHAR(30),
    asset_name VARCHAR(150) NOT NULL,
    category VARCHAR(100),
    serial_number VARCHAR(100),
    location VARCHAR(150),
    assigned_to BIGINT,
    purchase_date DATE DEFAULT CURRENT_DATE NOT NULL,
    purchase_cost NUMERIC(14,2) DEFAULT 0 NOT NULL,
    salvage_value NUMERIC(14,2) DEFAULT 0 NOT NULL,
    useful_life_years NUMERIC(5,2) DEFAULT 5 NOT NULL,
    status VARCHAR(20) DEFAULT 'active' NOT NULL,
    disposal_date DATE,
    disposal_value NUMERIC(14,2),
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_asset_status CHECK (status IN ('active','under_repair','disposed')),
    CONSTRAINT chk_asset_values CHECK (purchase_cost >= 0 AND salvage_value >= 0 AND useful_life_years > 0),
    CONSTRAINT uq_assets_business_asset UNIQUE (business_id, asset_id),
    CONSTRAINT fk_assets_employee FOREIGN KEY (business_id, assigned_to)
        REFERENCES employees(business_id, employee_id)
);

CREATE TABLE IF NOT EXISTS stock_returns (
    return_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL REFERENCES businesses(business_id),
    kind VARCHAR(10) NOT NULL,
    ref_id BIGINT NOT NULL,
    return_date DATE DEFAULT CURRENT_DATE NOT NULL,
    amount NUMERIC(14,2) DEFAULT 0 NOT NULL,
    reason TEXT,
    created_by BIGINT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_return_kind CHECK (kind IN ('sale','purchase')),
    CONSTRAINT uq_stock_returns UNIQUE (business_id, return_id)
);
CREATE TABLE IF NOT EXISTS stock_return_items (
    return_item_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    return_id BIGINT NOT NULL,
    business_id BIGINT NOT NULL,
    product_id BIGINT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    unit_amount NUMERIC(14,2) NOT NULL,
    unit_cost NUMERIC(14,2),
    CONSTRAINT fk_return_items_return FOREIGN KEY (business_id, return_id)
        REFERENCES stock_returns(business_id, return_id),
    CONSTRAINT fk_return_items_product FOREIGN KEY (business_id, product_id)
        REFERENCES products(business_id, product_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL,
    user_id BIGINT,
    method VARCHAR(10) NOT NULL,
    path TEXT NOT NULL,
    detail TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_business ON audit_log (business_id, audit_id DESC);

CREATE TABLE IF NOT EXISTS password_reset_requests (
    request_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    email VARCHAR(150) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
    resolved_at TIMESTAMP
);

-- ===== v3: plans, permissions, assets, returns, audit, password requests =====
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS tax_number VARCHAR(50);
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS payment_details TEXT;
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS receipt_footer TEXT;
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS payroll_nssf_pct NUMERIC(5,2) DEFAULT 5 NOT NULL;
ALTER TABLE business_settings ADD COLUMN IF NOT EXISTS payroll_paye VARCHAR(10) DEFAULT 'uganda' NOT NULL;

CREATE TABLE IF NOT EXISTS role_permissions (
    business_id BIGINT NOT NULL REFERENCES businesses(business_id),
    role VARCHAR(30) NOT NULL,
    module VARCHAR(30) NOT NULL,
    level SMALLINT NOT NULL,
    PRIMARY KEY (business_id, role, module),
    CONSTRAINT chk_permission_level CHECK (level BETWEEN 0 AND 2)
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL REFERENCES businesses(business_id),
    asset_tag VARCHAR(30),
    asset_name VARCHAR(150) NOT NULL,
    category VARCHAR(100),
    serial_number VARCHAR(100),
    location VARCHAR(150),
    assigned_to BIGINT,
    purchase_date DATE DEFAULT CURRENT_DATE NOT NULL,
    purchase_cost NUMERIC(14,2) DEFAULT 0 NOT NULL,
    salvage_value NUMERIC(14,2) DEFAULT 0 NOT NULL,
    useful_life_years NUMERIC(5,2) DEFAULT 5 NOT NULL,
    status VARCHAR(20) DEFAULT 'active' NOT NULL,
    disposal_date DATE,
    disposal_value NUMERIC(14,2),
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_asset_status CHECK (status IN ('active','under_repair','disposed')),
    CONSTRAINT chk_asset_values CHECK (purchase_cost >= 0 AND salvage_value >= 0 AND useful_life_years > 0),
    CONSTRAINT fk_assets_employee FOREIGN KEY (business_id, assigned_to)
        REFERENCES employees(business_id, employee_id)
);

CREATE TABLE IF NOT EXISTS stock_returns (
    return_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL REFERENCES businesses(business_id),
    kind VARCHAR(10) NOT NULL,
    ref_id BIGINT NOT NULL,
    return_date DATE DEFAULT CURRENT_DATE NOT NULL,
    amount NUMERIC(14,2) DEFAULT 0 NOT NULL,
    reason TEXT,
    created_by BIGINT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_return_kind CHECK (kind IN ('sale','purchase')),
    CONSTRAINT uq_stock_returns UNIQUE (business_id, return_id)
);
CREATE TABLE IF NOT EXISTS stock_return_items (
    return_item_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    return_id BIGINT NOT NULL,
    business_id BIGINT NOT NULL,
    product_id BIGINT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    unit_amount NUMERIC(12,2) NOT NULL,
    unit_cost NUMERIC(14,2),
    CONSTRAINT fk_return_items_return FOREIGN KEY (business_id, return_id)
        REFERENCES stock_returns(business_id, return_id),
    CONSTRAINT fk_return_items_product FOREIGN KEY (business_id, product_id)
        REFERENCES products(business_id, product_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    business_id BIGINT NOT NULL,
    user_id BIGINT,
    method VARCHAR(10) NOT NULL,
    path TEXT NOT NULL,
    detail TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_business ON audit_log (business_id, audit_id DESC);

CREATE TABLE IF NOT EXISTS password_reset_requests (
    request_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    email VARCHAR(150) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
    resolved_at TIMESTAMP
);

-- ---- BMY email delivery and one-time password setup links
CREATE TABLE IF NOT EXISTS password_setup_tokens (
    token_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_password_setup_tokens_user
    ON password_setup_tokens(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS email_log (
    email_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recipient VARCHAR(254) NOT NULL,
    subject VARCHAR(250) NOT NULL,
    email_type VARCHAR(40) NOT NULL,
    status VARCHAR(20) NOT NULL,
    provider_message_id TEXT,
    error_message TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_email_log_created ON email_log(created_at DESC);


-- ---- Super Admin per-business customization settings (isolated from business data)
CREATE TABLE IF NOT EXISTS platform_business_customizations (
    business_id BIGINT PRIMARY KEY REFERENCES businesses(business_id) ON DELETE CASCADE,
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- ---- Point of Sale: barcode per product (unique within a business)
ALTER TABLE products ADD COLUMN IF NOT EXISTS barcode VARCHAR(64);
CREATE UNIQUE INDEX IF NOT EXISTS idx_products_business_barcode
    ON products(business_id, barcode) WHERE barcode IS NOT NULL AND barcode <> '';

-- ---- GPC (Gentle Phone Center): isolated state store, safe to run repeatedly
CREATE TABLE IF NOT EXISTS gpc_system (
    system_id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (system_id = 1),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    state JSONB NOT NULL DEFAULT '{"gpc_db_v2":{"owner":null,"agents":[],"stock":[],"pays":[]},"gpc_receipts_v1":[],"gpc_next_v1":1}'::jsonb,
    version BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE gpc_system ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
INSERT INTO gpc_system (system_id, enabled, state)
VALUES (1, TRUE, '{"gpc_db_v2":{"owner":null,"agents":[],"stock":[],"pays":[]},"gpc_receipts_v1":[],"gpc_next_v1":1}'::jsonb)
ON CONFLICT (system_id) DO NOTHING;
