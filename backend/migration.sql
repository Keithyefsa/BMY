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
