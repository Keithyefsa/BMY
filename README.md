# BMY | Business Management by Yefsa

BMY is the web application foundation for managing business operations. This package preserves the existing Flask authentication and authorization code and connects to the existing Neon PostgreSQL database.

## Included

BMY is a full business management system on the existing Flask API and Neon PostgreSQL database.

- **Access:** email and password with a show-password toggle, forgot-password requests, a password-change reminder on the 1st of every month, business selection, and server-side role checks on every request.
- **Plans:** Free, Basic and Premium. The platform admin sets a business's plan; features above the plan are locked in the menu and refused by the server. Free businesses show YefsaTech adverts in the app and on printed documents.
- **Themes:** dark (default) and light, switchable from the top bar and the sign-in screen.
- **Inventory:** products, stock levels, adjustments, movements and stock counts.
- **Purchases:** suppliers, purchase orders with many items, receiving, supplier payments and returns to suppliers.
- **Sales:** point of sale with barcode scanner support (USB/Bluetooth scanners that type the code and press Enter), many-item sales, customers (edit, delete, statements), customer payments, voids, quotes with convert-to-sale, invoices and customer returns.
- **Documents:** receipts, invoices, quotes, purchase orders, payslips and statements with the business logo, address, tax number, payment details and footer. They open ready to print.
- **Finance:** expenses (edit and delete), income, profit and loss, and an asset register with straight-line depreciation.
- **HR and payroll:** employees, attendance, leave, payroll with NSSF and PAYE settings, editable payslips and salary payments.
- **Reports:** sales, stock, purchases, finance, receivables, payables, assets, profit by product, returns and HR, with CSV export.
- **Settings:** business profile, users (roles, suspend, reset password), editable role permissions, audit log and plan overview.
- **Platform console (super admin):** create, edit, activate and deactivate businesses, change plans, edit owner names and login emails, transfer business ownership to an existing or new BMY account, reset owner passwords, handle password requests, and manage the separate Gentle Phone Center (GPC) application.
- **Email:** Brevo transactional sending for password setup/reset links, optional temporary-password emails, and direct customer messages from the customer list. Email attempts are recorded in `email_log`.
- **Lists:** every list has search, date filters and paging.

| Feature | Free | Basic | Premium |
| --- | --- | --- | --- |
| Users / products | 2 / 30 | 5 / 500 | unlimited |
| Products, stock, sales and receipts, customers, expenses, sales and stock reports | yes | yes | yes |
| Adjustments, movements, stock counts, suppliers, purchases, quotes, invoices, income, financial reports, asset register, more reports, role permissions | no | yes | yes |
| HR, attendance, leave, payroll, returns, statements, audit log, advanced reports, no adverts | no | no | yes |

Payroll uses a configurable NSSF percentage (default 5) and Uganda PAYE bands. Verify the current rates with URA before relying on them, or set PAYE to Off in Business profile and enter deductions yourself. Stock and money changes run in a single database transaction.

## Install as an app

BMY is an installable web app (PWA). On Android and desktop Chrome use the **Install app** button in the side panel; on iPhone use Share, then Add to Home Screen. It needs an internet connection for business data.

## Install as an app

BMY is a Progressive Web App named **BMY** with the YefsaTech icon. On Android Chrome use the **Install BMY app** button in the side panel (or the browser menu, Install app). On iPhone use Safari, Share, Add to Home Screen. On desktop Chrome or Edge use the install icon in the address bar. Business data always loads live from the server, so a connection is needed to work.

## Upgrading an existing database

The backend applies `backend/migration.sql` at startup. It is designed to be idempotent and adds the feature tables/columns used by this version. It does not reset existing business records. Keep a current database backup before deploying any schema update.

## Repository structure

```text
BMY/
├── .github/workflows/pages.yml
├── backend/
│   ├── app.py
│   ├── auth.py
│   ├── database.py
│   ├── extensions.py
│   ├── gpc.py
│   ├── migration.sql
│   ├── modules.py
│   ├── permissions.py
│   └── requirements.txt
├── index.html
├── manifest.json
├── service-worker.js
├── yefsatech-icon-192.png
├── yefsatech-icon-512.png
└── README.md
```

## GitHub Pages deployment

The workflow publishes `index.html`, `manifest.json`, `service-worker.js` and the YefsaTech icon files (`yefsatech-icon-*.png`) from the repository root. In GitHub, set Pages deployment to **GitHub Actions**. Push changes to the `main` branch to trigger deployment.

## Render backend deployment

- Root directory: `backend`
- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`

Configure these environment variables in Render:

- `DATABASE_URL`: the connection string for the existing Neon database.
- `BMY_SECRET_KEY`: the existing Flask signing secret. Keep the current value so existing sessions remain valid.
- `FRONTEND_ORIGINS`: `https://bmy.yefsatech.online` (the backend also explicitly permits `https://gpc.yefsatech.online` for the GPC frontend).
- `BREVO_API_KEY`: the private Brevo API key.
- `BREVO_SENDER_EMAIL`: `admin@yefsatech.online`.
- `BREVO_SENDER_NAME`: `BMY`.
- `BMY_FRONTEND_URL`: `https://bmy.yefsatech.online`.

The BMY and GPC frontends call `https://bmy-api.yefsatech.online`. GPC uses separate `/api/gpc/*` endpoints and isolated `gpc_system` storage in the same Neon database. The BMY platform console manages GPC service status, agents, owner/agent password resets, and receipts. The GPC API preserves its legacy SHA-256 password digest formats and original storage keys for compatibility. This legacy digest is weaker than modern salted password hashing; migrate credentials in a planned future upgrade rather than silently changing the existing format. The frontend currently calls `https://bmy-api.yefsatech.online`. If that API domain changes, update the `API` constant in the script section of `index.html`.

## Database safety

This application uses the existing database. Do not run schema reset scripts, `DROP TABLE`, `TRUNCATE`, or database recreation commands. The dashboard uses read-only SQL queries. The stock module reads existing product records and writes only the selected product's `quantity_in_stock` plus a corresponding `stock_adjustments` audit row. It does not reset, drop, truncate or recreate any table.


## Brevo transactional email

The backend sends password setup/reset links and, when explicitly selected by an administrator, temporary passwords. Setup links expire after two hours and are single-use. Customer messages can be sent from the customer list. All sends use the authenticated `admin@yefsatech.online` sender and are recorded in `email_log`. The API key must remain in Render environment variables and must never be committed to GitHub.

Brevo is an outbound transactional email provider; it does not provide an inbox for `admin@yefsatech.online`.


## Gentle Phone Center integration
GPC uses the existing Neon database through the BMY backend. GPC owner and agent passwords are hashed server-side with the same Werkzeug `generate_password_hash` / `check_password_hash` format used by BMY accounts. The browser never stores or receives password hashes. GPC data is stored in the isolated `gpc_system` table.
