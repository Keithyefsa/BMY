# BMY | Business Management by Yefsa

BMY is the web application foundation for managing business operations. This package preserves the existing Flask authentication and authorization code and connects to the existing Neon PostgreSQL database.

## Included

BMY is a full business management system on the existing Flask API and Neon PostgreSQL database.

- **Sign-in and access:** email and password, business selection, forced password change for new users, server-side role checks on every request.
- **Dashboard:** revenue, expenses, profit, stock value, low stock, supplier balances.
- **Inventory:** products, stock levels, adjustments (audited in `stock_adjustments`) and a movements log.
- **Purchases:** suppliers, purchase orders, receiving (updates stock and cost) and supplier payments.
- **Sales:** multi-item sales, customers, customer payments, voiding (restores stock), quotes with convert-to-sale.
- **Documents:** receipts, invoices, quotes, purchase orders and payslips, downloaded as printable HTML.
- **Finance:** expenses, income, profit and loss.
- **HR and payroll:** employees, attendance, leave, payroll generation and salary payments.
- **Reports:** sales, stock, purchases, finance, HR, receivables and payables, with CSV export.
- **Settings:** business profile, users and roles.

Stock and money changes run in a single database transaction. Payroll deductions are a flat 5 percent placeholder (`payroll_generate` in `backend/modules.py`); change it to your PAYE and NSSF rules.

## Install as an app

BMY is an installable web app (PWA). On Android and desktop Chrome use the **Install app** button in the side panel; on iPhone use Share, then Add to Home Screen. It needs an internet connection for business data.

## Install as an app

BMY is a Progressive Web App named **BMY** with the YefsaTech icon. On Android Chrome use the **Install BMY app** button in the side panel (or the browser menu, Install app). On iPhone use Safari, Share, Add to Home Screen. On desktop Chrome or Edge use the install icon in the address bar. Business data always loads live from the server, so a connection is needed to work.

## Upgrading an existing database

Run `backend/migration.sql` once in the Neon SQL Editor. It only adds `quotes`, `quote_items`, `attendance` and `leave_requests`.

## Repository structure

```text
BMY/
├── .github/workflows/pages.yml
├── backend/
│   ├── app.py
│   ├── auth.py
│   ├── database.py
│   ├── extensions.py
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
- `FRONTEND_ORIGINS`: `https://keithyefsa.github.io` (add any other exact trusted frontend origins only if needed).

The frontend currently calls `https://bmy-api.yefsatech.online`. If that API domain changes, update the `API` constant in the script section of `index.html`.

## Database safety

This application uses the existing database. Do not run schema reset scripts, `DROP TABLE`, `TRUNCATE`, or database recreation commands. The dashboard uses read-only SQL queries. The stock module reads existing product records and writes only the selected product's `quantity_in_stock` plus a corresponding `stock_adjustments` audit row. It does not reset, drop, truncate or recreate any table.
