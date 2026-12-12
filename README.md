# BMY | Business Management by Yefsa

BMY is the web application foundation for managing business operations. This package preserves the existing Flask authentication and authorization code and connects to the existing Neon PostgreSQL database.

## Included and currently implemented

- Email and password sign-in through the Flask API.
- Session verification and sign-out.
- Selection of businesses attached to the signed-in account.
- Server-side business membership and role authorization.
- Live dashboard figures for sales, products, low stock, purchases, supplier balances, expenses and customers.
- Six-month sales performance chart.
- Recent sales, purchase and expense activity.
- Stock management: view products and balances, record stock received or issued, and review the latest 100 stock movements.
- Stock movements update the existing product quantity and create an audit record in `stock_adjustments` in one database transaction.
- Prevents issuing more units than are currently available and requires a reason for every movement.
- Responsive dark interface for mobile and desktop.
- GitHub Pages deployment workflow for the repository-root frontend.

Sales entry, purchase entry, payroll and full reporting modules are not yet implemented. Stock movements in this release are recorded directly in the Stock Management section; purchase and sales transactions do not yet automatically create stock movements.

## Repository structure

```text
BMY/
├── .github/workflows/pages.yml
├── backend/
│   ├── app.py
│   ├── auth.py
│   ├── database.py
│   ├── extensions.py
│   ├── permissions.py
│   └── requirements.txt
├── index.html
├── style.css
├── app.js
└── README.md
```

## GitHub Pages deployment

The workflow publishes only `index.html`, `style.css` and `app.js` from the repository root. In GitHub, set Pages deployment to **GitHub Actions**. Push changes to the `main` branch to trigger deployment.

## Render backend deployment

- Root directory: `backend`
- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`

Configure these environment variables in Render:

- `DATABASE_URL`: the connection string for the existing Neon database.
- `BMY_SECRET_KEY`: the existing Flask signing secret. Keep the current value so existing sessions remain valid.
- `FRONTEND_ORIGINS`: `https://keithyefsa.github.io` (add any other exact trusted frontend origins only if needed).

The frontend currently calls `https://bmy-api.yefsatech.online`. If that API domain changes, update `API_BASE` near the top of `app.js`.

## Database safety

This application uses the existing database. Do not run schema reset scripts, `DROP TABLE`, `TRUNCATE`, or database recreation commands. The dashboard uses read-only SQL queries. The stock module reads existing product records and writes only the selected product's `quantity_in_stock` plus a corresponding `stock_adjustments` audit row. It does not reset, drop, truncate or recreate any table.
