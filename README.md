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
- Responsive dark interface for mobile and desktop.
- GitHub Pages deployment workflow for the repository-root frontend.

Operational modules such as creating sales, managing stock, purchases, payroll and reports are not yet implemented in this current dashboard build. They can be added in later releases without replacing the database.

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

This application uses the existing database. Do not run schema reset scripts, `DROP TABLE`, `TRUNCATE`, or database recreation commands. The dashboard uses read-only SQL queries.
