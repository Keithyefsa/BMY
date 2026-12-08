# BMY Frontend

Responsive HTML/CSS/JavaScript frontend for Business Management by Yefsa.

## Included
- Sign-in form connected to `POST /api/auth/login`
- Session verification using `GET /api/auth/verify`
- Business selection from the login response
- Business access check using `GET /api/business/<business_id>/access-check`
- Sign out and responsive dashboard shell

## API
The frontend currently connects to:

`https://bmy-api.yefsatech.online`

If the API domain changes, update `API_BASE` at the top of `app.js`.

## Deploy on GitHub Pages
1. Upload the contents of this ZIP into the `frontend/` folder in the `Keithyefsa/BMY` repository.
2. Commit the files.
3. In GitHub, open **Settings → Pages**.
4. Choose **Deploy from a branch**.
5. Select the `main` branch and `/frontend` folder, then save.
6. Add the published frontend origin to the backend `FRONTEND_ORIGINS` environment variable in Render if it is not already allowed.

## Session handling
The token is stored in `sessionStorage`, not localStorage. It is cleared when the browser tab's session ends or when the user signs out. Never paste a live token into source code or commit credentials.

## Current scope
This ZIP provides the connected authentication flow and the first dashboard shell. The module tiles are placeholders; sales, inventory, purchasing, employees, payroll and reports need their backend API endpoints and will be connected as those modules are built.
