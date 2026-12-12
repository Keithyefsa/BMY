[DEPLOY.md](https://github.com/user-attachments/files/36253260/DEPLOY.md)
# BMY: connect to Neon (3 steps)

1. **Create the new tables in Neon.** Open Neon > SQL Editor, paste `backend/migration.sql`, run it.
   It only adds quotes, quote_items, attendance and leave_requests. Nothing existing is changed.
2. **Update the backend repo.** Copy `backend/modules.py` and `backend/app.py` over the ones in your repo
   (app.py only gains two lines: the import and `app.register_blueprint(modules_bp)`).
   Redeploy the Flask service. Env vars stay the same: DATABASE_URL, BMY_SECRET_KEY, FRONTEND_ORIGINS.
3. **Replace the frontend.** Put `frontend/index.html` where your GitHub Pages workflow publishes
   (your workflow uploads the `frontend/` folder). The old app.js and style.css are no longer used.

Check: open https://bmy-api.yefsatech.online/api/health/database, it should say "connected".
Then sign in with your existing BMY account. Users added in Settings get a one-time temporary password
and must change it at first sign-in.
