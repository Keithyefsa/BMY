
import os

from flask import Flask, jsonify, g
from flask_cors import CORS

from database import get_db_connection
from auth import auth
from extensions import limiter
from permissions import require_business_access


app = Flask(__name__)

origins = [
    origin.strip()
    for origin in os.getenv("FRONTEND_ORIGINS", "*").split(",")
    if origin.strip()
]

CORS(
    app,
    resources={r"/api/*": {"origins": origins}}
)

limiter.init_app(app)
app.register_blueprint(auth)


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "name": "BMY Backend",
        "message": "Business Management by Yefsa API is running.",
        "status": "online"
    })


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "service": "BMY Backend"
    })


@app.route("/api/health/database", methods=["GET"])
def database_health():
    try:
        with get_db_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                cursor.fetchone()

        return jsonify({
            "status": "connected",
            "database": "online"
        }), 200

    except Exception:
        app.logger.exception("Database health check failed")

        return jsonify({
            "status": "unavailable",
            "message": "Database connection failed."
        }), 503


@app.route(
    "/api/business/<int:business_id>/access-check",
    methods=["GET"]
)
@require_business_access()
def business_access_check(business_id):
    return jsonify({
        "status": "authorized",
        "business_id": g.current_business_id,
        "business_name": g.business_name,
        "role": g.current_role,
        "is_super_admin": g.is_super_admin,
        "subscription_status": g.subscription_status
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=False
    )
