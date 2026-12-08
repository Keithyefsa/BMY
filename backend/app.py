
import os

from flask import Flask, jsonify
from flask_cors import CORS

from database import get_db_connection
from auth import auth
from extensions import limiter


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

# Initialise login rate limiting
limiter.init_app(app)

# Register authentication routes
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


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=False
    )
