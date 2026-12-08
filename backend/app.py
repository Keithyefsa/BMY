
import os
from flask import Flask, jsonify
from flask_cors import CORS

app = Flask(__name__)

# Frontend addresses will be configured through Render.
origins = os.getenv("FRONTEND_ORIGINS", "*").split(",")

CORS(
    app,
    resources={r"/api/*": {"origins": origins}}
)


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


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=False
    )
