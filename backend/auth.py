
import os
import hashlib

from flask import Blueprint, request, jsonify
from itsdangerous import (
    URLSafeTimedSerializer,
    BadSignature,
    SignatureExpired
)
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db_connection
from extensions import limiter, login_rate_limit_key


auth = Blueprint("auth", __name__, url_prefix="/api/auth")

TOKEN_MAX_AGE = 12 * 60 * 60


def get_serializer():
    secret = os.getenv("BMY_SECRET_KEY")

    if not secret:
        raise RuntimeError("BMY_SECRET_KEY is not configured.")

    return URLSafeTimedSerializer(
        secret,
        salt="bmy-auth-v1"
    )




@auth.route("/complete-password-setup", methods=["POST"])
@limiter.limit("10 per hour")
def complete_password_setup():
    data = request.get_json(silent=True) or {}
    raw = str(data.get("token") or "")
    new_password = data.get("password") or ""
    if len(raw) < 30:
        return jsonify({"error": "This password setup link is invalid or expired."}), 400
    if not isinstance(new_password, str) or len(new_password) < 8:
        return jsonify({"error": "Password must be at least 8 characters."}), 400
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    try:
        with get_db_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""SELECT token_id,user_id FROM password_setup_tokens
                    WHERE token_hash=%s AND used_at IS NULL AND expires_at>CURRENT_TIMESTAMP
                    FOR UPDATE""", (digest,))
                row = cursor.fetchone()
                if not row:
                    return jsonify({"error": "This password setup link is invalid or expired."}), 400
                token_id, user_id = row
                cursor.execute("UPDATE app_users SET password_hash=%s,must_change_password=FALSE WHERE user_id=%s AND account_status='active'",
                               (generate_password_hash(new_password), user_id))
                if cursor.rowcount != 1:
                    return jsonify({"error": "This account is not active."}), 400
                cursor.execute("UPDATE password_setup_tokens SET used_at=CURRENT_TIMESTAMP WHERE token_id=%s", (token_id,))
                cursor.execute("UPDATE password_setup_tokens SET used_at=CURRENT_TIMESTAMP WHERE user_id=%s AND used_at IS NULL", (user_id,))
                cursor.execute("UPDATE password_reset_requests SET resolved_at=CURRENT_TIMESTAMP WHERE user_id=%s AND resolved_at IS NULL", (user_id,))
        return jsonify({"status": "success", "message": "Password saved. You can now sign in."}), 200
    except Exception:
        auth.logger.exception("Password setup failed")
        return jsonify({"error": "Unable to save the password. Please try again."}), 500


@auth.route("/login", methods=["POST"])
@limiter.limit("5 per minute", key_func=login_rate_limit_key)
def login():
    data = request.get_json(silent=True) or {}

    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not email or not isinstance(password, str) or not password:
        return jsonify({
            "error": "Email and password are required."
        }), 400

    try:
        with get_db_connection() as connection:
            with connection.cursor() as cursor:

                cursor.execute("""
                    SELECT user_id, full_name, email,
                           password_hash, account_status,
                           must_change_password
                    FROM app_users
                    WHERE LOWER(email) = %s
                    LIMIT 1
                """, (email,))

                user = cursor.fetchone()

                if not user:
                    return jsonify({
                        "error": "Invalid email or password."
                    }), 401

                (
                    user_id,
                    full_name,
                    user_email,
                    password_hash,
                    account_status,
                    must_change_password
                ) = user

                if not check_password_hash(password_hash, password):
                    return jsonify({
                        "error": "Invalid email or password."
                    }), 401

                if account_status != "active":
                    return jsonify({
                        "error": "This account is not active."
                    }), 403

                cursor.execute("""
                    SELECT
                        bu.business_id,
                        b.business_name,
                        bu.role,
                        bu.membership_status,
                        b.subscription_status,
                        b.is_active
                    FROM business_users bu
                    JOIN businesses b
                      ON b.business_id = bu.business_id
                    WHERE bu.user_id = %s
                    ORDER BY bu.business_id
                """, (user_id,))

                memberships = cursor.fetchall()

                cursor.execute("""
                    SELECT 1
                    FROM platform_admins
                    WHERE user_id = %s
                    LIMIT 1
                """, (user_id,))

                is_super_admin = cursor.fetchone() is not None

        active_memberships = [
            {
                "business_id": row[0],
                "business_name": row[1],
                "role": row[2],
                "subscription_status": row[4]
            }
            for row in memberships
            if row[3] == "active" and row[5]
        ]

        token = get_serializer().dumps({
            "user_id": user_id
        })

        return jsonify({
            "status": "success",
            "message": "Login successful.",
            "token": token,
            "expires_in": TOKEN_MAX_AGE,
            "user": {
                "user_id": user_id,
                "full_name": full_name,
                "email": user_email,
                "must_change_password": must_change_password,
                "is_super_admin": is_super_admin
            },
            "businesses": active_memberships
        }), 200

    except Exception:
        auth.logger.exception("Login failed")

        return jsonify({
            "error": "Unable to complete login."
        }), 500


@auth.route("/verify", methods=["GET"])
def verify_token():
    header = request.headers.get("Authorization", "")

    if not header.startswith("Bearer "):
        return jsonify({
            "error": "Authentication token is required."
        }), 401

    token = header[7:].strip()

    try:
        payload = get_serializer().loads(
            token,
            max_age=TOKEN_MAX_AGE
        )

        user_id = payload.get("user_id")

        if not user_id:
            raise BadSignature("Missing user ID")

        with get_db_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT user_id, full_name, email,
                           account_status, must_change_password
                    FROM app_users
                    WHERE user_id = %s
                    LIMIT 1
                """, (user_id,))

                user = cursor.fetchone()

                cursor.execute("""
                    SELECT 1 FROM platform_admins
                    WHERE user_id = %s LIMIT 1
                """, (user_id,))

                is_super_admin = cursor.fetchone() is not None

        if not user:
            return jsonify({
                "error": "Account no longer exists."
            }), 401

        if user[3] != "active":
            return jsonify({
                "error": "This account is not active."
            }), 403

        return jsonify({
            "status": "valid",
            "user": {
                "user_id": user[0],
                "full_name": user[1],
                "email": user[2],
                "must_change_password": user[4],
                "is_super_admin": is_super_admin
            }
        }), 200

    except SignatureExpired:
        return jsonify({
            "error": "Session expired. Please log in again."
        }), 401

    except (BadSignature, KeyError, TypeError, AttributeError):
        return jsonify({
            "error": "Invalid authentication token."
        }), 401

    except Exception:
        auth.logger.exception("Token verification failed")

        return jsonify({
            "error": "Unable to verify session."
        }), 500
