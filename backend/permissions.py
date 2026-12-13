
from functools import wraps

from flask import request, jsonify, g

from database import get_db_connection
from auth import get_serializer, TOKEN_MAX_AGE
from itsdangerous import BadSignature, SignatureExpired


def require_business_access(allowed_roles=None):
    """
    Protect a business API endpoint.

    allowed_roles contains database roles:
    owner, admin, hr, manager, staff.

    Super Admin can access any selected business.
    """

    def decorator(view_function):

        @wraps(view_function)
        def wrapped(*args, **kwargs):

            # 1. Read and validate the bearer token
            header = request.headers.get("Authorization", "")

            if not header.startswith("Bearer "):
                return jsonify({
                    "error": "Authentication required."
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

            except SignatureExpired:
                return jsonify({
                    "error": "Session expired. Please log in again."
                }), 401

            except (BadSignature, TypeError, AttributeError):
                return jsonify({
                    "error": "Invalid authentication token."
                }), 401

            # 2. Get the selected business ID
            business_id = (
                kwargs.get("business_id")
                or request.headers.get("X-Business-ID")
                or request.args.get("business_id")
            )

            if not business_id:
                data = request.get_json(silent=True) or {}
                business_id = data.get("business_id")

            try:
                business_id = int(business_id)

                if business_id <= 0:
                    raise ValueError()

            except (TypeError, ValueError):
                return jsonify({
                    "error": "A valid business ID is required."
                }), 400

            try:
                with get_db_connection() as connection:
                    with connection.cursor() as cursor:

                        # 3. Confirm account is active
                        cursor.execute("""
                            SELECT account_status
                            FROM app_users
                            WHERE user_id = %s
                            LIMIT 1
                        """, (user_id,))

                        account = cursor.fetchone()

                        if not account:
                            return jsonify({
                                "error": "Account not found."
                            }), 401

                        if account[0] != "active":
                            return jsonify({
                                "error": "Account is not active."
                            }), 403

                        # 4. Check whether user is Super Admin
                        cursor.execute("""
                            SELECT 1
                            FROM platform_admins
                            WHERE user_id = %s
                            LIMIT 1
                        """, (user_id,))

                        is_super_admin = (
                            cursor.fetchone() is not None
                        )

                        # 5. Confirm selected business exists
                        cursor.execute("""
                            SELECT business_id, business_name,
                                   subscription_status, is_active
                            FROM businesses
                            WHERE business_id = %s
                            LIMIT 1
                        """, (business_id,))

                        business = cursor.fetchone()

                        if not business:
                            return jsonify({
                                "error": "Business not found."
                            }), 404

                        role = "super_admin"

                        # 6. Non-super-admins need active membership
                        if not is_super_admin:
                            cursor.execute("""
                                SELECT role, membership_status
                                FROM business_users
                                WHERE user_id = %s
                                  AND business_id = %s
                                LIMIT 1
                            """, (user_id, business_id))

                            membership = cursor.fetchone()

                            if not membership:
                                return jsonify({
                                    "error": "You do not belong to this business."
                                }), 403

                            if membership[1] != "active":
                                return jsonify({
                                    "error": "Your business membership is not active."
                                }), 403

                            if not business[3]:
                                return jsonify({
                                    "error": "This business account is deactivated. Contact the platform administrator."
                                }), 403

                            role = membership[0]

                        # 7. Enforce role permissions
                        if (
                            allowed_roles is not None
                            and role != "super_admin"
                            and role not in allowed_roles
                        ):
                            return jsonify({
                                "error": "You do not have permission for this operation."
                            }), 403

                        # 8. Make verified context available to the endpoint
                        g.current_user_id = user_id
                        g.current_business_id = business_id
                        g.current_role = role
                        g.is_super_admin = is_super_admin
                        g.business_name = business[1]
                        g.subscription_status = business[2]

                return view_function(*args, **kwargs)

            except Exception:
                from flask import current_app
                current_app.logger.exception(
                    "Business authorization failed"
                )

                return jsonify({
                    "error": "Unable to verify business access."
                }), 500

        return wrapped

    return decorator
