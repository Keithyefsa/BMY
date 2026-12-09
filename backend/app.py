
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

CORS(app, resources={r"/api/*": {"origins": origins}})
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


@app.route(
    "/api/business/<int:business_id>/dashboard",
    methods=["GET"]
)
@require_business_access()
def business_dashboard(business_id):
    business_id = g.current_business_id

    try:
        with get_db_connection() as connection:
            with connection.cursor() as cursor:

                cursor.execute("""
                    SELECT COALESCE(currency, 'UGX')
                    FROM businesses
                    WHERE business_id = %s
                """, (business_id,))
                row = cursor.fetchone()
                currency = row[0] if row and row[0] else "UGX"

                cursor.execute("""
                    SELECT COUNT(*),
                           COALESCE(SUM(total_amount), 0)
                    FROM sales
                    WHERE business_id = %s
                      AND COALESCE(is_voided, FALSE) = FALSE
                """, (business_id,))
                sales_count, sales_total = cursor.fetchone()

                cursor.execute("""
                    SELECT COUNT(*),
                           COALESCE(SUM(
                               CASE
                                   WHEN quantity_in_stock <= reorder_level
                                   THEN 1 ELSE 0
                               END
                           ), 0)
                    FROM products
                    WHERE business_id = %s
                """, (business_id,))
                product_count, low_stock_count = cursor.fetchone()

                cursor.execute("""
                    SELECT COUNT(*),
                           COALESCE(SUM(total_amount), 0),
                           COALESCE(SUM(GREATEST(
                               total_amount - COALESCE(amount_paid, 0), 0
                           )), 0)
                    FROM purchases
                    WHERE business_id = %s
                      AND COALESCE(purchase_status, 'received') <> 'cancelled'
                """, (business_id,))
                purchase_count, purchase_total, supplier_balance = cursor.fetchone()

                cursor.execute("""
                    SELECT
                        TO_CHAR(months.month_start, 'Mon'),
                        COALESCE(SUM(s.total_amount), 0)
                    FROM generate_series(
                        DATE_TRUNC('month', CURRENT_DATE) - INTERVAL '5 months',
                        DATE_TRUNC('month', CURRENT_DATE),
                        INTERVAL '1 month'
                    ) AS months(month_start)
                    LEFT JOIN sales AS s
                      ON s.business_id = %s
                     AND COALESCE(s.is_voided, FALSE) = FALSE
                     AND s.sale_date >= months.month_start
                     AND s.sale_date < months.month_start + INTERVAL '1 month'
                    GROUP BY months.month_start
                    ORDER BY months.month_start
                """, (business_id,))
                sales_trend_rows = cursor.fetchall()

                cursor.execute("""
                    SELECT COUNT(*), COALESCE(SUM(amount), 0)
                    FROM expenses
                    WHERE business_id = %s
                """, (business_id,))
                expense_count, expense_total = cursor.fetchone()

                cursor.execute("""
                    SELECT COUNT(*)
                    FROM customers
                    WHERE business_id = %s
                """, (business_id,))
                customer_count = cursor.fetchone()[0]

                cursor.execute("""
                    SELECT activity_type, description, activity_date, amount
                    FROM (
                        SELECT
                            'Sale' AS activity_type,
                            'Sale #' || sale_id::text AS description,
                            sale_date AS activity_date,
                            total_amount AS amount
                        FROM sales
                        WHERE business_id = %s
                          AND COALESCE(is_voided, FALSE) = FALSE

                        UNION ALL

                        SELECT
                            'Purchase',
                            'Purchase #' || purchase_id::text,
                            purchase_date,
                            total_amount
                        FROM purchases
                        WHERE business_id = %s
                          AND COALESCE(purchase_status, 'received') <> 'cancelled'

                        UNION ALL

                        SELECT
                            'Expense',
                            expense_title,
                            expense_date::timestamp,
                            amount
                        FROM expenses
                        WHERE business_id = %s
                    ) AS activities
                    ORDER BY activity_date DESC NULLS LAST
                    LIMIT 8
                """, (business_id, business_id, business_id))

                recent_rows = cursor.fetchall()

        recent_activity = []

        for activity_type, description, activity_date, amount in recent_rows:
            recent_activity.append({
                "type": activity_type,
                "description": description or activity_type,
                "date": activity_date.isoformat() if activity_date else None,
                "amount": float(amount or 0)
            })

        return jsonify({
            "business_id": business_id,
            "business_name": g.business_name,
            "currency": currency,

            "sales": {
                "count": int(sales_count or 0),
                "total": float(sales_total or 0)
            },

            "inventory": {
                "product_count": int(product_count or 0),
                "low_stock_count": int(low_stock_count or 0)
            },

            "purchases": {
                "count": int(purchase_count or 0),
                "total": float(purchase_total or 0),
                "supplier_balance": float(supplier_balance or 0)
            },

            "expenses": {
                "count": int(expense_count or 0),
                "total": float(expense_total or 0)
            },

            "customer_count": int(customer_count or 0),

            "sales_trend": [
                {
                    "month": month,
                    "total": float(total or 0)
                }
                for month, total in sales_trend_rows
            ],

            "recent_activity": recent_activity
        }), 200

    except Exception:
        app.logger.exception("Dashboard data retrieval failed")
        return jsonify({
            "error": "Unable to load dashboard data right now."
        }), 500


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=False
    )
