"""BMY business modules API.

Access control has three layers, all enforced here on the server:
  1. membership of the business (require_business_access)
  2. the business plan (free / basic / premium) decides which features exist
  3. the role's permission level per module (0 none, 1 view, 2 full), editable by owner/admin
Money and stock changes run in one database transaction.
"""
import datetime
import decimal
import json
import re
import secrets
import hashlib
from html import escape as html_escape
from datetime import timedelta
from urllib.parse import quote
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired
from psycopg.rows import dict_row
from werkzeug.security import check_password_hash, generate_password_hash

from auth import TOKEN_MAX_AGE, get_serializer
from database import get_db_connection
from extensions import limiter
from permissions import require_business_access
from email_service import send_email

bp = Blueprint("modules", __name__)
URL = "/api/business/<int:business_id>"
ADM = ["owner", "admin"]
MODULES = ["Inventory", "Purchases", "Sales", "Finance", "HR & Payroll", "Reports", "Settings"]
EDITABLE_ROLES = ("manager", "hr", "staff")
_ALL2 = {m: 2 for m in MODULES}
DEFAULT_LEVEL = {
    "owner": dict(_ALL2),
    "admin": dict(_ALL2),
    "manager": {**_ALL2, "Settings": 0},
    "hr": {"Inventory": 0, "Purchases": 0, "Sales": 0, "Finance": 0, "HR & Payroll": 2, "Reports": 1, "Settings": 0},
    "staff": {"Inventory": 1, "Purchases": 0, "Sales": 2, "Finance": 0, "HR & Payroll": 0, "Reports": 0, "Settings": 0},
}

PLAN_RANK = {"free": 0, "basic": 1, "premium": 2}
PLANS = tuple(PLAN_RANK)
FEATURES = {  # feature -> lowest plan that includes it
    "products": "free", "stock": "free", "sales": "free", "customers": "free", "expenses": "free", "reports_basic": "free",
    "adjustments": "basic", "movements": "basic", "stocktake": "basic", "suppliers": "basic", "purchases": "basic",
    "quotes": "basic", "invoices": "basic", "income": "basic", "finreports": "basic", "assets": "basic",
    "reports_more": "basic", "roles": "basic",
    "hr": "premium", "attendance": "premium", "leave": "premium", "payroll": "premium", "returns": "premium",
    "statements": "premium", "audit": "premium", "reports_adv": "premium",
}
LIMITS = {"free": {"users": 2, "products": 30}, "basic": {"users": 5, "products": 500}, "premium": {"users": None, "products": None}}


class Bad(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.msg, self.code = msg, code


def clean(v):
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, datetime.datetime):
        return v.isoformat()[:10]
    if isinstance(v, datetime.date):
        return v.isoformat()
    if isinstance(v, list):
        return [clean(x) for x in v]
    if isinstance(v, dict):
        return {k: clean(x) for k, x in v.items()}
    return v


def num(body, key, minimum=0, required=True):
    """Read a non-negative number; required=True also demands it be above zero."""
    try:
        value = float(body.get(key, 0) or 0)
    except (TypeError, ValueError):
        raise Bad(f"{key} must be a number.")
    if value < minimum or (required and value <= 0):
        raise Bad(f"{key} must be greater than zero." if required else f"{key} is invalid.")
    return value


def text(body, key, required=True, limit=150):
    value = str(body.get(key) or "").strip()
    if required and not value:
        raise Bad(f"{key} is required.")
    return value[:limit] or None


def as_int(value, label="value"):
    try:
        return int(value)
    except (TypeError, ValueError):
        raise Bad(f"{label} is invalid.")


def day(body, key, default=None):
    raw = text(body, key, False, 10)
    if not raw:
        return default
    try:
        return datetime.date.fromisoformat(raw)
    except ValueError:
        raise Bad(f"{key} must be a date like 2026-12-31.")


def run(fn):
    """Run fn(cur) in one transaction and return its JSON result."""
    try:
        with get_db_connection() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                result = fn(cur)
                # psycopg Cursor.execute() returns the cursor itself. Mutation
                # routes often return that value from a lambda; never pass a
                # live cursor to Flask's JSON encoder. A successful write has
                # no response payload, so return the standard success object.
                if result is cur:
                    result = None
        return jsonify(clean(result) if result is not None else {"status": "ok"})
    except Bad as e:
        return jsonify({"error": e.msg}), e.code
    except Exception:
        current_app.logger.exception("BMY module request failed")
        return jsonify({"error": "The request could not be completed."}), 500


def one(cur, sql, p=()):
    cur.execute(sql, p)
    return cur.fetchone()


def many(cur, sql, p=()):
    cur.execute(sql, p)
    return cur.fetchall()


def create_password_setup_link(cur, user_id, email, full_name, send_now=True):
    raw = secrets.token_urlsafe(40)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    cur.execute("UPDATE password_setup_tokens SET used_at=CURRENT_TIMESTAMP WHERE user_id=%s AND used_at IS NULL", (user_id,))
    cur.execute("INSERT INTO password_setup_tokens (user_id, token_hash, expires_at) VALUES (%s,%s,CURRENT_TIMESTAMP + INTERVAL '2 hours')", (user_id, digest))
    base = __import__("os").getenv("BMY_FRONTEND_URL", "https://bmy.yefsatech.online").rstrip("/")
    link = base + "/?setup_token=" + quote(raw)
    result = {"setup_url": link, "email_sent": False}
    if send_now:
        safe_name = (full_name or "there").replace("<", "&lt;").replace(">", "&gt;")
        sent = send_email(email, "Set up your BMY password", f"<p>Hello {safe_name},</p><p>Your BMY account is ready. Use the secure link below to create your password. This link expires in 2 hours and can only be used once.</p><p><a href=\"{link}\">Set up my password</a></p><p>If you did not expect this email, you can ignore it.</p>", f"Hello {full_name or 'there'}, set up your BMY password using this link (expires in 2 hours): {link}")
        result["email_sent"] = bool(sent.get("sent"))
        result["email_error"] = sent.get("error")
        cur.execute("INSERT INTO email_log (recipient,subject,email_type,status,provider_message_id,error_message) VALUES (%s,%s,'password_setup',%s,%s,%s)", (email, "Set up your BMY password", "sent" if sent.get("sent") else "failed", sent.get("message_id"), sent.get("error")))
    return result


def email_temporary_password(cur, email, full_name, password):
    safe_name = (full_name or "there").replace("<", "&lt;").replace(">", "&gt;")
    sent = send_email(email, "Your temporary BMY password", f"<p>Hello {safe_name},</p><p>Your administrator has issued a temporary password for your BMY account:</p><p><strong>{password}</strong></p><p>Sign in at <a href=\"https://bmy.yefsatech.online/\">BMY</a> and change this password immediately.</p>", f"Your temporary BMY password is: {password}. Sign in at https://bmy.yefsatech.online/ and change it immediately.")
    cur.execute("INSERT INTO email_log (recipient,subject,email_type,status,provider_message_id,error_message) VALUES (%s,%s,'temporary_password',%s,%s,%s)", (email, "Your temporary BMY password", "sent" if sent.get("sent") else "failed", sent.get("message_id"), sent.get("error")))
    return bool(sent.get("sent")), sent.get("error")


def group_by(rows, key):
    out = {}
    for r in rows:
        out.setdefault(r.pop(key), []).append(r)
    return out


def status_of(total, paid):
    return "paid" if paid >= total else ("partial" if paid > 0 else "pending")


# ------------------------------------------------------------------ plans and permissions
def plan_of(cur, business_id):
    row = one(cur, "SELECT COALESCE(subscription_status, 'free') AS p FROM businesses WHERE business_id = %s", (business_id,))
    return row["p"] if row and row["p"] in PLAN_RANK else "free"


def has(plan, feature):
    return PLAN_RANK[plan] >= PLAN_RANK[FEATURES[feature]]


def levels_for(cur, business_id, role):
    if role == "super_admin":
        return dict(_ALL2)
    lv = dict(DEFAULT_LEVEL.get(role, {m: 0 for m in MODULES}))
    if role not in ADM:
        for r in many(cur, "SELECT module, level FROM role_permissions WHERE business_id = %s AND role = %s", (business_id, role)):
            if r["module"] in lv:
                lv[r["module"]] = r["level"]
        lv["Settings"] = 0
    return lv


def check(module, feature, need):
    """Return an error response if the plan or role does not allow this call."""
    with get_db_connection() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            if not request.path.endswith("/local-mode"):
                cfg = one(cur, "SELECT settings FROM platform_business_customizations WHERE business_id=%s", (g.current_business_id,))
                if cfg and (cfg.get("settings") or {}).get("mode") == "local_sales":
                    return jsonify({"error": "This business uses Local Sales Mode. Products and sales are stored on this device."}), 403
            plan = plan_of(cur, g.current_business_id)
            g.plan = plan
            if feature and not has(plan, feature):
                need_plan = FEATURES[feature]
                return jsonify({"error": f"This feature is included in the {need_plan.title()} plan. Contact YefsaTech to upgrade.", "upgrade": need_plan}), 402
            if module:
                g.levels = levels_for(cur, g.current_business_id, g.current_role)
                if g.levels.get(module, 0) < need:
                    return jsonify({"error": "You do not have permission to do this."}), 403
    return None


def guard(module, feature=None, need=2, roles=None):
    def deco(view):
        @wraps(view)
        def inner(*args, **kwargs):
            err = check(module, feature, need)
            return err if err else view(*args, **kwargs)
        return require_business_access(roles)(inner)
    return deco


def within_limit(cur, what):
    cap = LIMITS[g.plan][what]
    if cap is None:
        return
    if what == "users":
        n = one(cur, "SELECT COUNT(*) AS n FROM business_users WHERE business_id = %s", (g.current_business_id,))["n"]
    else:
        n = one(cur, "SELECT COUNT(*) AS n FROM products WHERE business_id = %s", (g.current_business_id,))["n"]
    if n >= cap:
        raise Bad(f"The {g.plan.title()} plan allows up to {cap} {what}. Contact YefsaTech to upgrade.", 402)


@bp.after_request
def audit_trail(resp):
    """Record every successful change made inside a business (who, what, when)."""
    try:
        if request.method in ("POST", "PUT", "DELETE") and resp.status_code < 400 and request.path.startswith("/api/business/"):
            business_id = getattr(g, "current_business_id", None)
            if business_id:
                body = request.get_json(silent=True) or {}
                safe = {k: v for k, v in body.items() if "password" not in k.lower() and k != "logo"} if isinstance(body, dict) else {}
                parts = request.path.split("/", 4)
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("INSERT INTO audit_log (business_id, user_id, method, path, detail) VALUES (%s,%s,%s,%s,%s)",
                                    (business_id, getattr(g, "current_user_id", None), request.method,
                                     parts[4] if len(parts) > 4 else "", json.dumps(safe, default=str)[:500]))
    except Exception:
        current_app.logger.exception("Audit log write failed")
    return resp


# ------------------------------------------------------------------ read everything
@bp.get(URL + "/data")
@guard(None, None)
def data(business_id):
    b, role = g.current_business_id, g.current_role

    def load(cur):
        plan = plan_of(cur, b)
        lv = levels_for(cur, b, role)
        on = lambda module, feature=None: lv.get(module, 0) >= 1 and (feature is None or has(plan, feature))
        d = {"role": role, "plan": plan, "me": lv, "feat": [f for f in FEATURES if has(plan, f)], "limits": LIMITS[plan]}
        d["biz"] = one(cur, """SELECT COALESCE(s.business_name, b.business_name) AS name, COALESCE(s.business_email, b.business_email) AS email,
            COALESCE(s.business_phone, b.business_phone) AS phone, COALESCE(s.business_address, b.business_address) AS address,
            COALESCE(s.currency, b.currency, 'UGX') AS currency, COALESCE(s.tax_rate, 0) AS tax, COALESCE(s.tax_number, '') AS tin,
            COALESCE(s.payment_details, '') AS pay, COALESCE(s.receipt_footer, '') AS foot, COALESCE(s.logo_url, '') AS logo,
            COALESCE(s.payroll_nssf_pct, 5) AS nssf, COALESCE(s.payroll_paye, 'uganda') AS paye
            FROM businesses b LEFT JOIN business_settings s ON s.business_id = b.business_id WHERE b.business_id = %s""", (b,))
        for k in ("prod", "cus", "sales", "quo", "ret", "sup", "pur", "spay", "exp", "adj", "ast", "emp", "att", "leave", "pay", "ppay", "users", "audit"):
            d[k] = []
        d["usage"] = {"users": one(cur, "SELECT COUNT(*) AS n FROM business_users WHERE business_id = %s", (b,))["n"],
                      "products": one(cur, "SELECT COUNT(*) AS n FROM products WHERE business_id = %s", (b,))["n"]}
        if on("Inventory"):
            d["prod"] = many(cur, """SELECT product_id AS id, product_name AS name, COALESCE(sku,'') AS sku, COALESCE(barcode,'') AS barcode, purchase_price AS cost,
                selling_price AS price, quantity_in_stock AS qty, reorder_level AS re FROM products WHERE business_id = %s ORDER BY product_name""", (b,))
            if has(plan, "adjustments"):
                d["adj"] = many(cur, """SELECT product_id AS p, product_name AS pn, adjustment_type AS t, quantity_changed AS q, previous_quantity AS prev,
                    new_quantity AS now, reason AS r, performed_by_name AS by, created_at AS date FROM stock_adjustments
                    WHERE business_id = %s ORDER BY adjustment_id""", (b,))
        if on("Sales"):
            d["cus"] = many(cur, "SELECT customer_id AS id, full_name AS name, COALESCE(phone,'') AS phone, COALESCE(email,'') AS email, COALESCE(address,'') AS address FROM customers WHERE business_id = %s ORDER BY full_name", (b,))
            sales = many(cur, """SELECT s.sale_id AS id, s.customer_id AS cus, s.sale_date AS date, COALESCE(s.payment_method,'cash') AS method, s.is_voided AS void,
                GREATEST(COALESCE((SELECT SUM(amount) FROM sale_payments p WHERE p.sale_id = s.sale_id), 0),
                CASE WHEN s.payment_status = 'paid' THEN s.total_amount ELSE 0 END) AS paid FROM sales s WHERE s.business_id = %s ORDER BY s.sale_id""", (b,))
            items = group_by(many(cur, "SELECT sale_id, product_id AS p, quantity AS q, unit_price AS price, COALESCE(unit_cost,0) AS cost FROM sale_items WHERE business_id = %s", (b,)), "sale_id")
            for s in sales:
                s["items"] = items.get(s["id"], [])
            d["sales"] = sales
            if has(plan, "quotes"):
                quotes = many(cur, "SELECT quote_id AS id, customer_id AS cus, quote_date AS date, valid_days AS days, status FROM quotes WHERE business_id = %s ORDER BY quote_id", (b,))
                qi = group_by(many(cur, "SELECT quote_id, product_id AS p, quantity AS q, unit_price AS price, COALESCE(unit_cost,0) AS cost FROM quote_items WHERE business_id = %s", (b,)), "quote_id")
                for q in quotes:
                    q["items"] = qi.get(q["id"], [])
                d["quo"] = quotes
        if on("Sales") or on("Purchases"):
            if has(plan, "returns"):
                rets = many(cur, "SELECT return_id AS id, kind, ref_id AS ref, return_date AS date, amount AS amt, COALESCE(reason,'') AS reason FROM stock_returns WHERE business_id = %s ORDER BY return_id", (b,))
                ri = group_by(many(cur, "SELECT return_id, product_id AS p, quantity AS q, unit_amount AS price, COALESCE(unit_cost,0) AS cost FROM stock_return_items WHERE business_id = %s", (b,)), "return_id")
                for r in rets:
                    r["items"] = ri.get(r["id"], [])
                d["ret"] = rets
        if on("Purchases", "suppliers"):
            d["sup"] = many(cur, "SELECT supplier_id AS id, supplier_name AS name, COALESCE(contact_person,'') AS contact, COALESCE(phone,'') AS phone, COALESCE(email,'') AS email FROM suppliers WHERE business_id = %s ORDER BY supplier_name", (b,))
        if on("Purchases", "purchases"):
            pur = many(cur, "SELECT purchase_id AS id, supplier_id AS sup, purchase_date AS date, purchase_status AS status, amount_paid AS paid FROM purchases WHERE business_id = %s ORDER BY purchase_id", (b,))
            pi = group_by(many(cur, "SELECT purchase_id, product_id AS p, quantity AS q, unit_cost AS cost FROM purchase_items WHERE business_id = %s", (b,)), "purchase_id")
            for p in pur:
                p["items"] = pi.get(p["id"], [])
            d["pur"] = pur
            d["spay"] = many(cur, "SELECT purchase_id AS pur, amount AS amt, payment_date AS date, payment_method AS method FROM supplier_payments WHERE business_id = %s ORDER BY supplier_payment_id", (b,))
        if on("Finance"):
            d["exp"] = many(cur, """SELECT expense_id AS id, expense_title AS title, COALESCE(category,'Other') AS cat, amount AS amt, expense_date AS date,
                COALESCE(payment_method,'cash') AS method FROM expenses WHERE business_id = %s ORDER BY expense_date, expense_id""", (b,))
        if on("Finance", "assets"):
            d["ast"] = many(cur, """SELECT asset_id AS id, COALESCE(asset_tag,'') AS tag, asset_name AS name, COALESCE(category,'') AS cat,
                COALESCE(serial_number,'') AS serial, COALESCE(location,'') AS loc, assigned_to AS emp, purchase_date AS pdate, purchase_cost AS cost,
                salvage_value AS salv, useful_life_years AS life, status, disposal_date AS ddate, disposal_value AS dval, COALESCE(notes,'') AS notes
                FROM assets WHERE business_id = %s ORDER BY asset_id""", (b,))
        if on("HR & Payroll", "hr") or on("Finance", "assets") or on("Sales"):
            d["emp"] = many(cur, """SELECT employee_id AS id, full_name AS name, COALESCE(job_title,'') AS title, salary,
                COALESCE(employment_status,'active') AS status, COALESCE(phone,'') AS phone FROM employees WHERE business_id = %s ORDER BY full_name""", (b,))
            if lv.get("HR & Payroll", 0) < 1 or not has(plan, "hr"):
                for e in d["emp"]:
                    e["salary"] = 0
        if on("HR & Payroll", "attendance"):
            d["att"] = many(cur, "SELECT employee_id AS emp, attendance_date AS date, status AS st FROM attendance WHERE business_id = %s AND attendance_date >= CURRENT_DATE - 90", (b,))
        if on("HR & Payroll", "leave"):
            d["leave"] = many(cur, "SELECT leave_id AS id, employee_id AS emp, start_date AS \"from\", end_date AS \"to\", leave_type AS type, status FROM leave_requests WHERE business_id = %s ORDER BY leave_id", (b,))
        if on("HR & Payroll", "payroll"):
            d["pay"] = many(cur, """SELECT payroll_id AS id, employee_id AS emp, TO_CHAR(pay_period_start,'YYYY-MM') AS month, basic_salary AS basic,
                allowances AS allow, deductions AS ded, amount_paid AS paid FROM payrolls WHERE business_id = %s ORDER BY payroll_id""", (b,))
            d["ppay"] = many(cur, "SELECT payroll_id AS pay, amount AS amt, payment_date AS date, payment_method AS method, COALESCE(reference_number,'') AS ref FROM payroll_payments WHERE business_id = %s ORDER BY payment_id", (b,))
        if role in ADM or role == "super_admin":
            d["users"] = many(cur, """SELECT u.user_id AS id, u.full_name AS name, u.email, bu.role, bu.membership_status AS status,
                EXISTS (SELECT 1 FROM password_reset_requests r WHERE r.user_id = u.user_id AND r.resolved_at IS NULL) AS req
                FROM business_users bu JOIN app_users u ON u.user_id = bu.user_id WHERE bu.business_id = %s ORDER BY u.full_name""", (b,))
            d["perm"] = {r: levels_for(cur, b, r) for r in ("owner", "admin") + EDITABLE_ROLES}
            if has(plan, "audit"):
                d["audit"] = many(cur, """SELECT a.audit_id AS id, COALESCE(u.full_name,'-') AS who, a.method, a.path, COALESCE(a.detail,'') AS detail,
                    TO_CHAR(a.created_at,'YYYY-MM-DD HH24:MI') AS at FROM audit_log a LEFT JOIN app_users u ON u.user_id = a.user_id
                    WHERE a.business_id = %s ORDER BY a.audit_id DESC LIMIT 300""", (b,))
        return d

    return run(load)


# ------------------------------------------------------------------ inventory
def product_values(body):
    return (text(body, "name"), text(body, "sku", False, 50), num(body, "cost", 0, False), num(body, "price", 0, False), int(num(body, "re", 0, False)))


@bp.post(URL + "/products")
@guard("Inventory", "products")
def product_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        within_limit(cur, "products")
        name, sku, cost, price, re = product_values(body)
        barcode = text(body, "barcode", False, 64)
        if price <= 0:
            raise Bad("Selling price is required.")
        qty = int(num(body, "qty", 0, False))
        if barcode and one(cur, "SELECT 1 FROM products WHERE business_id = %s AND barcode = %s", (g.current_business_id, barcode)):
            raise Bad("That barcode is already used.")
        if sku and one(cur, "SELECT 1 FROM products WHERE sku = %s", (sku,)):
            raise Bad("That SKU is already used.")
        cur.execute("""INSERT INTO products (business_id, product_name, sku, barcode, purchase_price, selling_price, quantity_in_stock, reorder_level)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""", (g.current_business_id, name, sku, barcode or None, cost, price, qty, re))
    return run(go)


@bp.put(URL + "/products/<int:pid>")
@guard("Inventory", "products")
def product_update(business_id, pid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        name, sku, cost, price, re = product_values(body)
        barcode = text(body, "barcode", False, 64)
        if price <= 0:
            raise Bad("Selling price is required.")
        if barcode and one(cur, "SELECT 1 FROM products WHERE business_id = %s AND barcode = %s AND product_id <> %s", (g.current_business_id, barcode, pid)):
            raise Bad("That barcode is already used.")
        if sku and one(cur, "SELECT 1 FROM products WHERE sku = %s AND NOT (business_id = %s AND product_id = %s)", (sku, g.current_business_id, pid)):
            raise Bad("That SKU is already used.")
        cur.execute("""UPDATE products SET product_name=%s, sku=%s, barcode=%s, purchase_price=%s, selling_price=%s, reorder_level=%s
            WHERE business_id=%s AND product_id=%s""", (name, sku, barcode or None, cost, price, re, g.current_business_id, pid))
        if not cur.rowcount:
            raise Bad("Product not found.", 404)
    return run(go)


@bp.delete(URL + "/products/<int:pid>")
@guard("Inventory", "products")
def product_delete(business_id, pid):
    def go(cur):
        b = g.current_business_id
        for table in ("sale_items", "purchase_items", "quote_items", "stock_return_items", "stock_adjustments"):
            if one(cur, f"SELECT 1 FROM {table} WHERE business_id = %s AND product_id = %s LIMIT 1", (b, pid)):
                raise Bad("This product has history (sales, purchases or adjustments) and cannot be deleted. Set its stock to zero instead.")
        cur.execute("DELETE FROM products WHERE business_id=%s AND product_id=%s", (b, pid))
        if not cur.rowcount:
            raise Bad("Product not found.", 404)
    return run(go)


def adjust_stock(cur, pid, kind, qty, reason):
    b = g.current_business_id
    p = one(cur, "SELECT product_name, quantity_in_stock FROM products WHERE business_id=%s AND product_id=%s FOR UPDATE", (b, pid))
    if not p:
        raise Bad("Product not found.", 404)
    new = p["quantity_in_stock"] + (qty if kind == "increase" else -qty)
    if new < 0:
        raise Bad(f"Cannot reduce {p['product_name']} below zero.")
    cur.execute("UPDATE products SET quantity_in_stock=%s WHERE business_id=%s AND product_id=%s", (new, b, pid))
    who = one(cur, "SELECT full_name FROM app_users WHERE user_id=%s", (g.current_user_id,))["full_name"]
    cur.execute("""INSERT INTO stock_adjustments (business_id, product_id, product_name, user_id, performed_by_name, adjustment_type,
        quantity_changed, previous_quantity, new_quantity, reason) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (b, pid, p["product_name"], g.current_user_id, who, kind, qty, p["quantity_in_stock"], new, reason))


@bp.post(URL + "/adjustments")
@guard("Inventory", "adjustments")
def adjustment_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        kind = text(body, "t")
        if kind not in ("increase", "decrease"):
            raise Bad("Invalid adjustment type.")
        adjust_stock(cur, as_int(body.get("p"), "product"), kind, int(num(body, "q")), text(body, "r"))
    return run(go)


@bp.post(URL + "/stocktake")
@guard("Inventory", "stocktake")
def stocktake(business_id):
    counts = (request.get_json(silent=True) or {}).get("counts") or []

    def go(cur):
        changed = 0
        for c in sorted(counts, key=lambda x: as_int(x.get("p"), "product")):
            pid, counted = as_int(c.get("p"), "product"), as_int(c.get("counted"), "count")
            if counted < 0:
                raise Bad("Counts cannot be negative.")
            cur_qty = one(cur, "SELECT quantity_in_stock AS q FROM products WHERE business_id=%s AND product_id=%s", (g.current_business_id, pid))
            if not cur_qty:
                raise Bad("Product not found.", 404)
            diff = counted - cur_qty["q"]
            if diff:
                adjust_stock(cur, pid, "increase" if diff > 0 else "decrease", abs(diff), "Stock count")
                changed += 1
        return {"adjusted": changed}
    return run(go)


# ------------------------------------------------------------------ suppliers and customers
@bp.post(URL + "/suppliers")
@guard("Purchases", "suppliers")
def supplier_create(business_id):
    body = request.get_json(silent=True) or {}
    return run(lambda cur: cur.execute("INSERT INTO suppliers (business_id, supplier_name, contact_person, phone, email) VALUES (%s,%s,%s,%s,%s)",
                                       (g.current_business_id, text(body, "name"), text(body, "contact", False), text(body, "phone", False, 20), text(body, "email", False))))


@bp.put(URL + "/suppliers/<int:sid>")
@guard("Purchases", "suppliers")
def supplier_update(business_id, sid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        cur.execute("UPDATE suppliers SET supplier_name=%s, contact_person=%s, phone=%s, email=%s WHERE business_id=%s AND supplier_id=%s",
                    (text(body, "name"), text(body, "contact", False), text(body, "phone", False, 20), text(body, "email", False), g.current_business_id, sid))
        if not cur.rowcount:
            raise Bad("Supplier not found.", 404)
    return run(go)


@bp.delete(URL + "/suppliers/<int:sid>")
@guard("Purchases", "suppliers")
def supplier_delete(business_id, sid):
    def go(cur):
        if one(cur, "SELECT 1 FROM purchases WHERE business_id=%s AND supplier_id=%s LIMIT 1", (g.current_business_id, sid)):
            raise Bad("This supplier has purchases and cannot be deleted.")
        cur.execute("DELETE FROM suppliers WHERE business_id=%s AND supplier_id=%s", (g.current_business_id, sid))
    return run(go)


@bp.post(URL + "/customers")
@guard("Sales", "customers")
def customer_create(business_id):
    body = request.get_json(silent=True) or {}
    return run(lambda cur: cur.execute("INSERT INTO customers (business_id, full_name, phone, email, address) VALUES (%s,%s,%s,%s,%s)",
                                       (g.current_business_id, text(body, "name"), text(body, "phone", False, 20), text(body, "email", False), text(body, "address", False, 300))))


@bp.put(URL + "/customers/<int:cid>")
@guard("Sales", "customers")
def customer_update(business_id, cid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        cur.execute("UPDATE customers SET full_name=%s, phone=%s, email=%s, address=%s WHERE business_id=%s AND customer_id=%s",
                    (text(body, "name"), text(body, "phone", False, 20), text(body, "email", False), text(body, "address", False, 300), g.current_business_id, cid))
        if not cur.rowcount:
            raise Bad("Customer not found.", 404)
    return run(go)


@bp.post(URL + "/customers/<int:cid>/email")
@guard("Sales", "customers")
def customer_email(business_id, cid):
    body = request.get_json(silent=True) or {}
    subject = text(body, "subject", limit=200)
    message = text(body, "message", limit=10000)

    def go(cur):
        customer = one(cur, "SELECT full_name,email FROM customers WHERE business_id=%s AND customer_id=%s", (g.current_business_id, cid))
        if not customer:
            raise Bad("Customer not found.", 404)
        if not customer["email"]:
            raise Bad("This customer does not have an email address.")
        business = one(cur, "SELECT business_name FROM businesses WHERE business_id=%s", (g.current_business_id,))
        safe_name = html_escape(customer["full_name"] or "Customer")
        safe_business = html_escape(business["business_name"] if business else "BMY business")
        html_message = html_escape(message).replace("\n", "<br>")
        sent = send_email(customer["email"], subject, f"<p>Hello {safe_name},</p><p>{html_message}</p><p>{safe_business}</p>", f"Hello {customer['full_name']},\n\n{message}\n\n{business['business_name'] if business else 'BMY business'}")
        cur.execute("INSERT INTO email_log (recipient,subject,email_type,status,provider_message_id,error_message) VALUES (%s,%s,'customer_message',%s,%s,%s)", (customer["email"], subject, "sent" if sent.get("sent") else "failed", sent.get("message_id"), sent.get("error")))
        if not sent.get("sent"):
            raise Bad(sent.get("error") or "Email could not be sent.", 502)
        return {"message": "Email sent.", "recipient": customer["email"]}
    return run(go)


@bp.delete(URL + "/customers/<int:cid>")
@guard("Sales", "customers")
def customer_delete(business_id, cid):
    def go(cur):
        b = g.current_business_id
        if one(cur, "SELECT 1 FROM sales WHERE business_id=%s AND customer_id=%s LIMIT 1", (b, cid)) or \
                one(cur, "SELECT 1 FROM quotes WHERE business_id=%s AND customer_id=%s LIMIT 1", (b, cid)):
            raise Bad("This customer has sales or quotes and cannot be deleted.")
        cur.execute("DELETE FROM customers WHERE business_id=%s AND customer_id=%s", (b, cid))
    return run(go)


# ------------------------------------------------------------------ purchases
@bp.post(URL + "/purchases")
@guard("Purchases", "purchases")
def purchase_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        items = body.get("items") or []
        if not items:
            raise Bad("Add at least one item.")
        if not one(cur, "SELECT 1 FROM suppliers WHERE business_id=%s AND supplier_id=%s", (b, as_int(body.get("sup"), "supplier"))):
            raise Bad("Supplier not found.")
        lines, total = [], 0
        for i in items:
            qty, cost = int(num(i, "q")), num(i, "cost", 0, False)
            prod = one(cur, "SELECT purchase_price FROM products WHERE business_id=%s AND product_id=%s", (b, as_int(i.get("p"), "product")))
            if not prod:
                raise Bad("Product not found.")
            cost = cost or float(prod["purchase_price"])
            lines.append((int(i["p"]), qty, cost))
            total += qty * cost
        pid = one(cur, """INSERT INTO purchases (business_id, supplier_id, total_amount, payment_status, purchase_status, amount_paid)
            VALUES (%s,%s,%s,'pending','pending',0) RETURNING purchase_id""", (b, int(body["sup"]), total))["purchase_id"]
        for p, q, c in lines:
            cur.execute("INSERT INTO purchase_items (purchase_id, product_id, quantity, unit_cost, business_id) VALUES (%s,%s,%s,%s,%s)", (pid, p, q, c, b))
    return run(go)


def lock_purchase(cur, pid):
    p = one(cur, "SELECT * FROM purchases WHERE business_id=%s AND purchase_id=%s FOR UPDATE", (g.current_business_id, pid))
    if not p:
        raise Bad("Purchase not found.", 404)
    return p


@bp.post(URL + "/purchases/<int:pid>/receive")
@guard("Purchases", "purchases")
def purchase_receive(business_id, pid):
    def go(cur):
        p = lock_purchase(cur, pid)
        if p["purchase_status"] != "pending":
            raise Bad("Only pending purchases can be received.")
        for i in many(cur, "SELECT product_id, quantity, unit_cost FROM purchase_items WHERE purchase_id=%s AND business_id=%s ORDER BY product_id", (pid, p["business_id"])):
            cur.execute("UPDATE products SET quantity_in_stock = quantity_in_stock + %s, purchase_price = %s WHERE business_id=%s AND product_id=%s",
                        (i["quantity"], i["unit_cost"], p["business_id"], i["product_id"]))
        cur.execute("UPDATE purchases SET purchase_status='received' WHERE purchase_id=%s", (pid,))
    return run(go)


@bp.post(URL + "/purchases/<int:pid>/cancel")
@guard("Purchases", "purchases")
def purchase_cancel(business_id, pid):
    def go(cur):
        if lock_purchase(cur, pid)["purchase_status"] != "pending":
            raise Bad("Only pending purchases can be cancelled.")
        cur.execute("UPDATE purchases SET purchase_status='cancelled' WHERE purchase_id=%s", (pid,))
    return run(go)


@bp.post(URL + "/purchases/<int:pid>/pay")
@guard("Purchases", "purchases")
def purchase_pay(business_id, pid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        p = lock_purchase(cur, pid)
        amt = num(body, "amt")
        if p["purchase_status"] == "cancelled":
            raise Bad("This purchase is cancelled.")
        returned = one(cur, "SELECT COALESCE(SUM(amount),0) AS t FROM stock_returns WHERE business_id=%s AND kind='purchase' AND ref_id=%s", (p["business_id"], pid))["t"]
        due = p["total_amount"] - returned - p["amount_paid"]
        if decimal.Decimal(str(amt)) > due:
            raise Bad(f"Amount exceeds the balance of {due}.")
        cur.execute("INSERT INTO supplier_payments (purchase_id, business_id, amount, payment_method) VALUES (%s,%s,%s,%s)",
                    (pid, p["business_id"], amt, text(body, "method", False, 50) or "cash"))
        paid = p["amount_paid"] + decimal.Decimal(str(amt))
        cur.execute("UPDATE purchases SET amount_paid=%s, payment_status=%s WHERE purchase_id=%s", (paid, status_of(p["total_amount"] - returned, paid), pid))
    return run(go)


# ------------------------------------------------------------------ sales, quotes, returns
def walk_in(cur):
    b = g.current_business_id
    row = one(cur, "SELECT customer_id FROM customers WHERE business_id=%s AND full_name='Walk-in Customer' ORDER BY customer_id LIMIT 1", (b,))
    if row:
        return row["customer_id"]
    return one(cur, "INSERT INTO customers (business_id, full_name) VALUES (%s,'Walk-in Customer') RETURNING customer_id", (b,))["customer_id"]


def make_sale(cur, customer, items, method):
    b = g.current_business_id
    if not items:
        raise Bad("Add at least one item.")
    if not customer:
        customer = walk_in(cur)
    elif not one(cur, "SELECT 1 FROM customers WHERE business_id=%s AND customer_id=%s", (b, customer)):
        raise Bad("Customer not found.")
    need = {}
    for i in items:
        need[as_int(i.get("p"), "product")] = need.get(int(i["p"]), 0) + int(num(i, "q"))
    prods = {}
    for pid in sorted(need):  # fixed order avoids deadlocks
        p = one(cur, "SELECT product_name, selling_price, purchase_price, quantity_in_stock FROM products WHERE business_id=%s AND product_id=%s FOR UPDATE", (b, pid))
        if not p:
            raise Bad("Product not found.")
        if need[pid] > p["quantity_in_stock"]:
            raise Bad(f"Only {p['quantity_in_stock']} of {p['product_name']} in stock.")
        prods[pid] = p
    total = sum(need[k] * prods[k]["selling_price"] for k in need)
    emp = one(cur, "SELECT employee_id FROM employees WHERE business_id=%s AND app_user_id=%s", (b, g.current_user_id))
    paid_now = method != "credit"
    sid = one(cur, """INSERT INTO sales (business_id, customer_id, employee_id, total_amount, payment_method, payment_status)
        VALUES (%s,%s,%s,%s,%s,%s) RETURNING sale_id""", (b, customer, emp["employee_id"] if emp else None, total, method, "paid" if paid_now else "pending"))["sale_id"]
    for pid, q in need.items():
        p = prods[pid]
        cur.execute("INSERT INTO sale_items (sale_id, product_id, quantity, unit_price, business_id, unit_cost) VALUES (%s,%s,%s,%s,%s,%s)",
                    (sid, pid, q, p["selling_price"], b, p["purchase_price"]))
        cur.execute("UPDATE products SET quantity_in_stock = quantity_in_stock - %s WHERE business_id=%s AND product_id=%s", (q, b, pid))
    if paid_now:
        cur.execute("INSERT INTO sale_payments (sale_id, business_id, amount, payment_method) VALUES (%s,%s,%s,%s)", (sid, b, total, method))
    return sid


@bp.post(URL + "/sales")
@guard("Sales", "sales")
def sale_create(business_id):
    body = request.get_json(silent=True) or {}
    method = text(body, "method", False, 30) or "cash"
    return run(lambda cur: {"sale_id": make_sale(cur, int(body.get("cus") or 0), body.get("items") or [], method)})


def lock_sale(cur, sid):
    s = one(cur, "SELECT * FROM sales WHERE business_id=%s AND sale_id=%s FOR UPDATE", (g.current_business_id, sid))
    if not s:
        raise Bad("Sale not found.", 404)
    return s


@bp.post(URL + "/sales/<int:sid>/void")
@guard("Sales", "sales")
def sale_void(business_id, sid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        s = lock_sale(cur, sid)
        if s["is_voided"]:
            raise Bad("This sale is already voided.")
        if one(cur, "SELECT 1 FROM stock_returns WHERE business_id=%s AND kind='sale' AND ref_id=%s LIMIT 1", (s["business_id"], sid)):
            raise Bad("This sale already has returns, so it cannot be voided.")
        for i in many(cur, "SELECT product_id, quantity FROM sale_items WHERE sale_id=%s AND business_id=%s ORDER BY product_id", (sid, s["business_id"])):
            cur.execute("UPDATE products SET quantity_in_stock = quantity_in_stock + %s WHERE business_id=%s AND product_id=%s", (i["quantity"], s["business_id"], i["product_id"]))
        cur.execute("UPDATE sales SET is_voided=TRUE, voided_at=CURRENT_TIMESTAMP, void_reason=%s WHERE sale_id=%s", (text(body, "reason", False, 300) or "Voided", sid))
    return run(go)


@bp.post(URL + "/sales/<int:sid>/pay")
@guard("Sales", "sales")
def sale_pay(business_id, sid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        s = lock_sale(cur, sid)
        if s["is_voided"]:
            raise Bad("This sale is voided.")
        amt = num(body, "amt")
        paid = one(cur, "SELECT COALESCE(SUM(amount),0) AS t FROM sale_payments WHERE sale_id=%s", (sid,))["t"]
        paid = max(paid, s["total_amount"] if s["payment_status"] == "paid" else 0)
        returned = one(cur, "SELECT COALESCE(SUM(amount),0) AS t FROM stock_returns WHERE business_id=%s AND kind='sale' AND ref_id=%s", (s["business_id"], sid))["t"]
        due = s["total_amount"] - returned - paid
        if decimal.Decimal(str(amt)) > due:
            raise Bad(f"Amount exceeds the balance of {due}.")
        cur.execute("INSERT INTO sale_payments (sale_id, business_id, amount, payment_method) VALUES (%s,%s,%s,%s)",
                    (sid, s["business_id"], amt, text(body, "method", False, 50) or "cash"))
        new = paid + decimal.Decimal(str(amt))
        cur.execute("UPDATE sales SET payment_status=%s WHERE sale_id=%s", ("paid" if new >= s["total_amount"] - returned else "partial", sid))
    return run(go)


@bp.post(URL + "/quotes")
@guard("Sales", "quotes")
def quote_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        items = body.get("items") or []
        if not items:
            raise Bad("Add at least one item.")
        cus = int(body.get("cus") or 0) or walk_in(cur)
        qid = one(cur, "INSERT INTO quotes (business_id, customer_id, valid_days) VALUES (%s,%s,%s) RETURNING quote_id", (b, cus, int(body.get("days") or 14)))["quote_id"]
        for i in items:
            p = one(cur, "SELECT selling_price, purchase_price FROM products WHERE business_id=%s AND product_id=%s", (b, as_int(i.get("p"), "product")))
            if not p:
                raise Bad("Product not found.")
            cur.execute("INSERT INTO quote_items (quote_id, business_id, product_id, quantity, unit_price, unit_cost) VALUES (%s,%s,%s,%s,%s,%s)",
                        (qid, b, int(i["p"]), int(num(i, "q")), p["selling_price"], p["purchase_price"]))
    return run(go)


@bp.post(URL + "/quotes/<int:qid>/convert")
@guard("Sales", "quotes")
def quote_convert(business_id, qid):
    def go(cur):
        q = one(cur, "SELECT * FROM quotes WHERE business_id=%s AND quote_id=%s FOR UPDATE", (g.current_business_id, qid))
        if not q or q["status"] != "open":
            raise Bad("Only open quotes can be converted.")
        items = [{"p": r["product_id"], "q": r["quantity"]} for r in many(cur, "SELECT product_id, quantity FROM quote_items WHERE quote_id=%s", (qid,))]
        sid = make_sale(cur, q["customer_id"], items, "credit")
        cur.execute("UPDATE quotes SET status='converted' WHERE quote_id=%s", (qid,))
        return {"sale_id": sid}
    return run(go)


@bp.post(URL + "/quotes/<int:qid>/status")
@guard("Sales", "quotes")
def quote_status(business_id, qid):
    st = (request.get_json(silent=True) or {}).get("status")

    def go(cur):
        if st != "rejected":
            raise Bad("Invalid status.")
        cur.execute("UPDATE quotes SET status='rejected' WHERE business_id=%s AND quote_id=%s AND status='open'", (g.current_business_id, qid))
    return run(go)


@bp.post(URL + "/returns")
@guard("Sales", "returns")
def return_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        kind, ref = text(body, "kind"), as_int(body.get("ref"), "reference")
        items = body.get("items") or []
        if kind not in ("sale", "purchase") or not items:
            raise Bad("Choose the items to return.")
        if kind == "sale":
            head = one(cur, "SELECT is_voided FROM sales WHERE business_id=%s AND sale_id=%s FOR UPDATE", (b, ref))
            if not head or head["is_voided"]:
                raise Bad("Sale not found or already voided.")
            src, qcol, ccol = "sale_items", "unit_price", "sale_id"
        else:
            head = one(cur, "SELECT purchase_status FROM purchases WHERE business_id=%s AND purchase_id=%s FOR UPDATE", (b, ref))
            if not head or head["purchase_status"] != "received":
                raise Bad("Only received purchases can be returned.")
            src, qcol, ccol = "purchase_items", "unit_cost", "purchase_id"
        lines, total = [], decimal.Decimal(0)
        for i in sorted(items, key=lambda x: as_int(x.get("p"), "product")):
            pid, qty = int(i["p"]), int(num(i, "q"))
            row = one(cur, f"SELECT COALESCE(SUM(quantity),0) AS q, MAX({qcol}) AS price FROM {src} WHERE business_id=%s AND {ccol}=%s AND product_id=%s", (b, ref, pid))
            if not row or row["q"] <= 0:
                raise Bad("An item is not part of that document.")
            done = one(cur, """SELECT COALESCE(SUM(ri.quantity),0) AS q FROM stock_return_items ri JOIN stock_returns r ON r.return_id = ri.return_id
                WHERE r.business_id=%s AND r.kind=%s AND r.ref_id=%s AND ri.product_id=%s""", (b, kind, ref, pid))["q"]
            if qty > row["q"] - done:
                raise Bad(f"Only {row['q'] - done} left to return for one of the items.")
            cost = one(cur, "SELECT purchase_price FROM products WHERE business_id=%s AND product_id=%s FOR UPDATE", (b, pid))
            if kind == "purchase":
                stock = one(cur, "SELECT quantity_in_stock AS q FROM products WHERE business_id=%s AND product_id=%s", (b, pid))["q"]
                if qty > stock:
                    raise Bad("Not enough stock on hand to send that quantity back.")
            lines.append((pid, qty, row["price"], cost["purchase_price"]))
            total += qty * row["price"]
        rid = one(cur, "INSERT INTO stock_returns (business_id, kind, ref_id, amount, reason, created_by) VALUES (%s,%s,%s,%s,%s,%s) RETURNING return_id",
                  (b, kind, ref, total, text(body, "reason", False, 300), g.current_user_id))["return_id"]
        for pid, qty, price, cost in lines:
            cur.execute("INSERT INTO stock_return_items (return_id, business_id, product_id, quantity, unit_amount, unit_cost) VALUES (%s,%s,%s,%s,%s,%s)", (rid, b, pid, qty, price, cost))
            cur.execute("UPDATE products SET quantity_in_stock = quantity_in_stock + %s WHERE business_id=%s AND product_id=%s", (qty if kind == "sale" else -qty, b, pid))
    return run(go)


# ------------------------------------------------------------------ finance and assets
def expense_values(body):
    return (text(body, "title"), text(body, "cat", False, 100) or "Other", num(body, "amt"), text(body, "method", False, 30) or "cash", day(body, "date", datetime.date.today()))


@bp.post(URL + "/expenses")
@guard("Finance", "expenses")
def expense_create(business_id):
    body = request.get_json(silent=True) or {}
    return run(lambda cur: cur.execute("INSERT INTO expenses (business_id, expense_title, category, amount, payment_method, expense_date) VALUES (%s,%s,%s,%s,%s,%s)",
                                       (g.current_business_id, *expense_values(body))))


@bp.put(URL + "/expenses/<int:eid>")
@guard("Finance", "expenses")
def expense_update(business_id, eid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        cur.execute("UPDATE expenses SET expense_title=%s, category=%s, amount=%s, payment_method=%s, expense_date=%s WHERE business_id=%s AND expense_id=%s",
                    (*expense_values(body), g.current_business_id, eid))
        if not cur.rowcount:
            raise Bad("Expense not found.", 404)
    return run(go)


@bp.delete(URL + "/expenses/<int:eid>")
@guard("Finance", "expenses")
def expense_delete(business_id, eid):
    return run(lambda cur: cur.execute("DELETE FROM expenses WHERE business_id=%s AND expense_id=%s", (g.current_business_id, eid)))


def asset_values(cur, body):
    emp = int(body.get("emp") or 0) or None
    if emp and not one(cur, "SELECT 1 FROM employees WHERE business_id=%s AND employee_id=%s", (g.current_business_id, emp)):
        raise Bad("Employee not found.")
    status = text(body, "status", False, 20) or "active"
    if status not in ("active", "under_repair", "disposed"):
        raise Bad("Invalid asset status.")
    life = num(body, "life", 0, False) or 5
    cost, salv = num(body, "cost", 0, False), num(body, "salv", 0, False)
    if salv > cost:
        raise Bad("Salvage value cannot be more than the cost.")
    return (text(body, "name"), text(body, "cat", False, 100), text(body, "serial", False, 100), text(body, "loc", False), emp,
            day(body, "pdate", datetime.date.today()), cost, salv, life, status, day(body, "ddate"),
            num(body, "dval", 0, False) if body.get("dval") not in (None, "") else None, text(body, "notes", False, 500))


@bp.post(URL + "/assets")
@guard("Finance", "assets")
def asset_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        v = asset_values(cur, body)
        aid = one(cur, """INSERT INTO assets (business_id, asset_name, category, serial_number, location, assigned_to, purchase_date, purchase_cost,
            salvage_value, useful_life_years, status, disposal_date, disposal_value, notes) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            RETURNING asset_id""", (g.current_business_id, *v))["asset_id"]
        cur.execute("UPDATE assets SET asset_tag=%s WHERE asset_id=%s", (f"AST-{aid:04d}", aid))
    return run(go)


@bp.put(URL + "/assets/<int:aid>")
@guard("Finance", "assets")
def asset_update(business_id, aid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        v = asset_values(cur, body)
        cur.execute("""UPDATE assets SET asset_name=%s, category=%s, serial_number=%s, location=%s, assigned_to=%s, purchase_date=%s, purchase_cost=%s,
            salvage_value=%s, useful_life_years=%s, status=%s, disposal_date=%s, disposal_value=%s, notes=%s WHERE business_id=%s AND asset_id=%s""",
                    (*v, g.current_business_id, aid))
        if not cur.rowcount:
            raise Bad("Asset not found.", 404)
    return run(go)


@bp.delete(URL + "/assets/<int:aid>")
@guard("Finance", "assets")
def asset_delete(business_id, aid):
    return run(lambda cur: cur.execute("DELETE FROM assets WHERE business_id=%s AND asset_id=%s", (g.current_business_id, aid)))


# ------------------------------------------------------------------ HR and payroll
def employee_values(body):
    status = text(body, "status", False, 20) or "active"
    if status not in ("active", "inactive"):
        raise Bad("Status must be active or inactive.")
    return (text(body, "name"), text(body, "title", False, 100), text(body, "phone", False, 20), num(body, "salary", 0, False), status)


@bp.post(URL + "/employees")
@guard("HR & Payroll", "hr")
def employee_create(business_id):
    body = request.get_json(silent=True) or {}
    return run(lambda cur: cur.execute("INSERT INTO employees (business_id, full_name, job_title, phone, salary, employment_status) VALUES (%s,%s,%s,%s,%s,%s)",
                                       (g.current_business_id, *employee_values(body))))


@bp.put(URL + "/employees/<int:eid>")
@guard("HR & Payroll", "hr")
def employee_update(business_id, eid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        cur.execute("UPDATE employees SET full_name=%s, job_title=%s, phone=%s, salary=%s, employment_status=%s WHERE business_id=%s AND employee_id=%s",
                    (*employee_values(body), g.current_business_id, eid))
        if not cur.rowcount:
            raise Bad("Employee not found.", 404)
    return run(go)


@bp.delete(URL + "/employees/<int:eid>")
@guard("HR & Payroll", "hr")
def employee_delete(business_id, eid):
    def go(cur):
        b = g.current_business_id
        for table, col in (("payrolls", "employee_id"), ("attendance", "employee_id"), ("leave_requests", "employee_id"),
                           ("sales", "employee_id"), ("expenses", "recorded_by"), ("assets", "assigned_to")):
            if one(cur, f"SELECT 1 FROM {table} WHERE business_id=%s AND {col}=%s LIMIT 1", (b, eid)):
                raise Bad("This employee has records. Mark them inactive instead of deleting.")
        cur.execute("DELETE FROM employees WHERE business_id=%s AND employee_id=%s", (b, eid))
    return run(go)


def has_employee(cur, emp):
    if not one(cur, "SELECT 1 FROM employees WHERE business_id=%s AND employee_id=%s", (g.current_business_id, emp)):
        raise Bad("Employee not found.", 404)


@bp.post(URL + "/attendance")
@guard("HR & Payroll", "attendance")
def attendance_mark(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        emp, st = as_int(body.get("emp"), "employee"), body.get("st")
        if st not in ("present", "late", "absent"):
            raise Bad("Invalid status.")
        has_employee(cur, emp)
        cur.execute("""INSERT INTO attendance (business_id, employee_id, attendance_date, status) VALUES (%s,%s,CURRENT_DATE,%s)
            ON CONFLICT (business_id, employee_id, attendance_date) DO UPDATE SET status = EXCLUDED.status""", (g.current_business_id, emp, st))
    return run(go)


@bp.post(URL + "/leave")
@guard("HR & Payroll", "leave")
def leave_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        emp = as_int(body.get("emp"), "employee")
        has_employee(cur, emp)
        start, end = day(body, "from"), day(body, "to")
        if not start or not end or end < start:
            raise Bad("Check the start and end dates.")
        cur.execute("INSERT INTO leave_requests (business_id, employee_id, leave_type, start_date, end_date) VALUES (%s,%s,%s,%s,%s)",
                    (g.current_business_id, emp, text(body, "type", True, 30), start, end))
    return run(go)


@bp.post(URL + "/leave/<int:lid>/status")
@guard("HR & Payroll", "leave")
def leave_status(business_id, lid):
    st = (request.get_json(silent=True) or {}).get("status")

    def go(cur):
        if st not in ("approved", "rejected"):
            raise Bad("Invalid status.")
        cur.execute("UPDATE leave_requests SET status=%s WHERE business_id=%s AND leave_id=%s AND status='pending'", (st, g.current_business_id, lid))
    return run(go)


def paye_uganda(gross):
    """Monthly PAYE on gross pay using the Uganda resident bands. Verify current rates with URA."""
    gross = float(gross)
    if gross <= 235000:
        return 0.0
    if gross <= 335000:
        return 0.10 * (gross - 235000)
    if gross <= 410000:
        return 10000 + 0.20 * (gross - 335000)
    if gross <= 10000000:
        return 25000 + 0.30 * (gross - 410000)
    return 25000 + 0.30 * (10000000 - 410000) + 0.40 * (gross - 10000000)


def statutory_deductions(gross, nssf_pct, paye_mode):
    nssf = round(float(gross) * float(nssf_pct) / 100, 2)
    paye = round(paye_uganda(gross), 2) if paye_mode == "uganda" else 0.0
    return round(nssf + paye, 2)


@bp.post(URL + "/payroll/generate")
@guard("HR & Payroll", "payroll")
def payroll_generate(business_id):
    month = text(request.get_json(silent=True) or {}, "month", False, 7) or datetime.date.today().strftime("%Y-%m")

    def go(cur):
        try:
            start = datetime.date.fromisoformat(month + "-01")
        except ValueError:
            raise Bad("Month must look like 2026-12.")
        end = (start.replace(day=28) + datetime.timedelta(days=4)).replace(day=1) - datetime.timedelta(days=1)
        b = g.current_business_id
        cfg = one(cur, "SELECT COALESCE(payroll_nssf_pct,5) AS n, COALESCE(payroll_paye,'uganda') AS p FROM business_settings WHERE business_id=%s", (b,)) or {"n": 5, "p": "uganda"}
        made = 0
        for e in many(cur, "SELECT employee_id, salary FROM employees WHERE business_id=%s AND COALESCE(employment_status,'active')='active' ORDER BY employee_id", (b,)):
            ded = statutory_deductions(e["salary"], cfg["n"], cfg["p"])
            net = max(0, float(e["salary"]) - ded)
            cur.execute("""INSERT INTO payrolls (employee_id, business_id, pay_period_start, pay_period_end, basic_salary, allowances, deductions, net_salary)
                VALUES (%s,%s,%s,%s,%s,0,%s,%s) ON CONFLICT (business_id, employee_id, pay_period_start, pay_period_end) DO NOTHING""",
                        (e["employee_id"], b, start, end, e["salary"], ded, net))
            made += cur.rowcount
        return {"generated": made}
    return run(go)


@bp.put(URL + "/payroll/<int:pid>")
@guard("HR & Payroll", "payroll")
def payroll_edit(business_id, pid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        p = one(cur, "SELECT * FROM payrolls WHERE business_id=%s AND payroll_id=%s FOR UPDATE", (g.current_business_id, pid))
        if not p:
            raise Bad("Payslip not found.", 404)
        if p["amount_paid"] > 0:
            raise Bad("This payslip already has payments and can no longer be edited.")
        allow, ded = num(body, "allow", 0, False), num(body, "ded", 0, False)
        net = max(0, float(p["basic_salary"]) + allow - ded)
        cur.execute("UPDATE payrolls SET allowances=%s, deductions=%s, net_salary=%s WHERE payroll_id=%s", (allow, ded, net, pid))
    return run(go)


@bp.post(URL + "/payroll/<int:pid>/pay")
@guard("HR & Payroll", "payroll")
def payroll_pay(business_id, pid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        p = one(cur, "SELECT * FROM payrolls WHERE business_id=%s AND payroll_id=%s FOR UPDATE", (b, pid))
        if not p:
            raise Bad("Payslip not found.", 404)
        amt = num(body, "amt")
        due = p["net_salary"] - p["amount_paid"]
        if decimal.Decimal(str(amt)) > due:
            raise Bad(f"Amount exceeds the balance of {due}.")
        cur.execute("INSERT INTO payroll_payments (payroll_id, business_id, amount, payment_method, reference_number) VALUES (%s,%s,%s,%s,%s)",
                    (pid, b, amt, text(body, "method", False, 50) or "bank", text(body, "ref", False, 100)))
        paid = p["amount_paid"] + decimal.Decimal(str(amt))
        cur.execute("UPDATE payrolls SET amount_paid=%s, payment_status=%s, payroll_status=%s WHERE payroll_id=%s",
                    (paid, status_of(p["net_salary"], paid), "processed" if paid >= p["net_salary"] else p["payroll_status"], pid))
    return run(go)


# ------------------------------------------------------------------ settings, users, permissions
@bp.put(URL + "/settings")
@guard("Settings", None, 2, ADM)
def settings_update(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        vals = (text(body, "name"), text(body, "email", False), text(body, "phone", False, 30), text(body, "address", False, 500), text(body, "currency", False, 10) or "UGX")
        tax, nssf = num(body, "tax", 0, False), num(body, "nssf", 0, False)
        paye = text(body, "paye", False, 10) or "uganda"
        if tax > 100 or nssf > 100:
            raise Bad("Percentages must be between 0 and 100.")
        if paye not in ("uganda", "none"):
            raise Bad("PAYE mode must be uganda or none.")
        cur.execute("""INSERT INTO business_settings (business_id, business_name, business_email, business_phone, business_address, currency, tax_rate,
            tax_number, payment_details, receipt_footer, payroll_nssf_pct, payroll_paye) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (business_id) DO UPDATE SET business_name=EXCLUDED.business_name, business_email=EXCLUDED.business_email,
            business_phone=EXCLUDED.business_phone, business_address=EXCLUDED.business_address, currency=EXCLUDED.currency, tax_rate=EXCLUDED.tax_rate,
            tax_number=EXCLUDED.tax_number, payment_details=EXCLUDED.payment_details, receipt_footer=EXCLUDED.receipt_footer,
            payroll_nssf_pct=EXCLUDED.payroll_nssf_pct, payroll_paye=EXCLUDED.payroll_paye, updated_at=CURRENT_TIMESTAMP""",
                    (b, *vals, tax, text(body, "tin", False, 50), text(body, "pay", False, 500), text(body, "foot", False, 300), nssf, paye))
        cur.execute("UPDATE businesses SET business_name=%s, business_email=%s, business_phone=%s, business_address=%s, currency=%s WHERE business_id=%s", (*vals, b))
        if "logo" in body:
            logo = str(body.get("logo") or "")
            if logo and (not logo.startswith("data:image/") or len(logo) > 400000):
                raise Bad("Logo must be a small image (under about 300 KB).")
            cur.execute("UPDATE business_settings SET logo_url=%s WHERE business_id=%s", (logo or None, b))
    return run(go)


@bp.post(URL + "/users")
@guard("Settings", None, 2, ADM)
def user_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        within_limit(cur, "users")
        email, role = text(body, "email").lower(), text(body, "role", True, 30)
        if role not in ("admin", "hr", "manager", "staff"):
            raise Bad("Role must be admin, hr, manager or staff.")
        temp, user = None, one(cur, "SELECT user_id, full_name FROM app_users WHERE LOWER(email)=%s", (email,))
        created_new_user = user is None
        if not user:
            temp = secrets.token_urlsafe(9)
            user = one(cur, "INSERT INTO app_users (full_name, email, password_hash, account_status, must_change_password) VALUES (%s,%s,%s,'active',TRUE) RETURNING user_id, full_name",
                       (text(body, "name"), email, generate_password_hash(temp)))
        if one(cur, "SELECT 1 FROM business_users WHERE business_id=%s AND user_id=%s", (b, user["user_id"])):
            raise Bad("This person already belongs to the business.")
        cur.execute("INSERT INTO business_users (business_id, user_id, role, membership_status) VALUES (%s,%s,%s,'active')", (b, user["user_id"], role))
        result = {"temporary_password": temp, "user_id": user["user_id"], "new_user": created_new_user}
        method = body.get("credential_method", "temporary")
        if method == "setup_link":
            result.update(create_password_setup_link(cur, user["user_id"], email, user["full_name"], True))
        elif temp and body.get("email_temporary_password"):
            result["temporary_password_email_sent"], result["email_error"] = email_temporary_password(cur, email, user["full_name"], temp)
        return result
    return run(go)



@bp.post(URL + "/users/<int:uid>/setup-link")
@guard("Settings", None, 2, ADM)
def user_setup_link(business_id, uid):
    def go(cur):
        m = member(cur, uid, True)
        row = one(cur, "SELECT full_name,email FROM app_users WHERE user_id=%s", (uid,))
        if not row:
            raise Bad("User not found.", 404)
        return create_password_setup_link(cur, uid, row["email"], row["full_name"], bool((request.get_json(silent=True) or {}).get("send_email", True)))
    return run(go)

def member(cur, uid, lock=False):
    m = one(cur, "SELECT role, membership_status FROM business_users WHERE business_id=%s AND user_id=%s" + (" FOR UPDATE" if lock else ""), (g.current_business_id, uid))
    if not m:
        raise Bad("User not found.", 404)
    return m


@bp.put(URL + "/users/<int:uid>")
@guard("Settings", None, 2, ADM)
def user_role(business_id, uid):
    role = (request.get_json(silent=True) or {}).get("role")

    def go(cur):
        m = member(cur, uid, True)
        if m["role"] == "owner" or uid == g.current_user_id:
            raise Bad("You cannot change the owner's or your own role.")
        if role not in ("admin", "hr", "manager", "staff"):
            raise Bad("Role must be admin, hr, manager or staff.")
        cur.execute("UPDATE business_users SET role=%s WHERE business_id=%s AND user_id=%s", (role, g.current_business_id, uid))
    return run(go)


@bp.post(URL + "/users/<int:uid>/toggle")
@guard("Settings", None, 2, ADM)
def user_toggle(business_id, uid):
    def go(cur):
        m = member(cur, uid, True)
        if m["role"] == "owner" or uid == g.current_user_id:
            raise Bad("You cannot suspend the owner or yourself.")
        cur.execute("UPDATE business_users SET membership_status=%s WHERE business_id=%s AND user_id=%s",
                    ("suspended" if m["membership_status"] == "active" else "active", g.current_business_id, uid))
    return run(go)


@bp.post(URL + "/users/<int:uid>/reset")
@guard("Settings", None, 2, ADM)
def user_reset(business_id, uid):
    def go(cur):
        m = member(cur, uid, True)
        if uid == g.current_user_id:
            raise Bad("Use Change password for your own account.")
        if m["role"] == "owner" and g.current_role != "super_admin":
            raise Bad("Only the platform administrator can reset the owner's password.", 403)
        temp = secrets.token_urlsafe(9)
        row = one(cur, "SELECT email,full_name FROM app_users WHERE user_id=%s", (uid,))
        cur.execute("UPDATE app_users SET password_hash=%s, must_change_password=TRUE WHERE user_id=%s", (generate_password_hash(temp), uid))
        cur.execute("UPDATE password_reset_requests SET resolved_at=CURRENT_TIMESTAMP WHERE user_id=%s AND resolved_at IS NULL", (uid,))
        result = {"temporary_password": temp}
        if (request.get_json(silent=True) or {}).get("email_temporary_password"):
            result["temporary_password_email_sent"], result["email_error"] = email_temporary_password(cur, row["email"], row["full_name"], temp)
        return result
    return run(go)


@bp.put(URL + "/permissions")
@guard("Settings", "roles", 2, ADM)
def permission_set(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        role, module, level = text(body, "role"), text(body, "module"), as_int(body.get("level"), "level")
        if role not in EDITABLE_ROLES or module not in MODULES or module == "Settings" or level not in (0, 1, 2):
            raise Bad("That permission cannot be changed.")
        cur.execute("""INSERT INTO role_permissions (business_id, role, module, level) VALUES (%s,%s,%s,%s)
            ON CONFLICT (business_id, role, module) DO UPDATE SET level = EXCLUDED.level""", (g.current_business_id, role, module, level))
    return run(go)


# ------------------------------------------------------------------ account passwords
@bp.post("/api/auth/change-password")
def change_password():
    header = request.headers.get("Authorization", "")
    body = request.get_json(silent=True) or {}
    try:
        uid = get_serializer().loads(header[7:].strip(), max_age=TOKEN_MAX_AGE).get("user_id")
    except (BadSignature, SignatureExpired, TypeError, AttributeError):
        return jsonify({"error": "Please log in again."}), 401
    new = str(body.get("new") or "")
    if len(new) < 8:
        return jsonify({"error": "New password must be at least 8 characters."}), 400

    def go(cur):
        row = one(cur, "SELECT password_hash FROM app_users WHERE user_id=%s", (uid,))
        if not row or not check_password_hash(row["password_hash"], str(body.get("old") or "")):
            raise Bad("Current password is incorrect.", 403)
        cur.execute("UPDATE app_users SET password_hash=%s, must_change_password=FALSE WHERE user_id=%s", (generate_password_hash(new), uid))
    return run(go)


@bp.post("/api/auth/forgot-password")
@limiter.limit("5 per hour")
def forgot_password():
    email = str((request.get_json(silent=True) or {}).get("email") or "").strip().lower()

    def go(cur):
        # Always return the same public message to avoid account enumeration.
        if email and len(email) <= 150:
            u = one(cur, "SELECT user_id,full_name,email FROM app_users WHERE LOWER(email)=%s AND account_status='active'", (email,))
            if u:
                result = create_password_setup_link(cur, u["user_id"], u["email"], u["full_name"], True)
                cur.execute("UPDATE password_reset_requests SET resolved_at=CURRENT_TIMESTAMP WHERE user_id=%s AND resolved_at IS NULL", (u["user_id"],))
        return {"message": "If that email has an active BMY account, a password setup link will be sent shortly."}
    return run(go)


# ------------------------------------------------------------------ platform console (super admin only)
def platform_admin(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        try:
            uid = get_serializer().loads(header[7:].strip(), max_age=TOKEN_MAX_AGE).get("user_id")
        except (BadSignature, SignatureExpired, TypeError, AttributeError):
            return jsonify({"error": "Please log in again."}), 401
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""SELECT 1 FROM platform_admins pa JOIN app_users u ON u.user_id = pa.user_id
                    WHERE pa.user_id = %s AND u.account_status = 'active'""", (uid,))
                if not cur.fetchone():
                    return jsonify({"error": "Platform administrator access required."}), 403
        g.platform_user_id = uid
        return view(*args, **kwargs)
    return wrapped


@bp.get("/api/platform/overview")
@platform_admin
def platform_overview():
    def go(cur):
        biz = many(cur, """SELECT b.business_id AS id, b.business_name AS name, COALESCE(b.business_type,'') AS type,
            COALESCE(b.business_email,'') AS email, COALESCE(b.business_phone,'') AS phone, COALESCE(b.business_address,'') AS address,
            COALESCE(b.subscription_status,'free') AS plan, b.is_active AS active, b.created_at AS date,
            (SELECT COUNT(*) FROM business_users x WHERE x.business_id = b.business_id AND x.membership_status = 'active') AS users,
            (SELECT COALESCE(SUM(total_amount),0) FROM sales s WHERE s.business_id = b.business_id AND NOT s.is_voided) AS sales,
            o.full_name AS owner, o.email AS owner_email
            FROM businesses b LEFT JOIN LATERAL (SELECT u.full_name, u.email FROM business_users bu JOIN app_users u ON u.user_id = bu.user_id
                WHERE bu.business_id = b.business_id AND bu.role = 'owner' ORDER BY bu.membership_id LIMIT 1) o ON TRUE
            ORDER BY b.business_id""")
        reqs = many(cur, """SELECT r.request_id AS id, r.user_id AS uid, r.email, u.full_name AS name, r.created_at AS date
            FROM password_reset_requests r JOIN app_users u ON u.user_id = r.user_id WHERE r.resolved_at IS NULL ORDER BY r.request_id DESC LIMIT 100""")
        return {"businesses": biz, "requests": reqs, "users": one(cur, "SELECT COUNT(*) AS n FROM app_users")["n"]}
    return run(go)


@bp.get("/api/platform/businesses/<int:bid>/customization")
@platform_admin
def platform_get_business_customization(bid):
    def go(cur):
        if not one(cur, "SELECT business_id FROM businesses WHERE business_id=%s", (bid,)):
            raise Bad("Business not found.", 404)
        row = one(cur, "SELECT settings FROM platform_business_customizations WHERE business_id=%s", (bid,))
        settings = row["settings"] if row else {}
        return {"business_id": bid, "settings": settings or {}}
    return run(go)


@bp.put("/api/platform/businesses/<int:bid>/customization")
@platform_admin
def platform_save_business_customization(bid):
    body = request.get_json(silent=True) or {}
    settings = body.get("settings")
    if not isinstance(settings, dict):
        return jsonify({"error": "Customization settings are invalid."}), 400
    allowed = {
        "mode": ("standard", "local_sales"),
        "products_enabled": (True, False),
        "sales_enabled": (True, False),
        "local_storage": (True, False),
        "receipt_serial_numbers": (True, False),
        "receipt_number_red": (True, False),
        "profile_admin_only": (True, False),
        "profile_name": None, "profile_phone": None, "profile_email": None,
        "profile_address": None, "profile_logo": None, "profile_currency": None,
        "profile_footer": None,
    }
    clean_settings = {}
    for key, choices in allowed.items():
        value = settings.get(key, "standard" if key == "mode" else ("" if choices is None else False))
        if choices is not None and value not in choices:
            raise Bad("Invalid customization value for " + key + ".")
        if choices is None:
            value = str(value or "").strip()
            if len(value) > (180000 if key == "profile_logo" else 500):
                raise Bad("Customization field is too long: " + key + ".")
        clean_settings[key] = value
    def go(cur):
        if not one(cur, "SELECT business_id FROM businesses WHERE business_id=%s", (bid,)):
            raise Bad("Business not found.", 404)
        cur.execute("""INSERT INTO platform_business_customizations (business_id, settings, updated_at)
            VALUES (%s,%s::jsonb,CURRENT_TIMESTAMP)
            ON CONFLICT (business_id) DO UPDATE SET settings=EXCLUDED.settings, updated_at=CURRENT_TIMESTAMP""",
            (bid, json.dumps(clean_settings)))
        return {"status": "ok", "business_id": bid, "settings": clean_settings}
    return run(go)


@bp.get(URL + "/local-mode")
@guard(None, None, need=1)
def business_local_mode(business_id):
    def go(cur):
        row = one(cur, "SELECT settings FROM platform_business_customizations WHERE business_id=%s", (g.current_business_id,))
        settings = row["settings"] if row else {}
        return {"settings": settings or {}}
    return run(go)


@bp.post("/api/platform/businesses")
@platform_admin
def platform_create_business():
    body = request.get_json(silent=True) or {}

    def go(cur):
        name, plan = text(body, "name"), text(body, "plan", False, 30) or "free"
        email, owner = text(body, "owner_email").lower(), text(body, "owner_name")
        if plan not in PLANS:
            raise Bad("Plan must be free, basic or premium.")
        currency = text(body, "currency", False, 10) or "UGX"
        vals = (name, text(body, "type", False, 100), text(body, "email", False), text(body, "phone", False, 30), text(body, "address", False, 500), currency)
        bid = one(cur, """INSERT INTO businesses (business_name, business_type, business_email, business_phone, business_address, currency, subscription_status)
            VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING business_id""", (*vals, plan))["business_id"]
        cur.execute("""INSERT INTO business_settings (business_id, business_name, business_email, business_phone, business_address, currency)
            VALUES (%s,%s,%s,%s,%s,%s)""", (bid, name, vals[2], vals[3], vals[4], currency))
        temp, user = None, one(cur, "SELECT user_id FROM app_users WHERE LOWER(email)=%s", (email,))
        if not user:
            temp = secrets.token_urlsafe(9)
            user = one(cur, "INSERT INTO app_users (full_name, email, password_hash, account_status, must_change_password) VALUES (%s,%s,%s,'active',TRUE) RETURNING user_id",
                       (owner, email, generate_password_hash(temp)))
        cur.execute("INSERT INTO business_users (business_id, user_id, role, membership_status) VALUES (%s,%s,'owner','active')", (bid, user["user_id"]))
        return {"business_id": bid, "temporary_password": temp}
    return run(go)


@bp.put("/api/platform/businesses/<int:bid>")
@platform_admin
def platform_edit_business(bid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        vals = (text(body, "name"), text(body, "type", False, 100), text(body, "email", False), text(body, "phone", False, 30), text(body, "address", False, 500))
        cur.execute("UPDATE businesses SET business_name=%s, business_type=%s, business_email=%s, business_phone=%s, business_address=%s WHERE business_id=%s", (*vals, bid))
        if not cur.rowcount:
            raise Bad("Business not found.", 404)
        cur.execute("""UPDATE business_settings SET business_name=%s, business_email=%s, business_phone=%s, business_address=%s, updated_at=CURRENT_TIMESTAMP
            WHERE business_id=%s""", (vals[0], vals[2], vals[3], vals[4], bid))
    return run(go)


@bp.post("/api/platform/businesses/<int:bid>/status")
@platform_admin
def platform_set_status(bid):
    active = bool((request.get_json(silent=True) or {}).get("active"))

    def go(cur):
        cur.execute("UPDATE businesses SET is_active=%s WHERE business_id=%s", (active, bid))
        if not cur.rowcount:
            raise Bad("Business not found.", 404)
    return run(go)


@bp.post("/api/platform/businesses/<int:bid>/plan")
@platform_admin
def platform_set_plan(bid):
    plan = (request.get_json(silent=True) or {}).get("plan")

    def go(cur):
        if plan not in PLANS:
            raise Bad("Plan must be free, basic or premium.")
        cur.execute("UPDATE businesses SET subscription_status=%s WHERE business_id=%s", (plan, bid))
        if not cur.rowcount:
            raise Bad("Business not found.", 404)
    return run(go)


@bp.put("/api/platform/businesses/<int:bid>/owner")
@platform_admin
def platform_edit_owner(bid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        owner = one(cur, "SELECT u.user_id,u.email FROM business_users bu JOIN app_users u ON u.user_id=bu.user_id WHERE bu.business_id=%s AND bu.role='owner' AND bu.membership_status='active' ORDER BY bu.membership_id LIMIT 1 FOR UPDATE OF u", (bid,))
        if not owner:
            raise Bad("This business has no active owner. Use Transfer owner to assign one.", 404)
        name = text(body, "name")
        email = text(body, "email").lower()
        if "@" not in email or len(email) > 254:
            raise Bad("Enter a valid owner email address.")
        duplicate = one(cur, "SELECT user_id FROM app_users WHERE LOWER(email)=%s AND user_id<>%s", (email, owner["user_id"]))
        if duplicate:
            raise Bad("That email is already attached to another BMY account. Use Transfer owner if that account should become the owner.", 409)
        cur.execute("UPDATE app_users SET full_name=%s,email=%s WHERE user_id=%s", (name, email, owner["user_id"]))
        return {"message": "Owner details updated.", "user_id": owner["user_id"]}
    return run(go)


@bp.post("/api/platform/businesses/<int:bid>/transfer-owner")
@platform_admin
def platform_transfer_owner(bid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        business = one(cur, "SELECT business_id FROM businesses WHERE business_id=%s FOR UPDATE", (bid,))
        if not business:
            raise Bad("Business not found.", 404)
        name = text(body, "name")
        email = text(body, "email").lower()
        if "@" not in email or len(email) > 254:
            raise Bad("Enter a valid new owner's email address.")
        current = one(cur, "SELECT user_id FROM business_users WHERE business_id=%s AND role='owner' AND membership_status='active' ORDER BY membership_id LIMIT 1 FOR UPDATE", (bid,))
        new_user = one(cur, "SELECT user_id,full_name,email FROM app_users WHERE LOWER(email)=%s FOR UPDATE", (email,))
        created = False
        temp = None
        if not new_user:
            temp = secrets.token_urlsafe(12)
            new_user = one(cur, "INSERT INTO app_users (full_name,email,password_hash,account_status,must_change_password) VALUES (%s,%s,%s,'active',TRUE) RETURNING user_id,full_name,email", (name,email,generate_password_hash(temp)))
            created = True
        else:
            cur.execute("UPDATE app_users SET full_name=%s WHERE user_id=%s", (name,new_user["user_id"]))
        if current and current["user_id"] != new_user["user_id"]:
            cur.execute("UPDATE business_users SET role='admin' WHERE business_id=%s AND user_id=%s AND role='owner'", (bid,current["user_id"]))
        membership = one(cur, "SELECT membership_id FROM business_users WHERE business_id=%s AND user_id=%s FOR UPDATE", (bid,new_user["user_id"]))
        if membership:
            cur.execute("UPDATE business_users SET role='owner',membership_status='active' WHERE membership_id=%s", (membership["membership_id"],))
        else:
            cur.execute("INSERT INTO business_users (business_id,user_id,role,membership_status) VALUES (%s,%s,'owner','active')", (bid,new_user["user_id"]))
        setup = create_password_setup_link(cur,new_user["user_id"],email,name,True) if created else {"email_sent":False,"setup_url":None}
        return {"message":"Business ownership transferred.","new_owner_user_id":new_user["user_id"],"created_account":created,"temporary_password":temp,**setup}
    return run(go)


@bp.post("/api/platform/businesses/<int:bid>/reset-owner")
@platform_admin
def platform_reset_owner(bid):
    def go(cur):
        o = one(cur, "SELECT bu.user_id FROM business_users bu WHERE bu.business_id=%s AND bu.role='owner' ORDER BY bu.membership_id LIMIT 1", (bid,))
        if not o:
            raise Bad("This business has no owner.", 404)
        return reset_user_password(cur, o["user_id"])
    return run(go)


def reset_user_password(cur, uid):
    if uid == g.platform_user_id:
        raise Bad("Use Change password for your own account.")
    temp = secrets.token_urlsafe(9)
    row = one(cur, "SELECT email,full_name FROM app_users WHERE user_id=%s", (uid,))
    cur.execute("UPDATE app_users SET password_hash=%s, must_change_password=TRUE WHERE user_id=%s", (generate_password_hash(temp), uid))
    cur.execute("UPDATE password_reset_requests SET resolved_at=CURRENT_TIMESTAMP WHERE user_id=%s AND resolved_at IS NULL", (uid,))
    result = {"temporary_password": temp}
    if (request.get_json(silent=True) or {}).get("email_temporary_password"):
        result["temporary_password_email_sent"], result["email_error"] = email_temporary_password(cur, row["email"], row["full_name"], temp)
    return result


@bp.post("/api/platform/users/<int:uid>/reset")
@platform_admin
def platform_reset_user(uid):
    def go(cur):
        if not one(cur, "SELECT 1 FROM app_users WHERE user_id=%s", (uid,)):
            raise Bad("User not found.", 404)
        return reset_user_password(cur, uid)
    return run(go)


@bp.post("/api/platform/requests/<int:rid>/dismiss")
@platform_admin
def platform_dismiss_request(rid):
    return run(lambda cur: cur.execute("UPDATE password_reset_requests SET resolved_at=CURRENT_TIMESTAMP WHERE request_id=%s", (rid,)))


def ensure_schema():
    """Apply migration.sql at startup (it is idempotent), so deploy order never matters."""
    import os
    path = os.path.join(os.path.dirname(__file__), "migration.sql")
    with open(path, encoding="utf-8") as f:
        sql = f.read()
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)

# ------------------------------------------------------------------ GPC management (platform console only)
def gpc_unpack(raw):
    if isinstance(raw, dict) and "gpc_db_v2" in raw:
        db = raw.get("gpc_db_v2") or {}
        return {"owner": db.get("owner"), "owner_user": db.get("owner_user"), "owner_email": db.get("owner_email"), "owner_name": db.get("owner_name"), "agents": db.get("agents", []), "stock": db.get("stock", []),
                "pays": db.get("pays", []), "receipts": raw.get("gpc_receipts_v1", []), "next_no": raw.get("gpc_next_v1", 1)}
    return raw or {"owner": None, "agents": [], "stock": [], "pays": [], "receipts": [], "next_no": 1}


def gpc_pack(state):
    return {"gpc_db_v2": {"owner": state.get("owner"), "owner_user": state.get("owner_user"), "owner_email": state.get("owner_email"), "owner_name": state.get("owner_name"), "agents": state.get("agents", []), "stock": state.get("stock", []), "pays": state.get("pays", [])},
            "gpc_receipts_v1": state.get("receipts", []), "gpc_next_v1": state.get("next_no", 1)}

@bp.get("/api/platform/gpc")
@platform_admin
def platform_gpc_overview():
    def go(cur):
        row = one(cur, "SELECT enabled, state, updated_at FROM gpc_system WHERE system_id=1")
        if not row:
            return {"enabled": True, "initialized": False, "agents": 0, "active_agents": 0, "stock": 0, "receipts": 0, "sales_total": 0, "updated_at": None}
        state = gpc_unpack(row["state"])
        receipts = state.get("receipts", [])
        stock = state.get("stock", [])
        agents = state.get("agents", [])
        return {
            "enabled": bool(row["enabled"]), "initialized": bool(state.get("owner")),
            "admin_user": state.get("owner_user") or "", "admin_email": state.get("owner_email") or "", "admin_name": state.get("owner_name") or "", "admin_name": state.get("owner_name") or "",
            "agents": len(agents), "active_agents": sum(1 for a in agents if a.get("on")),
            "stock": len(stock), "available_stock": sum(1 for x in stock if not x.get("sold")),
            "receipts": len(receipts),
            "sales_total": sum(sum(float(i.get("price") or 0) for i in r.get("items", [])) for r in receipts),
            "updated_at": row["updated_at"].isoformat() if row.get("updated_at") else None
        }
    return run(go)


@bp.get("/api/platform/gpc/data")
@platform_admin
def platform_gpc_data():
    def go(cur):
        row = one(cur, "SELECT enabled, state FROM gpc_system WHERE system_id=1")
        state = gpc_unpack((row or {}).get("state"))
        agents = [{k: v for k, v in a.items() if k != "pw"} for a in state.get("agents", [])]
        return {"enabled": bool(row["enabled"]) if row else True, "agents": agents,
                "stock": state.get("stock", []), "pays": state.get("pays", []),
                "receipts": state.get("receipts", []), "initialized": bool(state.get("owner"))}
    return run(go)


@bp.post("/api/platform/gpc/status")
@platform_admin
def platform_gpc_status():
    body = request.get_json(silent=True) or {}
    if not isinstance(body.get("enabled"), bool):
        raise Bad("GPC status must be enabled or disabled.")
    return run(lambda cur: (cur.execute("UPDATE gpc_system SET enabled=%s, updated_at=CURRENT_TIMESTAMP WHERE system_id=1", (body["enabled"],)), {"status": "ok", "enabled": body["enabled"]})[1])


@bp.post("/api/platform/gpc/reset-owner")
@platform_admin
def platform_gpc_reset_owner():
    body = request.get_json(silent=True) or {}
    password = body.get("password")
    if not isinstance(password, str) or len(password) < 8:
        raise Bad("Admin password must contain at least 8 characters.")
    digest = generate_password_hash(password)
    def go(cur):
        row = one(cur, "SELECT state FROM gpc_system WHERE system_id=1 FOR UPDATE")
        if not row:
            raise Bad("GPC has not been initialized.", 404)
        state = gpc_unpack(row["state"])
        state["owner"] = digest
        cur.execute("UPDATE gpc_system SET state=%s::jsonb, version=version+1, updated_at=CURRENT_TIMESTAMP WHERE system_id=1", (json.dumps(gpc_pack(state)),))
        return {"status": "ok", "message": "GPC admin password reset."}
    return run(go)


@bp.post("/api/platform/gpc/admin")
@platform_admin
def platform_gpc_update_admin():
    body = request.get_json(silent=True) or {}
    username = str(body.get("username") or body.get("email") or "").strip().lower()
    email = str(body.get("email") or "").strip().lower()
    name = str(body.get("name") or body.get("full_name") or "").strip()
    if not name:
        raise Bad("Enter the admin full name.")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise Bad("Enter a valid admin email address.")
    def go(cur):
        row = one(cur, "SELECT state FROM gpc_system WHERE system_id=1 FOR UPDATE")
        if not row:
            raise Bad("GPC has not been initialized.", 404)
        state = gpc_unpack(row["state"])
        if any(str(a.get("email") or a.get("user") or "").strip().lower() == email for a in state.get("agents", [])):
            raise Bad("An agent already uses that email address.", 409)
        state["owner_user"] = email
        state["owner_email"] = email
        state["owner_name"] = name
        cur.execute("UPDATE gpc_system SET state=%s::jsonb, version=version+1, updated_at=CURRENT_TIMESTAMP WHERE system_id=1", (json.dumps(gpc_pack(state)),))
        return {"status": "ok", "message": "GPC admin name and email updated.", "admin_user": email, "admin_email": email, "admin_name": name}
    return run(go)


@bp.post("/api/platform/gpc/agents/<int:agent_id>/reset")
@platform_admin
def platform_gpc_reset_agent(agent_id):
    body = request.get_json(silent=True) or {}
    password = body.get("password")
    if not isinstance(password, str) or len(password) < 8:
        raise Bad("Agent password must contain at least 8 characters.")
    def go(cur):
        row = one(cur, "SELECT state FROM gpc_system WHERE system_id=1 FOR UPDATE")
        if not row:
            raise Bad("GPC has not been initialized.", 404)
        state = gpc_unpack(row["state"])
        agent = next((a for a in state.get("agents", []) if int(a.get("id", -1)) == agent_id), None)
        if not agent:
            raise Bad("GPC agent not found.", 404)
        agent["pw"] = generate_password_hash(password)
        cur.execute("UPDATE gpc_system SET state=%s::jsonb, version=version+1, updated_at=CURRENT_TIMESTAMP WHERE system_id=1", (json.dumps(gpc_pack(state)),))
        return {"status": "ok", "message": "Agent password reset."}
    return run(go)


@bp.post("/api/platform/gpc/agents/<int:agent_id>/status")
@platform_admin
def platform_gpc_agent_status(agent_id):
    body = request.get_json(silent=True) or {}
    if not isinstance(body.get("enabled"), bool):
        raise Bad("Agent status is invalid.")
    def go(cur):
        row = one(cur, "SELECT state FROM gpc_system WHERE system_id=1 FOR UPDATE")
        if not row:
            raise Bad("GPC has not been initialized.", 404)
        state = gpc_unpack(row["state"])
        agent = next((a for a in state.get("agents", []) if int(a.get("id", -1)) == agent_id), None)
        if not agent:
            raise Bad("GPC agent not found.", 404)
        agent["on"] = body["enabled"]
        cur.execute("UPDATE gpc_system SET state=%s::jsonb, version=version+1, updated_at=CURRENT_TIMESTAMP WHERE system_id=1", (json.dumps(gpc_pack(state)),))
        return {"status": "ok", "enabled": body["enabled"]}
    return run(go)



@bp.delete("/api/platform/gpc/agents/<int:agent_id>")
@platform_admin
def platform_gpc_delete_agent(agent_id):
    def go(cur):
        row = one(cur, "SELECT state FROM gpc_system WHERE system_id=1 FOR UPDATE")
        if not row:
            raise Bad("GPC has not been initialized.", 404)
        state = gpc_unpack(row["state"])
        agent = next((a for a in state.get("agents", []) if int(a.get("id", -1)) == agent_id), None)
        if not agent:
            raise Bad("GPC agent not found.", 404)
        # Keep historical receipts and payments for audit. Return unsold allocated stock to shop.
        state["agents"] = [a for a in state.get("agents", []) if int(a.get("id", -1)) != agent_id]
        for stock in state.get("stock", []):
            if str(stock.get("ag")) == str(agent_id) and not stock.get("sold"):
                stock["ag"] = None
        cur.execute("UPDATE gpc_system SET state=%s::jsonb, version=version+1, updated_at=CURRENT_TIMESTAMP WHERE system_id=1", (json.dumps(gpc_pack(state)),))
        return {"status": "deleted", "agent_id": agent_id}
    return run(go)


@bp.delete("/api/platform/gpc/receipts/<path:receipt_id>")
@platform_admin
def platform_gpc_delete_receipt(receipt_id):
    def go(cur):
        row = one(cur, "SELECT state FROM gpc_system WHERE system_id=1 FOR UPDATE")
        if not row:
            raise Bad("GPC has not been initialized.", 404)
        state = gpc_unpack(row["state"])
        receipt = next((r for r in state.get("receipts", []) if str(r.get("id")) == str(receipt_id)), None)
        if not receipt:
            raise Bad("Receipt not found.", 404)
        for item in receipt.get("items", []):
            stock = next((x for x in state.get("stock", []) if str(x.get("id")) == str(item.get("sid"))), None)
            if stock:
                stock["sold"] = False
        state["receipts"] = [r for r in state.get("receipts", []) if str(r.get("id")) != str(receipt_id)]
        cur.execute("UPDATE gpc_system SET state=%s::jsonb, version=version+1, updated_at=CURRENT_TIMESTAMP WHERE system_id=1", (json.dumps(gpc_pack(state)),))
        return {"status": "ok", "message": "Receipt deleted and stock restored."}
    return run(go)
