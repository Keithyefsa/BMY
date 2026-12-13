"""BMY business modules API: inventory, purchases, sales, quotes, finance, HR, payroll, settings.
Every endpoint uses the existing require_business_access() check, so membership and roles
are enforced on the server. Money and stock changes run in one database transaction."""
import datetime
import decimal
import secrets

from flask import Blueprint, g, jsonify, request
from psycopg.rows import dict_row
from werkzeug.security import check_password_hash, generate_password_hash
from itsdangerous import BadSignature, SignatureExpired

from auth import TOKEN_MAX_AGE, get_serializer
from database import get_db_connection
from permissions import require_business_access

bp = Blueprint("modules", __name__)

M = ["owner", "admin", "manager"]
MS = M + ["staff"]
HRR = ["owner", "admin", "hr"]
HRM = HRR + ["manager"]
ADM = ["owner", "admin"]
URL = "/api/business/<int:business_id>"


class Bad(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.msg, self.code = msg, code


def clean(v):
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, (datetime.datetime, datetime.date)):
        return v.isoformat()[:10]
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


def run(fn):
    """Run fn(cur) in one transaction and return its JSON result."""
    try:
        with get_db_connection() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                result = fn(cur)
        return jsonify(clean(result) if result is not None else {"status": "ok"})
    except Bad as e:
        return jsonify({"error": e.msg}), e.code
    except Exception:
        from flask import current_app
        current_app.logger.exception("BMY module request failed")
        return jsonify({"error": "The request could not be completed."}), 500


def one(cur, sql, p=()):
    cur.execute(sql, p)
    return cur.fetchone()


def many(cur, sql, p=()):
    cur.execute(sql, p)
    return cur.fetchall()


def status_of(total, paid):
    return "paid" if paid >= total else ("partial" if paid > 0 else "pending")


# ---------------------------------------------------------------- read everything
@bp.get(URL + "/data")
@require_business_access()
def data(business_id):
    b, role = g.current_business_id, g.current_role
    full = role in ADM or role == "super_admin"
    can_m = full or role == "manager"
    can_hr = full or role == "hr"

    def load(cur):
        d = {"role": role}
        d["biz"] = one(cur, """SELECT COALESCE(s.business_name, b.business_name) AS name,
            COALESCE(s.business_email, b.business_email) AS email, COALESCE(s.business_phone, b.business_phone) AS phone,
            COALESCE(s.business_address, b.business_address) AS address, COALESCE(s.currency, b.currency, 'UGX') AS currency,
            COALESCE(s.tax_rate, 0) AS tax FROM businesses b LEFT JOIN business_settings s ON s.business_id = b.business_id
            WHERE b.business_id = %s""", (b,))
        d["prod"] = many(cur, """SELECT product_id AS id, product_name AS name, COALESCE(sku,'') AS sku, purchase_price AS cost,
            selling_price AS price, quantity_in_stock AS qty, reorder_level AS re FROM products WHERE business_id = %s ORDER BY product_name""", (b,))
        d["cus"] = many(cur, "SELECT customer_id AS id, full_name AS name, COALESCE(phone,'') AS phone FROM customers WHERE business_id = %s ORDER BY full_name", (b,))
        sales = many(cur, """SELECT s.sale_id AS id, s.customer_id AS cus, s.sale_date AS date, COALESCE(s.payment_method,'cash') AS method,
            s.is_voided AS void, GREATEST(COALESCE((SELECT SUM(amount) FROM sale_payments p WHERE p.sale_id = s.sale_id),0),
            CASE WHEN s.payment_status = 'paid' THEN s.total_amount ELSE 0 END) AS paid
            FROM sales s WHERE s.business_id = %s ORDER BY s.sale_id""", (b,))
        items = many(cur, """SELECT sale_id, product_id AS p, quantity AS q, unit_price AS price, COALESCE(unit_cost,0) AS cost
            FROM sale_items WHERE business_id = %s""", (b,))
        by = {}
        for i in items:
            by.setdefault(i.pop("sale_id"), []).append(i)
        for s in sales:
            s["items"] = by.get(s["id"], [])
        d["sales"] = sales
        quotes = many(cur, "SELECT quote_id AS id, customer_id AS cus, quote_date AS date, valid_days AS days, status FROM quotes WHERE business_id = %s ORDER BY quote_id", (b,))
        qi = many(cur, "SELECT quote_id, product_id AS p, quantity AS q, unit_price AS price, COALESCE(unit_cost,0) AS cost FROM quote_items WHERE business_id = %s", (b,))
        by = {}
        for i in qi:
            by.setdefault(i.pop("quote_id"), []).append(i)
        for q in quotes:
            q["items"] = by.get(q["id"], [])
        d["quo"] = quotes
        for k in ("sup", "pur", "spay", "exp", "adj", "emp", "att", "leave", "pay", "ppay", "users"):
            d[k] = []
        if can_m:
            d["sup"] = many(cur, "SELECT supplier_id AS id, supplier_name AS name, COALESCE(contact_person,'') AS contact, COALESCE(phone,'') AS phone FROM suppliers WHERE business_id = %s ORDER BY supplier_name", (b,))
            pur = many(cur, """SELECT purchase_id AS id, supplier_id AS sup, purchase_date AS date, purchase_status AS status,
                amount_paid AS paid FROM purchases WHERE business_id = %s ORDER BY purchase_id""", (b,))
            pi = many(cur, "SELECT purchase_id, product_id AS p, quantity AS q, unit_cost AS cost FROM purchase_items WHERE business_id = %s", (b,))
            by = {}
            for i in pi:
                by.setdefault(i.pop("purchase_id"), []).append(i)
            for p in pur:
                p["items"] = by.get(p["id"], [])
            d["pur"] = pur
            d["spay"] = many(cur, "SELECT purchase_id AS pur, amount AS amt, payment_date AS date, payment_method AS method FROM supplier_payments WHERE business_id = %s ORDER BY supplier_payment_id", (b,))
            d["exp"] = many(cur, """SELECT expense_id AS id, expense_title AS title, COALESCE(category,'Other') AS cat, amount AS amt,
                expense_date AS date, COALESCE(payment_method,'cash') AS method FROM expenses WHERE business_id = %s ORDER BY expense_date, expense_id""", (b,))
            d["adj"] = many(cur, """SELECT product_id AS p, product_name AS pn, adjustment_type AS t, quantity_changed AS q, previous_quantity AS prev,
                new_quantity AS now, reason AS r, performed_by_name AS by, created_at AS date FROM stock_adjustments WHERE business_id = %s ORDER BY adjustment_id""", (b,))
        if can_m or can_hr:
            d["emp"] = many(cur, f"""SELECT employee_id AS id, full_name AS name, COALESCE(job_title,'') AS title,
                {'salary' if (full or can_hr) else '0 AS salary'}, COALESCE(employment_status,'active') AS status, COALESCE(phone,'') AS phone
                FROM employees WHERE business_id = %s ORDER BY full_name""", (b,))
            d["att"] = many(cur, "SELECT employee_id AS emp, attendance_date AS date, status AS st FROM attendance WHERE business_id = %s AND attendance_date >= CURRENT_DATE - 90", (b,))
            d["leave"] = many(cur, "SELECT leave_id AS id, employee_id AS emp, start_date AS \"from\", end_date AS \"to\", leave_type AS type, status FROM leave_requests WHERE business_id = %s ORDER BY leave_id", (b,))
        if full or can_hr:
            d["pay"] = many(cur, """SELECT payroll_id AS id, employee_id AS emp, TO_CHAR(pay_period_start,'YYYY-MM') AS month, basic_salary AS basic,
                allowances AS allow, deductions AS ded, amount_paid AS paid FROM payrolls WHERE business_id = %s ORDER BY payroll_id""", (b,))
            d["ppay"] = many(cur, "SELECT payroll_id AS pay, amount AS amt, payment_date AS date, payment_method AS method, COALESCE(reference_number,'') AS ref FROM payroll_payments WHERE business_id = %s ORDER BY payment_id", (b,))
        if full:
            d["users"] = many(cur, """SELECT u.user_id AS id, u.full_name AS name, u.email, bu.role, bu.membership_status AS status
                FROM business_users bu JOIN app_users u ON u.user_id = bu.user_id WHERE bu.business_id = %s ORDER BY u.full_name""", (b,))
        return d

    return run(load)


# ---------------------------------------------------------------- inventory
def product_values(body):
    sku = text(body, "sku", False, 50)
    return (text(body, "name"), sku, num(body, "cost", 0, False), num(body, "price", 0, False), int(num(body, "re", 0, False)))


@bp.post(URL + "/products")
@require_business_access(M)
def product_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        name, sku, cost, price, re = product_values(body)
        if price <= 0:
            raise Bad("Selling price is required.")
        qty = int(num(body, "qty", 0, False))
        if sku and one(cur, "SELECT 1 FROM products WHERE sku = %s", (sku,)):
            raise Bad("That SKU is already used.")
        cur.execute("""INSERT INTO products (business_id, product_name, sku, purchase_price, selling_price, quantity_in_stock, reorder_level)
            VALUES (%s,%s,%s,%s,%s,%s,%s)""", (g.current_business_id, name, sku, cost, price, qty, re))
    return run(go)


@bp.put(URL + "/products/<int:pid>")
@require_business_access(M)
def product_update(business_id, pid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        name, sku, cost, price, re = product_values(body)
        if price <= 0:
            raise Bad("Selling price is required.")
        if sku and one(cur, "SELECT 1 FROM products WHERE sku = %s AND NOT (business_id = %s AND product_id = %s)", (sku, g.current_business_id, pid)):
            raise Bad("That SKU is already used.")
        cur.execute("""UPDATE products SET product_name=%s, sku=%s, purchase_price=%s, selling_price=%s, reorder_level=%s
            WHERE business_id=%s AND product_id=%s""", (name, sku, cost, price, re, g.current_business_id, pid))
        if not cur.rowcount:
            raise Bad("Product not found.", 404)
    return run(go)


@bp.post(URL + "/adjustments")
@require_business_access(M)
def adjustment_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        kind, qty, reason = text(body, "t"), int(num(body, "q")), text(body, "r")
        if kind not in ("increase", "decrease"):
            raise Bad("Invalid adjustment type.")
        p = one(cur, "SELECT product_name, quantity_in_stock FROM products WHERE business_id=%s AND product_id=%s FOR UPDATE", (b, int(body.get("p") or 0)))
        if not p:
            raise Bad("Product not found.", 404)
        new = p["quantity_in_stock"] + (qty if kind == "increase" else -qty)
        if new < 0:
            raise Bad("Cannot reduce stock below zero.")
        cur.execute("UPDATE products SET quantity_in_stock=%s WHERE business_id=%s AND product_id=%s", (new, b, int(body["p"])))
        who = one(cur, "SELECT full_name FROM app_users WHERE user_id=%s", (g.current_user_id,))["full_name"]
        cur.execute("""INSERT INTO stock_adjustments (business_id, product_id, product_name, user_id, performed_by_name, adjustment_type,
            quantity_changed, previous_quantity, new_quantity, reason) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (b, int(body["p"]), p["product_name"], g.current_user_id, who, kind, qty, p["quantity_in_stock"], new, reason))
    return run(go)


# ---------------------------------------------------------------- people: suppliers, customers
@bp.post(URL + "/suppliers")
@require_business_access(M)
def supplier_create(business_id):
    body = request.get_json(silent=True) or {}
    return run(lambda cur: cur.execute("INSERT INTO suppliers (business_id, supplier_name, contact_person, phone) VALUES (%s,%s,%s,%s)",
                                       (g.current_business_id, text(body, "name"), text(body, "contact", False), text(body, "phone", False, 20))))


@bp.post(URL + "/customers")
@require_business_access(MS)
def customer_create(business_id):
    body = request.get_json(silent=True) or {}
    return run(lambda cur: cur.execute("INSERT INTO customers (business_id, full_name, phone) VALUES (%s,%s,%s)",
                                       (g.current_business_id, text(body, "name"), text(body, "phone", False, 20))))


# ---------------------------------------------------------------- purchases
@bp.post(URL + "/purchases")
@require_business_access(M)
def purchase_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        items = body.get("items") or []
        if not items:
            raise Bad("Add at least one item.")
        if not one(cur, "SELECT 1 FROM suppliers WHERE business_id=%s AND supplier_id=%s", (b, int(body.get("sup") or 0))):
            raise Bad("Supplier not found.")
        lines, total = [], 0
        for i in items:
            qty, cost = int(num(i, "q")), num(i, "cost", 0, False)
            prod = one(cur, "SELECT purchase_price FROM products WHERE business_id=%s AND product_id=%s", (b, int(i.get("p") or 0)))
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
@require_business_access(M)
def purchase_receive(business_id, pid):
    def go(cur):
        p = lock_purchase(cur, pid)
        if p["purchase_status"] != "pending":
            raise Bad("Only pending purchases can be received.")
        for i in many(cur, "SELECT product_id, quantity, unit_cost FROM purchase_items WHERE purchase_id=%s AND business_id=%s", (pid, p["business_id"])):
            cur.execute("""UPDATE products SET quantity_in_stock = quantity_in_stock + %s, purchase_price = %s
                WHERE business_id=%s AND product_id=%s""", (i["quantity"], i["unit_cost"], p["business_id"], i["product_id"]))
        cur.execute("UPDATE purchases SET purchase_status='received' WHERE purchase_id=%s", (pid,))
    return run(go)


@bp.post(URL + "/purchases/<int:pid>/cancel")
@require_business_access(M)
def purchase_cancel(business_id, pid):
    def go(cur):
        if lock_purchase(cur, pid)["purchase_status"] != "pending":
            raise Bad("Only pending purchases can be cancelled.")
        cur.execute("UPDATE purchases SET purchase_status='cancelled' WHERE purchase_id=%s", (pid,))
    return run(go)


@bp.post(URL + "/purchases/<int:pid>/pay")
@require_business_access(M)
def purchase_pay(business_id, pid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        p = lock_purchase(cur, pid)
        amt = num(body, "amt")
        if p["purchase_status"] == "cancelled":
            raise Bad("This purchase is cancelled.")
        due = p["total_amount"] - p["amount_paid"]
        if amt > due:
            raise Bad(f"Amount exceeds the balance of {due}.")
        cur.execute("INSERT INTO supplier_payments (purchase_id, business_id, amount, payment_method) VALUES (%s,%s,%s,%s)",
                    (pid, p["business_id"], amt, text(body, "method", False, 50) or "cash"))
        paid = p["amount_paid"] + decimal.Decimal(str(amt))
        cur.execute("UPDATE purchases SET amount_paid=%s, payment_status=%s WHERE purchase_id=%s", (paid, status_of(p["total_amount"], paid), pid))
    return run(go)


# ---------------------------------------------------------------- sales and quotes
def make_sale(cur, customer, items, method):
    b = g.current_business_id
    if not items:
        raise Bad("Add at least one item.")
    if not one(cur, "SELECT 1 FROM customers WHERE business_id=%s AND customer_id=%s", (b, customer)):
        raise Bad("Customer not found.")
    need = {}
    for i in items:
        need[int(i["p"])] = need.get(int(i["p"]), 0) + int(num(i, "q"))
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
    for i in items:
        p = prods[int(i["p"])]
        cur.execute("INSERT INTO sale_items (sale_id, product_id, quantity, unit_price, business_id, unit_cost) VALUES (%s,%s,%s,%s,%s,%s)",
                    (sid, int(i["p"]), int(i["q"]), p["selling_price"], b, p["purchase_price"]))
    for pid, q in need.items():
        cur.execute("UPDATE products SET quantity_in_stock = quantity_in_stock - %s WHERE business_id=%s AND product_id=%s", (q, b, pid))
    if paid_now:
        cur.execute("INSERT INTO sale_payments (sale_id, business_id, amount, payment_method) VALUES (%s,%s,%s,%s)", (sid, b, total, method))
    return sid


@bp.post(URL + "/sales")
@require_business_access(MS)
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
@require_business_access(M)
def sale_void(business_id, sid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        s = lock_sale(cur, sid)
        if s["is_voided"]:
            raise Bad("This sale is already voided.")
        for i in many(cur, "SELECT product_id, quantity FROM sale_items WHERE sale_id=%s AND business_id=%s ORDER BY product_id", (sid, s["business_id"])):
            cur.execute("UPDATE products SET quantity_in_stock = quantity_in_stock + %s WHERE business_id=%s AND product_id=%s", (i["quantity"], s["business_id"], i["product_id"]))
        cur.execute("UPDATE sales SET is_voided=TRUE, voided_at=CURRENT_TIMESTAMP, void_reason=%s WHERE sale_id=%s", (text(body, "reason", False, 300) or "Voided", sid))
    return run(go)


@bp.post(URL + "/sales/<int:sid>/pay")
@require_business_access(MS)
def sale_pay(business_id, sid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        s = lock_sale(cur, sid)
        if s["is_voided"]:
            raise Bad("This sale is voided.")
        amt = num(body, "amt")
        paid = one(cur, "SELECT COALESCE(SUM(amount),0) AS t FROM sale_payments WHERE sale_id=%s", (sid,))["t"]
        paid = max(paid, s["total_amount"] if s["payment_status"] == "paid" else 0)
        if amt > s["total_amount"] - paid:
            raise Bad(f"Amount exceeds the balance of {s['total_amount'] - paid}.")
        cur.execute("INSERT INTO sale_payments (sale_id, business_id, amount, payment_method) VALUES (%s,%s,%s,%s)",
                    (sid, s["business_id"], amt, text(body, "method", False, 50) or "cash"))
        new = paid + decimal.Decimal(str(amt))
        cur.execute("UPDATE sales SET payment_status=%s WHERE sale_id=%s", ("paid" if new >= s["total_amount"] else "partial", sid))
    return run(go)


@bp.post(URL + "/quotes")
@require_business_access(MS)
def quote_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        items = body.get("items") or []
        if not items:
            raise Bad("Add at least one item.")
        qid = one(cur, "INSERT INTO quotes (business_id, customer_id, valid_days) VALUES (%s,%s,%s) RETURNING quote_id",
                  (b, int(body.get("cus") or 0), int(body.get("days") or 14)))["quote_id"]
        for i in items:
            p = one(cur, "SELECT selling_price, purchase_price FROM products WHERE business_id=%s AND product_id=%s", (b, int(i.get("p") or 0)))
            if not p:
                raise Bad("Product not found.")
            cur.execute("INSERT INTO quote_items (quote_id, business_id, product_id, quantity, unit_price, unit_cost) VALUES (%s,%s,%s,%s,%s,%s)",
                        (qid, b, int(i["p"]), int(num(i, "q")), p["selling_price"], p["purchase_price"]))
    return run(go)


@bp.post(URL + "/quotes/<int:qid>/convert")
@require_business_access(MS)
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
@require_business_access(MS)
def quote_status(business_id, qid):
    st = (request.get_json(silent=True) or {}).get("status")

    def go(cur):
        if st != "rejected":
            raise Bad("Invalid status.")
        cur.execute("UPDATE quotes SET status='rejected' WHERE business_id=%s AND quote_id=%s AND status='open'", (g.current_business_id, qid))
    return run(go)


# ---------------------------------------------------------------- finance
@bp.post(URL + "/expenses")
@require_business_access(M)
def expense_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        cur.execute("""INSERT INTO expenses (business_id, expense_title, category, amount, payment_method, expense_date)
            VALUES (%s,%s,%s,%s,%s,%s)""", (g.current_business_id, text(body, "title"), text(body, "cat", False, 100) or "Other", num(body, "amt"),
                                          text(body, "method", False, 30) or "cash", text(body, "date", False, 10) or datetime.date.today().isoformat()))
    return run(go)


# ---------------------------------------------------------------- HR and payroll
@bp.post(URL + "/employees")
@require_business_access(HRR)
def employee_create(business_id):
    body = request.get_json(silent=True) or {}
    return run(lambda cur: cur.execute("INSERT INTO employees (business_id, full_name, job_title, phone, salary) VALUES (%s,%s,%s,%s,%s)",
                                       (g.current_business_id, text(body, "name"), text(body, "title", False, 100), text(body, "phone", False, 20), num(body, "salary", 0, False))))


def has_employee(cur, emp):
    if not one(cur, "SELECT 1 FROM employees WHERE business_id=%s AND employee_id=%s", (g.current_business_id, emp)):
        raise Bad("Employee not found.", 404)


@bp.post(URL + "/attendance")
@require_business_access(HRM)
def attendance_mark(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        emp, st = int(body.get("emp") or 0), body.get("st")
        if st not in ("present", "late", "absent"):
            raise Bad("Invalid status.")
        has_employee(cur, emp)
        cur.execute("""INSERT INTO attendance (business_id, employee_id, attendance_date, status) VALUES (%s,%s,CURRENT_DATE,%s)
            ON CONFLICT (business_id, employee_id, attendance_date) DO UPDATE SET status = EXCLUDED.status""", (g.current_business_id, emp, st))
    return run(go)


@bp.post(URL + "/leave")
@require_business_access(HRM)
def leave_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        emp = int(body.get("emp") or 0)
        has_employee(cur, emp)
        if text(body, "to", True, 10) < text(body, "from", True, 10):
            raise Bad("End date is before start date.")
        cur.execute("INSERT INTO leave_requests (business_id, employee_id, leave_type, start_date, end_date) VALUES (%s,%s,%s,%s,%s)",
                    (g.current_business_id, emp, text(body, "type", True, 30), body["from"], body["to"]))
    return run(go)


@bp.post(URL + "/leave/<int:lid>/status")
@require_business_access(HRR)
def leave_status(business_id, lid):
    st = (request.get_json(silent=True) or {}).get("status")

    def go(cur):
        if st not in ("approved", "rejected"):
            raise Bad("Invalid status.")
        cur.execute("UPDATE leave_requests SET status=%s WHERE business_id=%s AND leave_id=%s AND status='pending'", (st, g.current_business_id, lid))
    return run(go)


@bp.post(URL + "/payroll/generate")
@require_business_access(HRR)
def payroll_generate(business_id):
    month = text(request.get_json(silent=True) or {}, "month", False, 7) or datetime.date.today().strftime("%Y-%m")

    def go(cur):
        try:
            start = datetime.date.fromisoformat(month + "-01")
        except ValueError:
            raise Bad("Month must look like 2026-12.")
        end = (start.replace(day=28) + datetime.timedelta(days=4)).replace(day=1) - datetime.timedelta(days=1)
        cur.execute("""INSERT INTO payrolls (employee_id, business_id, pay_period_start, pay_period_end, basic_salary, allowances, deductions, net_salary)
            SELECT employee_id, business_id, %s, %s, salary, 0, ROUND(salary * 0.05, 2), salary - ROUND(salary * 0.05, 2)
            FROM employees WHERE business_id = %s AND COALESCE(employment_status,'active') = 'active'
            ON CONFLICT (business_id, employee_id, pay_period_start, pay_period_end) DO NOTHING""", (start, end, g.current_business_id))
        return {"generated": cur.rowcount}
    return run(go)


@bp.post(URL + "/payroll/<int:pid>/pay")
@require_business_access(HRR)
def payroll_pay(business_id, pid):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        p = one(cur, "SELECT * FROM payrolls WHERE business_id=%s AND payroll_id=%s FOR UPDATE", (b, pid))
        if not p:
            raise Bad("Payslip not found.", 404)
        amt = num(body, "amt")
        due = p["net_salary"] - p["amount_paid"]
        if amt > due:
            raise Bad(f"Amount exceeds the balance of {due}.")
        cur.execute("INSERT INTO payroll_payments (payroll_id, business_id, amount, payment_method, reference_number) VALUES (%s,%s,%s,%s,%s)",
                    (pid, b, amt, text(body, "method", False, 50) or "bank", text(body, "ref", False, 100)))
        paid = p["amount_paid"] + decimal.Decimal(str(amt))
        cur.execute("UPDATE payrolls SET amount_paid=%s, payment_status=%s, payroll_status=%s WHERE payroll_id=%s",
                    (paid, status_of(p["net_salary"], paid), "processed" if paid >= p["net_salary"] else p["payroll_status"], pid))
    return run(go)


# ---------------------------------------------------------------- settings and users
@bp.put(URL + "/settings")
@require_business_access(ADM)
def settings_update(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        vals = (text(body, "name"), text(body, "email", False), text(body, "phone", False, 30), text(body, "address", False, 500),
                text(body, "currency", False, 10) or "UGX")
        tax = num(body, "tax", 0, False)
        if tax > 100:
            raise Bad("Tax rate must be between 0 and 100.")
        cur.execute("""INSERT INTO business_settings (business_id, business_name, business_email, business_phone, business_address, currency, tax_rate)
            VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (business_id) DO UPDATE SET business_name=EXCLUDED.business_name,
            business_email=EXCLUDED.business_email, business_phone=EXCLUDED.business_phone, business_address=EXCLUDED.business_address,
            currency=EXCLUDED.currency, tax_rate=EXCLUDED.tax_rate, updated_at=CURRENT_TIMESTAMP""", (b, *vals, tax))
        cur.execute("""UPDATE businesses SET business_name=%s, business_email=%s, business_phone=%s, business_address=%s, currency=%s
            WHERE business_id=%s""", (*vals, b))
    return run(go)


@bp.post(URL + "/users")
@require_business_access(ADM)
def user_create(business_id):
    body = request.get_json(silent=True) or {}

    def go(cur):
        b = g.current_business_id
        email, role = text(body, "email").lower(), text(body, "role", True, 30)
        if role not in ("admin", "hr", "manager", "staff"):
            raise Bad("Role must be admin, hr, manager or staff.")
        temp, user = None, one(cur, "SELECT user_id FROM app_users WHERE LOWER(email)=%s", (email,))
        if not user:
            temp = secrets.token_urlsafe(9)
            user = one(cur, "INSERT INTO app_users (full_name, email, password_hash, account_status, must_change_password) VALUES (%s,%s,%s,'active',TRUE) RETURNING user_id",
                       (text(body, "name"), email, generate_password_hash(temp)))
        if one(cur, "SELECT 1 FROM business_users WHERE business_id=%s AND user_id=%s", (b, user["user_id"])):
            raise Bad("This person already belongs to the business.")
        cur.execute("INSERT INTO business_users (business_id, user_id, role, membership_status) VALUES (%s,%s,%s,'active')", (b, user["user_id"], role))
        return {"temporary_password": temp}
    return run(go)


@bp.post(URL + "/users/<int:uid>/toggle")
@require_business_access(ADM)
def user_toggle(business_id, uid):
    def go(cur):
        m = one(cur, "SELECT role, membership_status FROM business_users WHERE business_id=%s AND user_id=%s FOR UPDATE", (g.current_business_id, uid))
        if not m:
            raise Bad("User not found.", 404)
        if m["role"] == "owner" or uid == g.current_user_id:
            raise Bad("You cannot suspend the owner or yourself.")
        cur.execute("UPDATE business_users SET membership_status=%s WHERE business_id=%s AND user_id=%s",
                    ("suspended" if m["membership_status"] == "active" else "active", g.current_business_id, uid))
    return run(go)


@bp.post("/api/auth/change-password")
def change_password():
    header = request.headers.get("Authorization", "")
    body = request.get_json(silent=True) or {}
    try:
        uid = get_serializer().loads(header[7:].strip(), max_age=TOKEN_MAX_AGE).get("user_id")
    except (BadSignature, SignatureExpired):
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


# ---------------------------------------------------------------- platform console (super admin only)
PLANS = ("free", "basic", "premium")


def platform_admin(view):
    from functools import wraps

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
            COALESCE(b.business_email,'') AS email, COALESCE(b.business_phone,'') AS phone, COALESCE(b.subscription_status,'free') AS plan,
            b.is_active AS active, b.created_at AS date,
            (SELECT COUNT(*) FROM business_users x WHERE x.business_id = b.business_id AND x.membership_status = 'active') AS users,
            (SELECT COALESCE(SUM(total_amount),0) FROM sales s WHERE s.business_id = b.business_id AND NOT s.is_voided) AS sales,
            o.full_name AS owner, o.email AS owner_email
            FROM businesses b LEFT JOIN LATERAL (SELECT u.full_name, u.email FROM business_users bu JOIN app_users u ON u.user_id = bu.user_id
                WHERE bu.business_id = b.business_id AND bu.role = 'owner' ORDER BY bu.membership_id LIMIT 1) o ON TRUE
            ORDER BY b.business_id""")
        return {"businesses": biz, "users": one(cur, "SELECT COUNT(*) AS n FROM app_users")["n"]}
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


@bp.post("/api/platform/businesses/<int:bid>/reset-owner")
@platform_admin
def platform_reset_owner(bid):
    def go(cur):
        o = one(cur, """SELECT bu.user_id FROM business_users bu WHERE bu.business_id=%s AND bu.role='owner' ORDER BY bu.membership_id LIMIT 1""", (bid,))
        if not o:
            raise Bad("This business has no owner.", 404)
        if o["user_id"] == g.platform_user_id:
            raise Bad("Use Change password for your own account.")
        temp = secrets.token_urlsafe(9)
        cur.execute("UPDATE app_users SET password_hash=%s, must_change_password=TRUE WHERE user_id=%s", (generate_password_hash(temp), o["user_id"]))
        return {"temporary_password": temp}
    return run(go)
