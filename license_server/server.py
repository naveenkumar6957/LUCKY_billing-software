"""Seller-Controlled License, Payment & Admin Dashboard Server (Flask + SQLite).

Deployable on free-tier hosts (Render, Railway, PythonAnywhere, or any VPS with HTTPS).
Set these environment variables in production:
  LICENSE_PRIVATE_KEY_HEX  - Ed25519 private key hex from `python keygen_cli.py init-keys`
  SELLER_ADMIN_TOKEN       - Strong random admin token/password (required for dashboard & admin API)
  PAYMENT_GATEWAY_PROVIDER - manual | razorpay | cashfree | phonepe
  RAZORPAY_WEBHOOK_SECRET / CASHFREE_WEBHOOK_SECRET / PHONEPE_SALT_KEY (if using gateway mode)
  TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID / SMTP_* / WHATSAPP_WEBHOOK_URL (optional notifications)
"""

import csv
import hmac
import io
import json
import os
import re
import sqlite3
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Optional

from flask import Flask, Response, jsonify, render_template, request

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from branding import BRAND, license_key_pattern
from crypto_utils import derive_public_key_hex, generate_ed25519_keypair, sign_payload
from keygen_cli import generate_license_key
from notifier import (
    build_whatsapp_link,
    notify_customer_approved,
    notify_seller_payment_submitted,
)
from payment_gateways import get_gateway
from reminders import run_renewal_reminders

SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("LICENSE_DB_PATH", os.path.join(SERVER_DIR, "license_server.db"))
SCHEMA_PATH = os.path.join(SERVER_DIR, "schema.sql")
PRICING_PATH = os.path.join(SERVER_DIR, "pricing_config.json")
KEYS_FILE = os.path.join(SERVER_DIR, ".seller_keys.json")
VERSION_FILE = os.path.join(SERVER_DIR, "version.json")

_UTR_RE = re.compile(r"^[A-Za-z0-9]{8,32}$")
_KEY_RE = re.compile(license_key_pattern())

app = Flask(__name__, template_folder="templates", static_folder="static")

# Rate limiter
_rate_hits = defaultdict(deque)
_rate_lock = threading.Lock()


def _check_rate_limit(bucket: str, max_req: int, window_sec: int):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    now = time.time()
    cutoff = now - window_sec
    with _rate_lock:
        q = _rate_hits[f"{bucket}:{ip}"]
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= max_req:
            return jsonify({"success": False, "error": "Too many requests. Please slow down."}), 429
        q.append(now)
    return None


def _load_or_create_keys():
    env_priv = os.environ.get("LICENSE_PRIVATE_KEY_HEX", "").strip()
    if env_priv:
        return env_priv, derive_public_key_hex(env_priv)
    if os.path.exists(KEYS_FILE):
        with open(KEYS_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
            return d["private_key_hex"], d["public_key_hex"]
    priv, pub = generate_ed25519_keypair()
    with open(KEYS_FILE, "w", encoding="utf-8") as f:
        json.dump(
            {
                "private_key_hex": priv,
                "public_key_hex": pub,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            f,
            indent=2,
        )
    print(f"WARNING: Generated new seller keypair at {KEYS_FILE}. Set LICENSE_PRIVATE_KEY_HEX in production!")
    print(f"PUBLIC KEY TO EMBED IN CLIENT: {pub}")
    return priv, pub


PRIVATE_KEY_HEX, PUBLIC_KEY_HEX = _load_or_create_keys()
ADMIN_TOKEN = os.environ.get("SELLER_ADMIN_TOKEN", "change-me-in-production")


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    with get_db() as conn:
        with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
            conn.executescript(f.read())
        conn.commit()


init_db()


def load_pricing() -> dict:
    with open(PRICING_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def log_admin(conn: sqlite3.Connection, event: str, actor: str = "seller", details: dict = None):
    conn.execute(
        "INSERT INTO admin_audit (event, actor, details, created_at) VALUES (?, ?, ?, ?)",
        (event, actor, json.dumps(details or {}), datetime.now(timezone.utc).isoformat()),
    )


def sign_license_row(row: sqlite3.Row, tenant_id: str) -> dict:
    """Build and Ed25519-sign a license envelope for the client."""
    payload = {
        "license_key": row["license_key"],
        "tenant_id": tenant_id or row["tenant_id"] or "default",
        "plan": row["plan_code"],
        "fingerprint": row["fingerprint"],
        "customer_name": row["customer_name"] or row["shop_name"] or "",
        "issued_at": row["issued_at"],
        "expiry": row["expires_at"],
        "revoked": row["status"] == "revoked",
    }
    signature = sign_payload(PRIVATE_KEY_HEX, payload)
    return {
        "payload": payload,
        "signature": signature,
        "server_public_key_hex": PUBLIC_KEY_HEX,
    }


def require_seller_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        provided = (
            request.headers.get("X-Admin-Token")
            or (request.headers.get("Authorization", "")[7:] if request.headers.get("Authorization", "").startswith("Bearer ") else "")
            or request.args.get("token", "")
        ).strip()
        if not provided or not hmac.compare_digest(provided, ADMIN_TOKEN):
            return jsonify({"success": False, "error": "Unauthorized seller admin request"}), 401
        return fn(*args, **kwargs)

    return wrapper


def _extend_or_create_license(
    conn: sqlite3.Connection,
    plan_code: str,
    fingerprint: str,
    tenant_id: str,
    license_key: str = "",
    shop_name: str = "",
    phone: str = "",
    email: str = "",
    notes: str = "",
) -> sqlite3.Row:
    pricing = load_pricing()["plans"]
    plan = pricing.get(plan_code.upper())
    if not plan:
        raise ValueError(f"Unknown plan: {plan_code}")
    duration_days = int(plan["duration_days"])
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    row = None
    if license_key:
        row = conn.execute("SELECT * FROM licenses WHERE license_key=?", (license_key.strip().upper(),)).fetchone()
    if not row and fingerprint:
        row = conn.execute(
            "SELECT * FROM licenses WHERE fingerprint=? ORDER BY id DESC LIMIT 1",
            (fingerprint.strip().upper(),),
        ).fetchone()

    if row:
        if plan_code.upper() == "LIFETIME":
            new_expiry = None
        else:
            base_dt = now
            if row["expires_at"]:
                try:
                    prev = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
                    if prev.tzinfo is None:
                        prev = prev.replace(tzinfo=timezone.utc)
                    if prev > now:
                        base_dt = prev  # Stack days onto remaining subscription!
                except Exception:
                    pass
            new_expiry = (base_dt + timedelta(days=duration_days)).isoformat()

        conn.execute(
            """
            UPDATE licenses
            SET plan_code=?, duration_days=?, status='active', expires_at=?,
                fingerprint=COALESCE(NULLIF(fingerprint,''), ?),
                tenant_id=COALESCE(NULLIF(tenant_id,''), ?),
                shop_name=COALESCE(NULLIF(?, ''), shop_name),
                phone=COALESCE(NULLIF(?, ''), phone),
                email=COALESCE(NULLIF(?, ''), email),
                last_checkin_at=?, notes=?
            WHERE id=?
            """,
            (
                plan_code.upper(), duration_days, new_expiry,
                fingerprint.upper(), tenant_id, shop_name, phone, email, now_iso, notes, row["id"],
            ),
        )
        row = conn.execute("SELECT * FROM licenses WHERE id=?", (row["id"],)).fetchone()
    else:
        new_key = generate_license_key()
        new_expiry = None if plan_code.upper() == "LIFETIME" else (now + timedelta(days=duration_days)).isoformat()
        conn.execute(
            """
            INSERT INTO licenses (license_key, plan_code, duration_days, status, tenant_id,
                                  fingerprint, shop_name, customer_name, phone, email,
                                  issued_at, activated_at, expires_at, last_checkin_at, notes)
            VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                new_key, plan_code.upper(), duration_days, tenant_id, fingerprint.upper(),
                shop_name, shop_name, phone, email, now_iso, now_iso, new_expiry, now_iso, notes,
            ),
        )
        row = conn.execute("SELECT * FROM licenses WHERE license_key=?", (new_key,)).fetchone()

    # Upsert tenant record
    conn.execute(
        """
        INSERT INTO tenants (tenant_id, fingerprint, license_key, shop_name, owner_name, phone, email, plan_code, expires_at, last_checkin_at, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
        ON CONFLICT(tenant_id, fingerprint) DO UPDATE SET
            license_key=excluded.license_key,
            shop_name=COALESCE(NULLIF(excluded.shop_name,''), tenants.shop_name),
            phone=COALESCE(NULLIF(excluded.phone,''), tenants.phone),
            email=COALESCE(NULLIF(excluded.email,''), tenants.email),
            plan_code=excluded.plan_code,
            expires_at=excluded.expires_at,
            last_checkin_at=excluded.last_checkin_at,
            status='active'
        """,
        (
            tenant_id, fingerprint.upper(), row["license_key"], shop_name, shop_name,
            phone, email, row["plan_code"], row["expires_at"], now_iso, now_iso,
        ),
    )
    return row


# ---------------------------------------------------------------------------
# Public Routes
# ---------------------------------------------------------------------------
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "success": True,
        "status": "healthy",
        "public_key_hex": PUBLIC_KEY_HEX,
        "payment_gateway": os.environ.get("PAYMENT_GATEWAY_PROVIDER", "manual"),
    })


@app.route("/api/version", methods=["GET"])
def get_version():
    if os.path.exists(VERSION_FILE):
        with open(VERSION_FILE, "r", encoding="utf-8") as f:
            return jsonify(json.load(f))
    return jsonify({"version": "3.0.0", "download_url": "", "release_notes": "Latest stable release.", "mandatory": False})


@app.route("/api/plans", methods=["GET"])
def get_plans():
    pricing = load_pricing()
    return jsonify({"success": True, **pricing})


@app.route("/api/trial", methods=["POST"])
def start_trial():
    limited = _check_rate_limit("trial", 5, 3600)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    fp = str(data.get("fingerprint", "")).strip().upper()
    tenant_id = str(data.get("tenant_id", "default")).strip()
    if len(fp) < 12:
        return jsonify({"success": False, "error": "Invalid machine fingerprint"}), 400

    with get_db() as conn:
        # One free trial per machine fingerprint!
        existing = conn.execute(
            "SELECT * FROM licenses WHERE fingerprint=? AND plan_code='TRIAL'", (fp,)
        ).fetchone()
        if existing:
            return jsonify({"success": False, "error": "A free trial has already been used on this PC. Please choose a paid plan."}), 409

        row = _extend_or_create_license(
            conn, "TRIAL", fp, tenant_id,
            shop_name=str(data.get("shop_name", "")),
            phone=str(data.get("phone", "")),
            email=str(data.get("email", "")),
            notes="Self-service 7-day trial",
        )
        conn.commit()
        return jsonify({
            "success": True,
            "server_time_utc": time.time(),
            "license": sign_license_row(row, tenant_id),
        })


@app.route("/api/activate", methods=["POST"])
def activate_license():
    limited = _check_rate_limit("activate", 15, 60)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    key = str(data.get("license_key", "")).strip().upper()
    fp = str(data.get("fingerprint", "")).strip().upper()
    tenant_id = str(data.get("tenant_id", "default")).strip()

    if not _KEY_RE.match(key):
        return jsonify({"success": False, "error": "Invalid license key format"}), 400
    if len(fp) < 12:
        return jsonify({"success": False, "error": "Invalid machine fingerprint"}), 400

    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        row = conn.execute("SELECT * FROM licenses WHERE license_key=?", (key,)).fetchone()
        if not row:
            return jsonify({"success": False, "error": "License key not found"}), 404
        if row["status"] == "revoked":
            return jsonify({"success": False, "error": "This license key has been revoked"}), 403
        if row["fingerprint"] and row["fingerprint"].upper() != fp:
            return jsonify({"success": False, "error": "This license key is already bound to another PC. Contact seller to transfer."}), 403

        # Bind fingerprint on first activation; start clock if issued without expiry
        expires_at = row["expires_at"]
        if not row["activated_at"]:
            if row["plan_code"] != "LIFETIME":
                expires_at = (datetime.now(timezone.utc) + timedelta(days=int(row["duration_days"]))).isoformat()

        conn.execute(
            """
            UPDATE licenses
            SET fingerprint=?, tenant_id=?, status='active',
                activated_at=COALESCE(activated_at, ?),
                expires_at=?, last_checkin_at=?,
                shop_name=COALESCE(NULLIF(?, ''), shop_name),
                phone=COALESCE(NULLIF(?, ''), phone),
                email=COALESCE(NULLIF(?, ''), email)
            WHERE id=?
            """,
            (
                fp, tenant_id, now_iso, expires_at, now_iso,
                str(data.get("shop_name", "")), str(data.get("phone", "")), str(data.get("email", "")),
                row["id"],
            ),
        )
        row = conn.execute("SELECT * FROM licenses WHERE id=?", (row["id"],)).fetchone()
        conn.execute(
            """
            INSERT INTO tenants (tenant_id, fingerprint, license_key, shop_name, owner_name, phone, email, plan_code, expires_at, last_checkin_at, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
            ON CONFLICT(tenant_id, fingerprint) DO UPDATE SET
                license_key=excluded.license_key, plan_code=excluded.plan_code,
                expires_at=excluded.expires_at, last_checkin_at=excluded.last_checkin_at, status='active'
            """,
            (
                tenant_id, fp, row["license_key"], row["shop_name"] or data.get("shop_name", ""),
                row["customer_name"] or data.get("owner_name", ""),
                row["phone"] or data.get("phone", ""), row["email"] or data.get("email", ""),
                row["plan_code"], row["expires_at"], now_iso, now_iso,
            ),
        )
        conn.commit()
        return jsonify({
            "success": True,
            "server_time_utc": time.time(),
            "license": sign_license_row(row, tenant_id),
        })


@app.route("/api/validate", methods=["POST"])
def validate_license():
    limited = _check_rate_limit("validate", 30, 60)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    key = str(data.get("license_key", "")).strip().upper()
    fp = str(data.get("fingerprint", "")).strip().upper()
    tenant_id = str(data.get("tenant_id", "default")).strip()

    with get_db() as conn:
        row = conn.execute("SELECT * FROM licenses WHERE license_key=?", (key,)).fetchone()
        if not row:
            return jsonify({"success": False, "error": "License not found"}), 404
        if row["fingerprint"] and row["fingerprint"].upper() != fp:
            return jsonify({"success": False, "error": "Machine fingerprint mismatch"}), 403
        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute("UPDATE licenses SET last_checkin_at=? WHERE id=?", (now_iso, row["id"]))
        conn.execute("UPDATE tenants SET last_checkin_at=? WHERE license_key=?", (now_iso, key))
        conn.commit()
        row = conn.execute("SELECT * FROM licenses WHERE id=?", (row["id"],)).fetchone()
        return jsonify({
            "success": row["status"] != "revoked",
            "server_time_utc": time.time(),
            "license": sign_license_row(row, tenant_id),
        })


@app.route("/api/payments/submit", methods=["POST"])
def submit_payment():
    limited = _check_rate_limit("pay_submit", 10, 300)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    plan_code = str(data.get("plan_code", "")).strip().upper()
    ref_code = str(data.get("reference_code", "")).strip().upper()
    utr = str(data.get("utr", "")).strip().upper()
    fp = str(data.get("fingerprint", "")).strip().upper()
    tenant_id = str(data.get("tenant_id", "default")).strip()

    pricing = load_pricing()
    plan = pricing["plans"].get(plan_code)
    if not plan or plan_code == "TRIAL":
        return jsonify({"success": False, "error": "Invalid plan code"}), 400
    if not ref_code:
        return jsonify({"success": False, "error": "Reference code required"}), 400
    if not _UTR_RE.match(utr):
        return jsonify({"success": False, "error": "Invalid UTR format (8–32 alphanumeric characters required)"}), 400

    # NEVER trust client amount — enforce server-side configured plan price!
    expected_amount = float(plan["price"])
    now_iso = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        dup_utr = conn.execute("SELECT id FROM payments WHERE utr=?", (utr,)).fetchone()
        if dup_utr:
            return jsonify({"success": False, "error": "This UTR has already been submitted. Contact support if this is a mistake."}), 409
        dup_ref = conn.execute("SELECT id FROM payments WHERE reference_code=?", (ref_code,)).fetchone()
        if dup_ref:
            return jsonify({"success": False, "error": "Reference code already used. Generate a new payment QR."}), 409

        conn.execute(
            """
            INSERT INTO payments (reference_code, tenant_id, fingerprint, license_key, plan_code,
                                  amount, currency, payment_mode, utr, shop_name, phone, email, status, submitted_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'manual', ?, ?, ?, ?, 'pending', ?)
            """,
            (
                ref_code, tenant_id, fp, str(data.get("license_key", "")).strip().upper(),
                plan_code, expected_amount, pricing.get("currency", "INR"), utr,
                str(data.get("shop_name", ""))[:120], str(data.get("phone", ""))[:20],
                str(data.get("email", ""))[:120], now_iso,
            ),
        )
        conn.commit()

    payment_obj = {
        "reference_code": ref_code, "plan_code": plan_code, "amount": expected_amount,
        "utr": utr, "shop_name": data.get("shop_name", ""), "phone": data.get("phone", ""),
    }
    threading.Thread(target=notify_seller_payment_submitted, args=(payment_obj,), daemon=True).start()
    return jsonify({
        "success": True,
        "status": "pending",
        "reference_code": ref_code,
        "message": "Payment submitted for verification. Once approved, your license will auto-unlock on next check-in.",
    })


@app.route("/api/payments/webhook", methods=["POST"])
def payment_webhook():
    """Verify gateway webhook (Razorpay / Cashfree / PhonePe) and auto-extend license server-side."""
    provider = request.args.get("provider") or os.environ.get("PAYMENT_GATEWAY_PROVIDER", "manual")
    gw = get_gateway(provider)
    raw = request.get_data()
    verified, event = gw.verify_webhook(raw, dict(request.headers))
    if not verified:
        return jsonify({"success": False, "error": "Invalid webhook signature"}), 400
    if not event:
        return jsonify({"success": True, "ignored": True})

    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        # Idempotency check on gateway_payment_id
        dup = conn.execute("SELECT id FROM payments WHERE gateway_payment_id=?", (event["gateway_payment_id"],)).fetchone()
        if dup:
            return jsonify({"success": True, "duplicate": True})

        pricing = load_pricing()
        plan_code = (event.get("plan_code") or "").upper()
        if plan_code not in pricing["plans"]:
            return jsonify({"success": False, "error": "Unknown plan_code in webhook metadata"}), 400
        expected_amount = float(pricing["plans"][plan_code]["price"])
        if float(event["amount"]) + 0.01 < expected_amount:
            return jsonify({"success": False, "error": "Paid amount below plan price"}), 400

        row = _extend_or_create_license(
            conn, plan_code, event.get("fingerprint", ""), event.get("tenant_id", "default"),
            license_key=event.get("license_key", ""),
            phone=event.get("phone", ""), email=event.get("email", ""),
            notes=f"Auto-extended via {event['provider']} ({event['gateway_payment_id']})",
        )
        conn.execute(
            """
            INSERT INTO payments (reference_code, tenant_id, fingerprint, license_key, plan_code,
                                  amount, currency, payment_mode, gateway_provider, gateway_payment_id,
                                  utr, phone, email, status, submitted_at, reviewed_at, reviewed_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'gateway', ?, ?, ?, ?, ?, 'approved', ?, ?, ?)
            """,
            (
                event.get("reference_code") or event["gateway_payment_id"],
                event.get("tenant_id", "default"), event.get("fingerprint", ""), row["license_key"],
                plan_code, float(event["amount"]), event.get("currency", "INR"),
                event["provider"], event["gateway_payment_id"], event["gateway_payment_id"],
                event.get("phone", ""), event.get("email", ""), now_iso, now_iso, f"webhook:{event['provider']}",
            ),
        )
        log_admin(conn, "webhook_payment_approved", actor=f"webhook:{event['provider']}", details={"key": row["license_key"], "plan": plan_code})
        conn.commit()

    notify_customer_approved(event, row["expires_at"], row["license_key"])
    return jsonify({"success": True, "license_key": row["license_key"], "expires_at": row["expires_at"]})


# ---------------------------------------------------------------------------
# Seller Admin Dashboard & Protected Admin APIs
# ---------------------------------------------------------------------------
@app.route("/", methods=["GET"])
@app.route("/admin", methods=["GET"])
def dashboard_page():
    return render_template("dashboard.html")


@app.route("/api/admin/overview", methods=["GET"])
@require_seller_admin
def admin_overview():
    pricing = load_pricing()["plans"]
    with get_db() as conn:
        tenants = conn.execute("SELECT * FROM tenants ORDER BY last_checkin_at DESC").fetchall()
        licenses = conn.execute("SELECT * FROM licenses ORDER BY id DESC").fetchall()
        payments = conn.execute("SELECT * FROM payments ORDER BY id DESC LIMIT 200").fetchall()

    now = datetime.now(timezone.utc)
    active_count = 0
    mrr = 0.0
    total_revenue = 0.0
    for lic in licenses:
        if lic["status"] == "active":
            exp = lic["expires_at"]
            is_valid = True
            if exp:
                try:
                    dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    is_valid = dt > now
                except Exception:
                    pass
            if is_valid:
                active_count += 1
                p = pricing.get(lic["plan_code"])
                if p and lic["plan_code"] == "MONTHLY":
                    mrr += float(p["price"])
                elif p and lic["plan_code"] == "QUARTERLY":
                    mrr += float(p["price"]) / 3.0
                elif p and lic["plan_code"] == "YEARLY":
                    mrr += float(p["price"]) / 12.0

    pending_payments = [dict(p) for p in payments if p["status"] == "pending"]
    for p in payments:
        if p["status"] == "approved":
            total_revenue += float(p["amount"])

    return jsonify({
        "success": True,
        "data": {
            "stats": {
                "total_tenants": len(tenants),
                "active_licenses": active_count,
                "pending_payments": len(pending_payments),
                "mrr": round(mrr, 2),
                "total_revenue": round(total_revenue, 2),
            },
            "tenants": [dict(t) for t in tenants],
            "licenses": [dict(l) for l in licenses],
            "payments": [dict(p) for p in payments],
            "pending_payments": pending_payments,
            "public_key_hex": PUBLIC_KEY_HEX,
        },
    })


@app.route("/api/admin/tenants", methods=["GET"])
@require_seller_admin
def admin_list_tenants():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM tenants ORDER BY last_checkin_at DESC").fetchall()
    return jsonify({"success": True, "data": [dict(r) for r in rows]})


@app.route("/api/admin/tenants/export", methods=["GET"])
@require_seller_admin
def admin_export_tenants():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM tenants ORDER BY id DESC").fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    if rows:
        writer.writerow(rows[0].keys())
        for r in rows:
            writer.writerow(list(r))
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=tenants_export.csv"},
    )


@app.route("/api/admin/payments/pending", methods=["GET"])
@require_seller_admin
def admin_pending_payments():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM payments WHERE status='pending' ORDER BY id DESC").fetchall()
    return jsonify({"success": True, "data": [dict(r) for r in rows]})


@app.route("/api/admin/payments/<int:payment_id>/approve", methods=["POST"])
@require_seller_admin
def admin_approve_payment(payment_id: int):
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        p = conn.execute("SELECT * FROM payments WHERE id=?", (payment_id,)).fetchone()
        if not p:
            return jsonify({"success": False, "error": "Payment not found"}), 404
        if p["status"] == "approved":
            return jsonify({"success": False, "error": "Payment already approved"}), 409

        row = _extend_or_create_license(
            conn, p["plan_code"], p["fingerprint"] or "", p["tenant_id"] or "default",
            license_key=p["license_key"] or "", shop_name=p["shop_name"] or "",
            phone=p["phone"] or "", email=p["email"] or "",
            notes=f"Approved UTR {p['utr']} (ref {p['reference_code']})",
        )
        conn.execute(
            "UPDATE payments SET status='approved', license_key=?, reviewed_at=?, reviewed_by='seller' WHERE id=?",
            (row["license_key"], now_iso, payment_id),
        )
        log_admin(conn, "payment_approved", details={"payment_id": payment_id, "utr": p["utr"], "license_key": row["license_key"]})
        conn.commit()
        payment_dict = dict(p)

    threading.Thread(target=notify_customer_approved, args=(payment_dict, row["expires_at"], row["license_key"]), daemon=True).start()
    wa_link = build_whatsapp_link(
        payment_dict.get("phone", ""),
        f"Your {payment_dict['plan_code']} license is APPROVED! Key: {row['license_key']} | Valid till: {(row['expires_at'] or 'LIFETIME')[:10]}. Click 'Refresh Status' in the app.",
    ) if payment_dict.get("phone") else ""
    return jsonify({
        "success": True,
        "license_key": row["license_key"],
        "expires_at": row["expires_at"],
        "whatsapp_link": wa_link,
    })


@app.route("/api/admin/payments/<int:payment_id>/reject", methods=["POST"])
@require_seller_admin
def admin_reject_payment(payment_id: int):
    data = request.get_json(silent=True) or {}
    notes = str(data.get("notes", "Payment could not be verified"))
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        cur = conn.execute(
            "UPDATE payments SET status='rejected', notes=?, reviewed_at=?, reviewed_by='seller' WHERE id=? AND status='pending'",
            (notes, now_iso, payment_id),
        )
        log_admin(conn, "payment_rejected", details={"payment_id": payment_id, "notes": notes})
        conn.commit()
    if cur.rowcount == 0:
        return jsonify({"success": False, "error": "Pending payment not found"}), 404
    return jsonify({"success": True})


@app.route("/api/admin/licenses/issue", methods=["POST"])
@require_seller_admin
def admin_issue_license():
    data = request.get_json(silent=True) or {}
    plan_code = str(data.get("plan_code", "YEARLY")).upper()
    pricing = load_pricing()["plans"]
    if plan_code not in pricing:
        return jsonify({"success": False, "error": "Invalid plan code"}), 400
    duration_days = int(data.get("duration_days") or pricing[plan_code]["duration_days"])
    key = generate_license_key()
    now_iso = datetime.now(timezone.utc).isoformat()
    expires_at = None if plan_code == "LIFETIME" else (datetime.now(timezone.utc) + timedelta(days=duration_days)).isoformat()
    fp = str(data.get("fingerprint", "")).strip().upper() or None
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO licenses (license_key, plan_code, duration_days, status, fingerprint,
                                  shop_name, customer_name, phone, email, issued_at, expires_at, notes)
            VALUES (?, ?, ?, 'issued', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                key, plan_code, duration_days, fp,
                str(data.get("shop_name", "")), str(data.get("customer_name", "")),
                str(data.get("phone", "")), str(data.get("email", "")),
                now_iso, expires_at, str(data.get("notes", "Issued via dashboard")),
            ),
        )
        log_admin(conn, "license_issued", details={"key": key, "plan": plan_code})
        conn.commit()
    return jsonify({"success": True, "license_key": key, "plan_code": plan_code, "expires_at": expires_at})


@app.route("/api/admin/licenses/revoke", methods=["POST"])
@require_seller_admin
def admin_revoke_license():
    data = request.get_json(silent=True) or {}
    key = str(data.get("license_key", "")).strip().upper()
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        cur = conn.execute("UPDATE licenses SET status='revoked', revoked_at=? WHERE license_key=?", (now_iso, key))
        log_admin(conn, "license_revoked", details={"key": key})
        conn.commit()
    if cur.rowcount == 0:
        return jsonify({"success": False, "error": "License key not found"}), 404
    return jsonify({"success": True})


@app.route("/api/admin/reminders/run", methods=["POST"])
@require_seller_admin
def admin_run_reminders():
    data = request.get_json(silent=True) or {}
    dry_run = bool(data.get("dry_run", False))
    with get_db() as conn:
        results = run_renewal_reminders(conn, dry_run=dry_run)
    return jsonify({"success": True, "count": len(results), "reminders": results})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5050"))
    host = os.environ.get("HOST", "0.0.0.0")
    print(f"Seller License Server starting on http://{host}:{port}")
    print(f"Public Key (embed in client app_config.json): {PUBLIC_KEY_HEX}")
    try:
        from waitress import serve

        serve(app, host=host, port=port)
    except ImportError:
        app.run(host=host, port=port, debug=False)
