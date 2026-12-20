"""Seller Key-Generation & License Management CLI.

Usage examples:
  python keygen_cli.py init-keys
  python keygen_cli.py issue --plan YEARLY --customer "Ravi Garments" --phone 9876543210
  python keygen_cli.py issue --plan LIFETIME --customer "Apex Store" --expiry-days 36500
  python keygen_cli.py revoke --key BCRAFT-ABCD-EFGH-IJKL-MNOP
  python keygen_cli.py list
  python keygen_cli.py export --out licenses_export.csv
"""

import argparse
import csv
import json
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

# Reuse shared crypto module from backend
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from branding import BRAND
from crypto_utils import derive_public_key_hex, generate_ed25519_keypair, sign_payload

SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(SERVER_DIR, "license_server.db")
KEYS_FILE = os.path.join(SERVER_DIR, ".seller_keys.json")
PRICING_FILE = os.path.join(SERVER_DIR, "pricing_config.json")
SCHEMA_FILE = os.path.join(SERVER_DIR, "schema.sql")

KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Unambiguous uppercase chars


def generate_license_key() -> str:
    """Generate a cryptographically random <PREFIX>-XXXX-XXXX-XXXX-XXXX key."""
    groups = ["".join(secrets.choice(KEY_ALPHABET) for _ in range(4)) for _ in range(4)]
    return f"{BRAND['license_prefix']}-" + "-".join(groups)


def get_db(db_path: str = DEFAULT_DB) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    with open(SCHEMA_FILE, "r", encoding="utf-8") as f:
        conn.executescript(f.read())
    return conn


def load_pricing() -> dict:
    with open(PRICING_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def cmd_init_keys(args):
    if os.path.exists(KEYS_FILE) and not args.force:
        print(f"Keys file already exists at {KEYS_FILE}. Use --force to overwrite (DANGER: invalidates old licenses).")
        return
    priv_hex, pub_hex = generate_ed25519_keypair()
    with open(KEYS_FILE, "w", encoding="utf-8") as f:
        json.dump(
            {
                "private_key_hex": priv_hex,
                "public_key_hex": pub_hex,
                "created_at": datetime.now(timezone.utc).isoformat(),
            },
            f,
            indent=2,
        )
    print("=" * 64)
    print("  SELLER Ed25519 KEYPAIR GENERATED SUCCESSFULLY")
    print("=" * 64)
    print(f"PRIVATE KEY (KEEP SECRET — server env LICENSE_PRIVATE_KEY_HEX):\n  {priv_hex}\n")
    print(f"PUBLIC KEY (embed in config/app_config.json -> embedded_public_key_hex):\n  {pub_hex}\n")
    print(f"Saved locally to: {KEYS_FILE} (DO NOT commit to git or ship in exe!)")
    print("=" * 64)


def cmd_issue(args):
    pricing = load_pricing()["plans"]
    plan_code = args.plan.upper()
    if plan_code not in pricing:
        print(f"Invalid plan '{plan_code}'. Valid: {', '.join(pricing.keys())}")
        sys.exit(1)

    duration_days = args.expiry_days if args.expiry_days is not None else int(pricing[plan_code]["duration_days"])
    key = generate_license_key()
    now_iso = datetime.now(timezone.utc).isoformat()
    expires_at = None if plan_code == "LIFETIME" and args.expiry_days is None else (
        datetime.now(timezone.utc) + timedelta(days=duration_days)
    ).isoformat()

    conn = get_db(args.db)
    conn.execute(
        """
        INSERT INTO licenses (license_key, plan_code, duration_days, status, fingerprint,
                              shop_name, customer_name, phone, email, issued_at, expires_at, notes)
        VALUES (?, ?, ?, 'issued', ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            key, plan_code, duration_days, args.fingerprint or None,
            args.shop or args.customer, args.customer, args.phone or "", args.email or "",
            now_iso, expires_at, args.notes or "Issued via CLI",
        ),
    )
    conn.commit()
    conn.close()

    print(json.dumps({
        "license_key": key,
        "plan_code": plan_code,
        "duration_days": duration_days,
        "customer_name": args.customer,
        "phone": args.phone or "",
        "expires_at": expires_at or "LIFETIME",
        "fingerprint": args.fingerprint or "(binds on first activation)",
    }, indent=2))


def cmd_revoke(args):
    conn = get_db(args.db)
    cur = conn.execute(
        "UPDATE licenses SET status='revoked', revoked_at=? WHERE license_key=?",
        (datetime.now(timezone.utc).isoformat(), args.key.strip().upper()),
    )
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        print(f"Key not found: {args.key}")
        sys.exit(1)
    print(f"Revoked license key: {args.key.strip().upper()}")


def cmd_list(args):
    conn = get_db(args.db)
    rows = conn.execute(
        "SELECT license_key, plan_code, status, customer_name, phone, expires_at, fingerprint FROM licenses ORDER BY id DESC"
    ).fetchall()
    conn.close()
    print(f"{'KEY':<28} {'PLAN':<10} {'STATUS':<10} {'CUSTOMER':<22} {'EXPIRES':<12} {'BOUND PC'}")
    print("-" * 105)
    for r in rows:
        exp = (r["expires_at"] or "LIFETIME")[:10]
        fp = (r["fingerprint"] or "-")[:12]
        print(f"{r['license_key']:<28} {r['plan_code']:<10} {r['status']:<10} {(r['customer_name'] or '')[:20]:<22} {exp:<12} {fp}")


def cmd_export(args):
    conn = get_db(args.db)
    rows = conn.execute("SELECT * FROM licenses ORDER BY id DESC").fetchall()
    conn.close()
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if rows:
            writer.writerow(rows[0].keys())
            for r in rows:
                writer.writerow(list(r))
    print(f"Exported {len(rows)} license(s) to {args.out}")


def cmd_sign_offline(args):
    """Emergency offline signed license file generator (uses seller private key)."""
    if not os.path.exists(KEYS_FILE) and not os.environ.get("LICENSE_PRIVATE_KEY_HEX"):
        print("No private key found. Run `init-keys` or set LICENSE_PRIVATE_KEY_HEX.")
        sys.exit(1)
    priv_hex = os.environ.get("LICENSE_PRIVATE_KEY_HEX") or json.load(open(KEYS_FILE))["private_key_hex"]
    pub_hex = derive_public_key_hex(priv_hex)
    exp = None if args.plan.upper() == "LIFETIME" else (
        datetime.now(timezone.utc) + timedelta(days=args.expiry_days)
    ).isoformat()
    payload = {
        "license_key": args.key.strip().upper(),
        "tenant_id": args.tenant_id,
        "plan": args.plan.upper(),
        "fingerprint": args.fingerprint.strip().upper(),
        "customer_name": args.customer or "",
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "expiry": exp,
        "revoked": False,
    }
    doc = {"payload": payload, "signature": sign_payload(priv_hex, payload), "server_public_key_hex": pub_hex}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    print(f"Wrote signed offline license file to {args.out}")


def main():
    parser = argparse.ArgumentParser(description="Seller License Key Generation & Management CLI")
    parser.add_argument("--db", default=DEFAULT_DB, help="Path to SQLite DB")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-keys", help="Generate seller Ed25519 keypair")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init_keys)

    p_issue = sub.add_parser("issue", help="Issue a new license key")
    p_issue.add_argument("--plan", required=True, choices=["TRIAL", "MONTHLY", "QUARTERLY", "YEARLY", "LIFETIME"])
    p_issue.add_argument("--customer", required=True)
    p_issue.add_argument("--shop", default="")
    p_issue.add_argument("--phone", default="")
    p_issue.add_argument("--email", default="")
    p_issue.add_argument("--fingerprint", default="")
    p_issue.add_argument("--expiry-days", type=int, default=None)
    p_issue.add_argument("--notes", default="")
    p_issue.set_defaults(func=cmd_issue)

    p_rev = sub.add_parser("revoke", help="Revoke an existing license key")
    p_rev.add_argument("--key", required=True)
    p_rev.set_defaults(func=cmd_revoke)

    p_list = sub.add_parser("list", help="List all licenses")
    p_list.set_defaults(func=cmd_list)

    p_exp = sub.add_parser("export", help="Export licenses to CSV")
    p_exp.add_argument("--out", default="licenses_export.csv")
    p_exp.set_defaults(func=cmd_export)

    p_off = sub.add_parser("sign-offline", help="Generate signed license.json for offline PC")
    p_off.add_argument("--key", required=True)
    p_off.add_argument("--tenant-id", default="default")
    p_off.add_argument("--plan", required=True)
    p_off.add_argument("--fingerprint", required=True)
    p_off.add_argument("--expiry-days", type=int, default=30)
    p_off.add_argument("--customer", default="")
    p_off.add_argument("--out", default="license.json")
    p_off.set_defaults(func=cmd_sign_offline)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
