"""Automated renewal reminder dispatcher (7 days and 1 day before expiry)."""

import sqlite3
from datetime import datetime, timezone

from notifier import build_whatsapp_link, send_email, send_whatsapp_webhook


def run_renewal_reminders(conn: sqlite3.Connection, dry_run: bool = False) -> list:
    """Find active non-lifetime licenses expiring in ~7 days or ~1 day and dispatch reminders."""
    now = datetime.now(timezone.utc)
    rows = conn.execute(
        """
        SELECT license_key, plan_code, shop_name, customer_name, phone, email, expires_at
        FROM licenses
        WHERE status = 'active' AND plan_code != 'LIFETIME' AND expires_at IS NOT NULL
        """
    ).fetchall()

    dispatched = []
    for r in rows:
        try:
            exp = datetime.fromisoformat(r["expires_at"].replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
        except Exception:
            continue

        days_left = (exp - now).total_seconds() / 86400.0
        if 0 < days_left <= 1.5:
            rtype = "1_day"
        elif 6.0 <= days_left <= 7.5:
            rtype = "7_day"
        else:
            continue

        shop = r["shop_name"] or r["customer_name"] or "Valued Customer"
        msg = (
            f"Hello {shop},\n\n"
            f"Reminder: Your {r['plan_code']} billing software license expires on "
            f"{exp.strftime('%d/%m/%Y')} ({max(1, int(round(days_left)))} day(s) left).\n"
            f"Please open the app -> License -> Renew Now to avoid interruption.\n\n"
            f"Thank you!"
        )

        # WhatsApp channel
        if r["phone"]:
            already = conn.execute(
                "SELECT 1 FROM reminders_sent WHERE license_key=? AND reminder_type=? AND channel='whatsapp'",
                (r["license_key"], rtype),
            ).fetchone()
            if not already:
                sent_ok = False if dry_run else send_whatsapp_webhook(r["phone"], msg)
                wa_link = build_whatsapp_link(r["phone"], msg)
                dispatched.append({
                    "license_key": r["license_key"],
                    "shop_name": shop,
                    "reminder_type": rtype,
                    "channel": "whatsapp",
                    "auto_sent": sent_ok,
                    "wa_link": wa_link,
                })
                if sent_ok:
                    conn.execute(
                        "INSERT OR IGNORE INTO reminders_sent (license_key, reminder_type, channel, sent_at) VALUES (?, ?, 'whatsapp', ?)",
                        (r["license_key"], rtype, now.isoformat()),
                    )

        # Email channel
        if r["email"]:
            already = conn.execute(
                "SELECT 1 FROM reminders_sent WHERE license_key=? AND reminder_type=? AND channel='email'",
                (r["license_key"], rtype),
            ).fetchone()
            if not already:
                sent_ok = False if dry_run else send_email(
                    r["email"],
                    f"Renewal Reminder: {shop} ({max(1, int(round(days_left)))} day(s) left)",
                    msg,
                )
                dispatched.append({
                    "license_key": r["license_key"],
                    "shop_name": shop,
                    "reminder_type": rtype,
                    "channel": "email",
                    "auto_sent": sent_ok,
                })
                if sent_ok:
                    conn.execute(
                        "INSERT OR IGNORE INTO reminders_sent (license_key, reminder_type, channel, sent_at) VALUES (?, ?, 'email', ?)",
                        (r["license_key"], rtype, now.isoformat()),
                    )

    if not dry_run:
        conn.commit()
    return dispatched
