"""Seller & customer notifications via Telegram Bot, SMTP Email, and WhatsApp links/webhook."""

import os
import smtplib
import urllib.parse
from email.message import EmailMessage
from typing import Optional

import requests


def send_telegram(message: str) -> bool:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
    if not token or not chat_id:
        return False
    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": message, "parse_mode": "Markdown"},
            timeout=8,
        )
        return resp.ok
    except Exception as e:
        print(f"WARNING: Telegram notify failed: {e}")
        return False


def send_email(to_addr: str, subject: str, body: str) -> bool:
    host = os.environ.get("SMTP_HOST", "")
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "")
    password = os.environ.get("SMTP_PASS", "")
    sender = os.environ.get("SMTP_FROM", user)
    if not host or not user or not password or not to_addr:
        return False
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = sender
        msg["To"] = to_addr
        msg.set_content(body)
        with smtplib.SMTP(host, port, timeout=10) as server:
            server.starttls()
            server.login(user, password)
            server.send_message(msg)
        return True
    except Exception as e:
        print(f"WARNING: Email notify failed: {e}")
        return False


def send_whatsapp_webhook(phone: str, message: str) -> bool:
    """Optional WhatsApp Business API webhook (Interakt/WATI/Meta Cloud API/custom bridge)."""
    webhook_url = os.environ.get("WHATSAPP_WEBHOOK_URL", "")
    api_token = os.environ.get("WHATSAPP_API_TOKEN", "")
    if not webhook_url or not phone:
        return False
    try:
        headers = {"Content-Type": "application/json"}
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"
        resp = requests.post(
            webhook_url,
            json={"phone": phone, "message": message},
            headers=headers,
            timeout=8,
        )
        return resp.ok
    except Exception as e:
        print(f"WARNING: WhatsApp webhook failed: {e}")
        return False


def build_whatsapp_link(phone: str, message: str) -> str:
    digits = "".join(ch for ch in str(phone or "") if ch.isdigit()).lstrip("0")
    if len(digits) == 10 and not digits.startswith("91"):
        digits = "91" + digits
    return f"https://wa.me/{digits}?text={urllib.parse.quote(message)}"


def notify_seller_payment_submitted(payment: dict):
    msg = (
        f"*New Payment Submitted!*\n"
        f"Plan: {payment.get('plan_code')}\n"
        f"Amount: Rs. {payment.get('amount')}\n"
        f"UTR: `{payment.get('utr')}`\n"
        f"Ref: `{payment.get('reference_code')}`\n"
        f"Shop: {payment.get('shop_name', '-')}\n"
        f"Phone: {payment.get('phone', '-')}\n\n"
        f"Approve in Admin Dashboard to auto-extend license."
    )
    send_telegram(msg)
    seller_email = os.environ.get("SELLER_NOTIFY_EMAIL", "")
    if seller_email:
        send_email(seller_email, f"New Payment: {payment.get('plan_code')} Rs.{payment.get('amount')}", msg.replace("*", "").replace("`", ""))
    seller_wa = os.environ.get("SELLER_NOTIFY_WHATSAPP", "")
    if seller_wa:
        send_whatsapp_webhook(seller_wa, msg)


def notify_customer_approved(payment: dict, new_expiry: Optional[str], license_key: str):
    expiry_txt = new_expiry[:10] if new_expiry else "LIFETIME"
    msg = (
        f"Your payment of Rs. {payment.get('amount')} for {payment.get('plan_code')} has been approved!\n"
        f"License Key: {license_key}\n"
        f"Valid Until: {expiry_txt}\n\n"
        f"Open your billing software and click 'Refresh Status' to unlock immediately."
    )
    if payment.get("email"):
        send_email(payment["email"], "Payment Approved — License Extended", msg)
    if payment.get("phone"):
        send_whatsapp_webhook(payment["phone"], msg)
