"""Pluggable payment gateway abstraction (Manual UTR, Razorpay, Cashfree, PhonePe Business).

Swap provider via environment variable `PAYMENT_GATEWAY_PROVIDER`:
  manual | razorpay | cashfree | phonepe
"""

import base64
import hashlib
import hmac
import json
import os
from typing import Optional, Tuple


class BasePaymentGateway:
    name = "base"

    def verify_webhook(self, raw_body: bytes, headers: dict) -> Tuple[bool, Optional[dict]]:
        raise NotImplementedError


class ManualGateway(BasePaymentGateway):
    name = "manual"

    def verify_webhook(self, raw_body: bytes, headers: dict) -> Tuple[bool, Optional[dict]]:
        return False, None


class RazorpayGateway(BasePaymentGateway):
    """Razorpay webhook verification using HMAC-SHA256 (`X-Razorpay-Signature`)."""

    name = "razorpay"

    def __init__(self, webhook_secret: Optional[str] = None):
        self.webhook_secret = webhook_secret or os.environ.get("RAZORPAY_WEBHOOK_SECRET", "")

    def verify_webhook(self, raw_body: bytes, headers: dict) -> Tuple[bool, Optional[dict]]:
        if not self.webhook_secret:
            return False, None
        sig = headers.get("X-Razorpay-Signature") or headers.get("x-razorpay-signature", "")
        expected = hmac.new(self.webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return False, None
        data = json.loads(raw_body.decode("utf-8"))
        event = data.get("event", "")
        if event not in ("payment.captured", "order.paid"):
            return True, None
        entity = ((data.get("payload") or {}).get("payment") or {}).get("entity") or {}
        notes = entity.get("notes") or {}
        return True, {
            "provider": self.name,
            "gateway_payment_id": entity.get("id", ""),
            "reference_code": notes.get("reference_code", ""),
            "amount": float(entity.get("amount", 0)) / 100.0,
            "currency": entity.get("currency", "INR"),
            "status": "paid",
            "plan_code": notes.get("plan_code", ""),
            "license_key": notes.get("license_key", ""),
            "tenant_id": notes.get("tenant_id", ""),
            "fingerprint": notes.get("fingerprint", ""),
            "phone": entity.get("contact", ""),
            "email": entity.get("email", ""),
        }


class CashfreeGateway(BasePaymentGateway):
    """Cashfree webhook signature verification (`x-webhook-timestamp` + `x-webhook-signature`)."""

    name = "cashfree"

    def __init__(self, webhook_secret: Optional[str] = None):
        self.webhook_secret = webhook_secret or os.environ.get("CASHFREE_WEBHOOK_SECRET", "")

    def verify_webhook(self, raw_body: bytes, headers: dict) -> Tuple[bool, Optional[dict]]:
        if not self.webhook_secret:
            return False, None
        sig = headers.get("x-webhook-signature") or headers.get("X-Webhook-Signature", "")
        ts = headers.get("x-webhook-timestamp") or headers.get("X-Webhook-Timestamp", "")
        signed_payload = (ts + raw_body.decode("utf-8")).encode("utf-8")
        digest = hmac.new(self.webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256).digest()
        expected = base64.b64encode(digest).decode("ascii")
        if not hmac.compare_digest(expected, sig):
            return False, None
        data = json.loads(raw_body.decode("utf-8"))
        if data.get("type") != "PAYMENT_SUCCESS_WEBHOOK":
            return True, None
        order = (data.get("data") or {}).get("order") or {}
        payment = (data.get("data") or {}).get("payment") or {}
        tags = order.get("order_tags") or {}
        return True, {
            "provider": self.name,
            "gateway_payment_id": str(payment.get("cf_payment_id", "")),
            "reference_code": order.get("order_id", ""),
            "amount": float(payment.get("payment_amount", 0)),
            "currency": payment.get("payment_currency", "INR"),
            "status": "paid",
            "plan_code": tags.get("plan_code", ""),
            "license_key": tags.get("license_key", ""),
            "tenant_id": tags.get("tenant_id", ""),
            "fingerprint": tags.get("fingerprint", ""),
            "phone": (data.get("data") or {}).get("customer_details", {}).get("customer_phone", ""),
            "email": (data.get("data") or {}).get("customer_details", {}).get("customer_email", ""),
        }


class PhonePeGateway(BasePaymentGateway):
    """PhonePe Business webhook checksum verification (`X-VERIFY`)."""

    name = "phonepe"

    def __init__(self, salt_key: Optional[str] = None, salt_index: str = "1"):
        self.salt_key = salt_key or os.environ.get("PHONEPE_SALT_KEY", "")
        self.salt_index = salt_index or os.environ.get("PHONEPE_SALT_INDEX", "1")

    def verify_webhook(self, raw_body: bytes, headers: dict) -> Tuple[bool, Optional[dict]]:
        if not self.salt_key:
            return False, None
        x_verify = headers.get("X-VERIFY") or headers.get("x-verify", "")
        payload = json.loads(raw_body.decode("utf-8"))
        b64_resp = payload.get("response", "")
        checksum = hashlib.sha256((b64_resp + self.salt_key).encode("utf-8")).hexdigest() + f"###{self.salt_index}"
        if not hmac.compare_digest(checksum, x_verify):
            return False, None
        decoded = json.loads(base64.b64decode(b64_resp).decode("utf-8"))
        if decoded.get("code") != "PAYMENT_SUCCESS":
            return True, None
        data = decoded.get("data") or {}
        return True, {
            "provider": self.name,
            "gateway_payment_id": data.get("transactionId", ""),
            "reference_code": data.get("merchantTransactionId", ""),
            "amount": float(data.get("amount", 0)) / 100.0,
            "currency": "INR",
            "status": "paid",
            "plan_code": "",
            "license_key": "",
            "tenant_id": "",
            "fingerprint": "",
        }


def get_gateway(provider: Optional[str] = None) -> BasePaymentGateway:
    p = (provider or os.environ.get("PAYMENT_GATEWAY_PROVIDER", "manual")).strip().lower()
    if p == "razorpay":
        return RazorpayGateway()
    if p == "cashfree":
        return CashfreeGateway()
    if p == "phonepe":
        return PhonePeGateway()
    return ManualGateway()
