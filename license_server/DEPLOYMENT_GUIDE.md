# License Server Deployment Guide (Free-Tier HTTPS)

## 1. Generate Seller Ed25519 Keypair (One Time)
Run locally:
```bash
cd license_server
python keygen_cli.py init-keys
```
Save the two printed values:
- **Private Key** → **ONLY** on the server as `LICENSE_PRIVATE_KEY_HEX` (never commit, never ship inside the `.exe`).
- **Public Key** → Paste into `config/app_config.json` → `embedded_public_key_hex` before compiling the client `.exe`.

## 2. Deploy on Render (Free Tier, Automatic HTTPS)
1. Push **only** the `license_server/` folder (plus `backend/crypto_utils.py` or copy it into `license_server/`) to a **private** GitHub repository.
2. In Render.com → **New Web Service** → connect repo → Root Directory: `license_server`.
3. Build command: `pip install -r requirements.txt`
4. Start command: `gunicorn server:app --bind 0.0.0.0:$PORT --workers 2`
5. Set Environment Variables:
   - `LICENSE_PRIVATE_KEY_HEX` = your Ed25519 private key hex
   - `SELLER_ADMIN_TOKEN` = strong random passphrase (32+ chars)
   - `PAYMENT_GATEWAY_PROVIDER` = `manual` (or `razorpay` / `cashfree` / `phonepe`)
   - Optional notifications:
     - `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`
     - `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `SELLER_NOTIFY_EMAIL`
     - `WHATSAPP_WEBHOOK_URL`, `WHATSAPP_API_TOKEN`, `SELLER_NOTIFY_WHATSAPP`
6. Note: Free Render disks are ephemeral on redeploy! For persistent SQLite without loss, either attach a small persistent disk, use Turso/PostgreSQL, or deploy on a low-cost VPS / PythonAnywhere (persistent disk).

## 3. Configure Client App
Update `config/app_config.json`:
```json
{
  "license_server_url": "https://your-service.onrender.com",
  "embedded_public_key_hex": "<YOUR_PUBLIC_KEY_HEX>",
  "seller_upi_id": "yourbusiness@okaxis",
  "seller_upi_name": "Your Software Brand",
  "payment_mode": "manual"
}
```

## 4. Access Seller Admin Dashboard
Open `https://your-service.onrender.com/admin` and enter your `SELLER_ADMIN_TOKEN`.

## 5. Schedule Automatic Renewal Reminders (7d & 1d)
Create a daily cron job (e.g., cron-job.org free tier or Render Cron Job):
```bash
curl -X POST https://your-service.onrender.com/api/admin/reminders/run \
  -H "X-Admin-Token: <SELLER_ADMIN_TOKEN>"
```

## 6. Switching from Manual UTR to Payment Gateway
1. Set `PAYMENT_GATEWAY_PROVIDER=razorpay` (or `cashfree` / `phonepe`) and set its webhook secret env var on the server.
2. Point the gateway webhook URL to `https://your-service.onrender.com/api/payments/webhook?provider=razorpay`.
3. Update `payment_mode` in `config/app_config.json` to `"gateway"`.
