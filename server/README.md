# DOKTRIN-AI PRO — automatische Lizenz-Auslieferung (PayPal IPN)

Ein winziger Web-Service: PayPal meldet jede abgeschlossene Spende → er signiert
einen Ed25519-Lizenzschlüssel (gleiches Schema, das die App verifiziert) → mailt
ihn an den Spender. So wird aus „pay what you want" automatisch eine PRO-Freischaltung.

## 1. Voraussetzungen
- Der **private Signatur-Schlüssel** (`license_signing_key.pem`) — erzeugt mit
  `python -m modules.licensing keygen`. Auf den Server kopieren, nur für den
  Service-User lesbar (`chmod 600`). *Sicherheit:* wer ihn besitzt, kann PRO-Keys
  prägen; die Maschine absichern. (Du kannst einen eigenen Schlüssel nur für den
  Server verwenden.)
- Ein SMTP-Konto zum Mailversand (eigenes Postfach, SendGrid, Mailgun, …).
- Ein Host mit öffentlicher HTTPS-URL (Fly.io, Render, kleiner VPS, …). PayPal muss
  ihn erreichen.

## 2. Konfigurieren (Env)
```bash
export PAYPAL_ENV=live                      # oder sandbox zum Testen
export PAYPAL_RECEIVER_EMAIL=du@paypal.com  # muss zum Spendenkonto passen
export SIGNING_KEY_PATH=/srv/doktrin/license_signing_key.pem
export MIN_AMOUNT=0                          # z. B. 1 für Mindestspende
export SMTP_HOST=smtp.example.com SMTP_PORT=587 SMTP_USER=apikey SMTP_PASS=***
export MAIL_FROM="DOKTRIN-AI <noreply@dein-host>"
export PROCESSED_FILE=/var/lib/doktrin-ai/processed.txt
```

## 3. Starten
```bash
pip install -r server/requirements.txt
gunicorn -w 2 -b 0.0.0.0:8000 "license_server:create_app()"   # aus server/ heraus
# oder: python server/license_server.py   (nur Dev)
```
Hinter HTTPS stellen (Caddy/Nginx/Plattform). Health-Check: `GET /health`.

## 4. PayPal darauf zeigen
- PayPal → Kontoeinstellungen → **Benachrichtigungen → Instant Payment
  Notifications** → aktivieren, IPN-URL auf `https://dein-host/paypal/ipn` setzen.
- (Optional) `notify_url=https://dein-host/paypal/ipn` am Donate-Button ergänzen.

## 5. Testen
Erst **sandbox** (`PAYPAL_ENV=sandbox`, SMTP-Test-Inbox), eine Sandbox-Spende
auslösen, prüfen dass die Mail ankommt und der Key in der App aktiviert. Dann auf
`live` umstellen.

## Hinweise
- Idempotent: jede PayPal-`txn_id` wird genau einmal verarbeitet (`PROCESSED_FILE`).
- Der Service gibt PayPal nie einen Fehler zurück (immer 200), damit kein Retry-Spam.
- Moderne Alternative: PayPal REST **Webhooks** (signatur-verifiziert). IPN wird hier
  genutzt, weil es direkt mit gehosteten *Donate*-Buttons am wenigsten Setup braucht.
