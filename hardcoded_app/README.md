# Hardcoded Credentials Test App

VulnScan-ML ning **Hardcoded Credentials** (CWE-798) aniqlashini sinash uchun ataylab zaif
loyiha. Maxfiy ma'lumotlar turli fayl turlariga va joylarga joylashtirilgan:

| Fayl | Nima bor |
|------|----------|
| `config/settings.py` | DB parol, SECRET_KEY, JWT, API_KEY, AWS kaliti, SMTP, ulanish satrlari |
| `config/database.yml` | YAML'да ochiq parollar, DB/Redis ulanish satrlari |
| `.env.example` | `KEY=value` ko'rinishidagi maxfiylar |
| `static/app.js` | JavaScriptда API kaliti, Bearer token, **izohда** AWS kaliti |
| `templates/index.html` | **HTML izohларида** (`<!-- -->`) parol/ulanish satri, `<script>` ichida token |
| `keys/server_key.pem` | Private key namunasi (`-----BEGIN RSA PRIVATE KEY-----`) |

> ⚠️ Barcha maxfiy qiymatlar **soxta** (namuna). Faqat o'quv/test maqsadida.

## Skanerlash (VulnScan-ML)
```bash
cd vulnscan_ml
python cli.py static /yo'l/hardcoded_app --out reports/hardcoded.html
```
Natijada har bir maxfiy ma'lumot — `.py`, `.yml`, `.env`, `.js`, `.html` (izohlar ichidan ham)
va `.pem` fayllaridан — topilishi kerak. Imzo asosida topilganlar `Signature (<tur>)` deb,
ML topганlar `Model 1 (Statik, LogReg)` deb belgilanadi.

## Kutilayotgan topilmalar (namunalar)
- AWS Access Key ID (settings.py, .env, va **js/html izohларида**)
- URL bilan ulanish-satri (postgres://..:..@, redis://..) — settings.py, database.yml, js
- Private Key (keys/server_key.pem)
- JSON Web Token (JWT) va Authorization Basic/Bearer (html, js)
- Qattiq yozilgan parol/kalit — SECRET_KEY, JWT_SECRET, API_KEY, SMTP_PASSWORD, DB_PASSWORD
