# vuln_ml_project

Magistrlik dissertatsiyasi uchun ikki qism:

- **`vulnscan_ml/`** — ikki mashinali o'qitish modeli asosidagi zaiflik skaneri
  (SQL Injection, Default Credentials, IDOR, Hardcoded Credentials). Statik (SAST-ML)
  va dinamik (DAST-ML) modellar, Flask web-UI, CLI, Webhook/Slack/Telegram ogohlantirish.
  Batafsil: [`vulnscan_ml/README.md`](vulnscan_ml/README.md).

- **`vuln_test_app/`** — ataylab zaif (SQLi + Hardcoded) namunaviy Flask ilovasi,
  skanerni sinash uchun nishon. Batafsil: [`vuln_test_app/README.md`](vuln_test_app/README.md).

- **`default_creds_app/`** — standart (default) login/parol bilan kiradigan ataylab zaif
  ilova (admin/admin va h.k.), default-credential aniqlashni sinash uchun.
  Batafsil: [`default_creds_app/README.md`](default_creds_app/README.md).

- **`nosql_app/`** — NoSQL injection (MongoDB, `$ne` operator) aniqlashni sinash uchun
  ataylab zaif ilova. Batafsil: [`nosql_app/README.md`](nosql_app/README.md).

- **`hardcoded_app/`** — kodga qattiq yozilgan maxfiy ma'lumotlar (CWE-798) turli fayl
  turlariga (Python, YAML, .env, JS, HTML izohlari, .pem) joylashtirilган ataylab zaif
  loyiha. Batafsil: [`hardcoded_app/README.md`](hardcoded_app/README.md).

- **`auth_sqli_app/`** — autentifikatsiya ORTIDAGI SQLi (CWE-89) ni sinash uchun ataylab zaif
  ilova: SQLi faqat login ortidagi sahifalarda va ular bosh sahifaga bevosita bog'lanmagan,
  skaner login qilib crawl bilan topadi. Default hisob `admin/admin`.
  Batafsil: [`auth_sqli_app/README.md`](auth_sqli_app/README.md).

- **`idor_app/`** — IDOR / BOLA (CWE-639) aniqlashni sinash uchun ataylab zaif ilova: boshqa
  foydalanuvchining obyektlariga query (`/account?id=N`), yo'l (`/api/users/N`) va anonim
  (`/invoice?id=N`) orqali ruxsatsiz kirish. Default hisob `admin/admin`.
  Batafsil: [`idor_app/README.md`](idor_app/README.md).

## Tez boshlash
```bash
cd vulnscan_ml
pip install -r requirements.txt
python train.py          # modellarni o'qitish
python webapp/app.py      # web-UI: http://127.0.0.1:5000
```

> ⚠️ `vuln_test_app` va `vulnscan_ml/demo_app` ataylab zaif — faqat localhost'da,
> o'quv/test maqsadida ishlating.
