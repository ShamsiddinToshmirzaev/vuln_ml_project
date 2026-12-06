# NoSQL Injection Test App (MongoDB)

VulnScan-ML ning **NoSQL Injection** (CWE-943) aniqlashini sinash uchun ataylab zaif ilova.
MongoDB/Express uslubidagi zaiflikni taqlid qiladi: foydalanuvchi kiritmasi operator obyekt
(`$ne`, `$gt`, `$in`) sifatida qabul qilinadi va so'rov mantig'i buziladi.

> ⚠️ Faqat localhost'da, o'quv/test maqsadida.

## Zaiflik
- `POST /api/login` JSON `{"username":"admin","password":{"$ne":"x"}}` → autentifikatsiya chetlab o'tiladi.

## Ishga tushirish
```bash
pip install flask
python app.py          # http://127.0.0.1:5058
```

## Skanerlash
```bash
cd vulnscan_ml
python cli.py dynamic http://127.0.0.1:5058 --authorize --endpoints /yo'l/nosql_app/endpoints.json
```
Natija: **"NoSQL Injection (MongoDB) — TASDIQLANGAN"** (operator-injection, auth bypass).

## Qo'lda sinash
```bash
curl -X POST http://127.0.0.1:5058/api/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":{"$ne":"x"}}'
```
