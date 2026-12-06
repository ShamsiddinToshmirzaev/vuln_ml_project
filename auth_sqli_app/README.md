# Authenticated SQLi Test App (login ortidagi SQLi + crawl)

VulnScan-ML ning **avtomatik 2 bosqichli autentifikatsiyali skanini** sinash uchun ataylab zaif
ilova. SQLi (CWE-89) **faqat login ortidagi** sahifalarda bo'lib, ular bosh sahifaga bevosita
bog'lanmagan — shuning uchun skaner avval login qilib, so'ng `/dashboard` dan boshlab **rekursiv
crawl** qilib topishi shart.

> ⚠️ Faqat localhost'da, o'quv/test maqsadida. Internetga/productionga joylamang.

## Zaifliklar
- **Default hisob:** `admin/admin` (yana `user/user`). 1-bosqichda (login'siz) topiladi.
- **SQLi (GET):** `/order?id=` — `/dashboard → /orders → /order?id=1` havolalari orqali (crawl 2 qavat).
- **SQLi (POST):** `/invoices` formasidagi `q` maydoni.
- Ommaviy (login'siz) sahifalarda SQLi **yo'q** — faqat sessiya bilan ko'rinadi.

## Ishga tushirish
```bash
pip install flask
python app.py          # http://127.0.0.1:5010
```

## Skanerlash (to'liq avtomatik — hech narsa bermasdan)
```bash
cd ../vulnscan_ml
python cli.py dynamic http://127.0.0.1:5010 --authorize
```
Skaner 1-bosqichda `admin/admin` ni topadi, 2-bosqichda **o'zi login qilib** login ortidagi
`/order?id=` va `/invoices (POST q)` SQLi zaifliklarini crawl bilan topadi.

Taqqoslash uchun (faqat 1-bosqich — login ortidagi SQLi topilmaydi):
```bash
python cli.py dynamic http://127.0.0.1:5010 --authorize --no-auto-auth
```

Yoki endpointlarni aniq berib (`endpoints.json`) — ulardagi SQLi ham login bilan tekshiriladi:
```bash
python cli.py dynamic http://127.0.0.1:5010 --authorize \
  --login-url /login --login-user admin --login-pass admin \
  --endpoints ../auth_sqli_app/endpoints.json
```
