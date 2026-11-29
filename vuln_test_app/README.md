# Vuln Test App — SQL Injection va Hardcoded Credentials

VulnScan-ML skanerini (hamda boshqa SAST/DAST vositalarini) sinash uchun **ataylab zaif**
qilingan namunaviy Flask ilovasi.

> ⚠️ **OGOHLANTIRISH.** Bu ilova ataylab zaif. Uni **faqat localhost'da**, o'quv va test
> maqsadida ishga tushiring. Internetga, umumiy tarmoqqa yoki ishlab chiqarish muhitiga
> **joylamang**.

## Ichidagi zaifliklar

### SQL Injection (CWE-89) — dinamik skaner uchun (Model 2)
| Endpoint | Parametr | Tavsif |
|---|---|---|
| `GET /search?q=` | `q` | `LIKE '%...%'` ichiga string konkatenatsiya |
| `GET /products?category=&sort=` | `sort`, `category` | filtr + `ORDER BY` (f-string) |
| `GET /user?id=` | `id` | raqamli parametr, qo'shtirnoqsiz |
| `POST /login` | `username`, `password` | autentifikatsiyani chetlab o'tish |

### Hardcoded Credentials (CWE-798) — statik skaner uchun (Model 1)
- `config/settings.py` — DB paroli, `SECRET_KEY`, AWS/Stripe/GitHub kalitlari, JWT, SMTP
- `config/database.ini` — prod DB va Redis parollari
- `app/db.py`, `app/main.py` — qattiq yozilgan kalitlar

## Ishga tushirish
```bash
pip install -r requirements.txt
python run.py            # http://127.0.0.1:5001
```

## VulnScan-ML bilan skanerlash
```bash
# Statik (hardcoded credentials): ilova papkasiga qarshi
python cli.py static /yo'l/vuln_test_app

# Dinamik (SQLi): ilova ishlab turganda
python cli.py dynamic http://127.0.0.1:5001 --endpoints /yo'l/vuln_test_app/endpoints.json --authorize
```

## Qo'lda sinash misollari (SQLi)
- `/search?q=' OR '1'='1' -- ` — barcha mahsulotlar qaytadi
- `/user?id=1 OR 1=1` — birinchi foydalanuvchi
- `/products?sort=price;--` — `ORDER BY` injektsiyasi
- `/login` da username = `admin' -- ` — parolsiz kirish

## Tuzilma
```
vuln_test_app/
├── app/
│   ├── main.py        # zaif Flask endpointlar (SQLi)
│   └── db.py          # SQLite baza + demo ma'lumotlar
├── config/
│   ├── settings.py    # hardcoded maxfiy ma'lumotlar (Python)
│   └── database.ini   # hardcoded parollar (ini)
├── endpoints.json     # dinamik skaner uchun tayyor konfiguratsiya
├── run.py             # ishga tushirish nuqtasi
└── requirements.txt
```
