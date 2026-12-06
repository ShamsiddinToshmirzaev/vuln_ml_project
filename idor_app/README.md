# IDOR / BOLA Test App

VulnScan-ML ning **IDOR (Insecure Direct Object Reference, CWE-639)** aniqlashini sinash uchun
ataylab zaif ilova. Bir foydalanuvchi (admin) sifatida kirib, BOSHQA foydalanuvchilarning
(id=2, 3) shaxsiy obyektlariga ruxsatsiz kirish mumkin.

> ⚠️ Faqat localhost'da, o'quv/test maqsadida.

## Zaifliklar
- **Query IDOR** (login ortida): `GET /account?id=N` → N-foydalanuvchi profili (email, telefon, balance).
  Egalik tekshiruvi yo'q — har qanday `id` ni ko'rish mumkin.
- **Path IDOR** (login ortida): `GET /api/users/N` → N-foydalanuvchi JSON ma'lumoti.
- **Broken access** (anonim): `GET /invoice?id=N` → login talab qilmaydi, sessiyasiz ham ochiladi.

Default hisob: `admin/admin` (skaner 1-bosqichda topadi, 2-bosqichda login qilib IDOR'ni topadi).

## Qanday aniqlanadi (tasdiqlash usullari)
Skaner har bir obyektga o'z id'si va qo'shni id'lar bilan murojaat qilib, quyidagilarни solishtiradi:
begona-obyekt, rad-etilmagan (403 emas), haqiqiy-ma'lumot (mavjud-emas ID'dan farq),
**maxfiy-maydon** (o'zinikida yo'q email/telefon/balance), **egalik-farqi** (owner/username
qiymati boshqa), **autentifikatsiyasiz-kirish** (sessiyasiz ham ochildi). Tasdiq uchun obyekt
ochilishi + kamida bitta KUCHLI dalil (maxfiy-maydon / egalik-farqi / autentifikatsiyasiz-kirish) kerak.

## Ishga tushirish
```bash
pip install flask
python app.py          # http://127.0.0.1:5020
```

## Skanerlash (to'liq avtomatik)
```bash
cd ../vulnscan_ml
python cli.py dynamic http://127.0.0.1:5020 --authorize
```
Skaner `admin/admin` bilan kiradi, `/dashboard` dagi son id'li havolalardan IDOR nomzodlarini
aniqlaydi va `/account`, `/api/users/N`, `/invoice` dagi IDOR'ni tasdiqlaydi.
