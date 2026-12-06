# Default-Creds Test App

VulnScan-ML ning **Default Credentials** (CWE-1392) aniqlashini sinash uchun ataylab zaif ilova.

> ⚠️ Faqat **localhost**da, o'quv/test maqsadida. Internetga joylamang.

## Zaifliklar
- Standart hisoblar: `admin/admin`, `administrator/password`, `tomcat/tomcat`, `user/user`, `guest/guest`
- Brute-force himoyasi **yo'q** (urinishlar cheklanmaydi, lockout yo'q)
- Parollar ochiq (plaintext) saqlanadi

## Ishga tushirish
```bash
pip install flask
python app.py          # http://127.0.0.1:5003
```

## Skanerlash (VulnScan-ML)
```bash
# wordlist (ichki default_creds.txt) bilan
python cli.py dynamic http://127.0.0.1:5003 --authorize --endpoints /yo'l/default_creds_app/endpoints.json

# wordlist + brute-force bilan
python cli.py dynamic http://127.0.0.1:5003 --authorize --brute --endpoints /yo'l/default_creds_app/endpoints.json
```
Natijada `admin/admin` kabi standart hisob topilib, **"Standart (default) login/parol — TASDIQLANGAN"** chiqishi kerak.

## Qo'lda sinash
`/login` → `admin` / `admin` → Dashboard ("Welcome, admin! Rol: admin") ochiladi.
