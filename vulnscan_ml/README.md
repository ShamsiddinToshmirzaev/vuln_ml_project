# VulnScan-ML — ikki mashinali o'qitish modeli asosidagi zaiflik skaneri

**Magistrlik dissertatsiyasi uchun dasturiy ta'minot.**
Tizim to'rtta zaiflik sinfini aniqlaydi va ular haqida hisobot beradi:

| Zaiflik | CWE | Qaysi model aniqlaydi |
|---|---|---|
| SQL Injection | CWE-89 | Model 1 (statik) va Model 2 (dinamik) |
| Hardcoded Credentials (kodga qattiq yozilgan maxfiy ma'lumot) | CWE-798 | Model 1 (statik) |
| Default Credentials (standart login/parol) | CWE-1392 | Model 2 (dinamik) |
| IDOR (Insecure Direct Object Reference) | CWE-639 | Model 2 (dinamik) |

Dissertatsiyaning markaziy g'oyasi — zaifliklarni **ikki mustaqil ML model** bilan,
ikki xil nuqtai nazardan aniqlash:

* **Model 1 — statik tahlil (SAST-ML):** manba kodni bajarmasdan, satrma-satr tahlil qiladi.
* **Model 2 — dinamik tahlil (DAST-ML):** ishlab turgan web-ilovaga zondlar yuborib,
  javoblardagi anomaliyani tahlil qiladi.

---

## 1. Arxitektura

```
                       ┌──────────────────────────────┐
   manba kod  ───────► │  MODEL 1 — StaticModel        │ ──► safe / sqli / hardcoded
   (.py .php .java …)   │  TF-IDF(char+token) + 15 belgi │
                       │  Logistic Regression          │
                       └──────────────────────────────┘

                       ┌──────────────────────────────┐
   jonli ilova ──zond─►│  MODEL 2 — DynamicModel       │ ──► normal / sqli /
   (HTTP so'rovlar)     │  17 ta javob-farq belgisi      │      default_credential / idor
                       │  Random Forest                │
                       └──────────────────────────────┘
                                   │
                                   ▼
             Topilmalar (Finding) → JSON / HTML hisobot + Flask web-UI
```

### Model 1 — statik (SAST-ML)
Har bir kod satri uchun belgilar:
- **TF-IDF** — belgi n-gramlari (2–5, `char_wb`) + token n-gramlari (1–2). Satr literallari
  normallashtiriladi: maxfiy qiymatlar mazmuni entropiya bo'yicha `STRHI/STRLO` teglariga
  almashtiriladi, shunda model aniq parol matniga emas, **kod tuzilmasiga** o'rganadi.
- **15 ta qo'lda tuzilgan belgi:** literal entropiyasi, SQL kalit so'zlari, satr
  konkatenatsiyasi (`+`, `.format`, f-string), parametrlangan so'rov belgisi (`?`, `%s`),
  maxfiy nomlar (`password`, `api_key`…), muhit o'zgaruvchisi chaqiruvi (`os.environ`,
  `getenv`, `${VAR}`), mashhur kalit formatlari (AWS `AKIA…`, GitHub `ghp_…`),
  o'rin-egallovchi (placeholder) qiymatlar, `def/decorator` qatori, HTML literal va h.k.

### Model 2 — dinamik (DAST-ML)
Skaner har bir tekshiruv nuqtasi uchun **uchta javob** yig'adi: `base` (zararsiz qiymat),
`probe` (tekshiruv qiymati) va `alt` (nazorat qiymati). 17 ta belgi shulardan hisoblanadi:
javoblar o'xshashligi (`SequenceMatcher`), status kodlar farqi, javob uzunligi nisbati,
SQL xato matnining paydo bo'lishi, muvaffaqiyat/muvaffaqiyatsizlik kalit so'zlari, yangi
sessiya cookie, redirect, javob vaqti farqi (vaqtga asoslangan SQLi uchun), boshqa
foydalanuvchi obyektining belgisi (IDOR uchun).

> Muhim: o'qitish va real skanerlashda **aynan bir xil** belgi-ajratish funksiyasi
> (`vulnscan/features.py`) ishlatiladi — bu modelning jonli ilovada ham ishlashini ta'minlaydi.

---

## 2. Natijalar

O'qitish `python train.py` orqali bajariladi (datasetlar avtomatik yaratiladi).
Barcha raqamlar `reports/metrics.json` faylidan olingan; grafiklar `reports/` da (`cm_static.png`,
`cm_dynamic.png`, `feature_importance_dynamic.png`).

### Model 1 — statik
| Algoritm | F1-macro (test) |
|---|---|
| **Logistic Regression (asosiy)** | **1.000** |
| Linear SVC | 1.000 |
| Random Forest | 0.993 |
| Regex baseline (an'anaviy) | 0.644 |

- 5-fold CV F1-macro: **0.9988 ± 0.0010** (6000 namuna)
- **Mustaqil, qo'lda yozilgan test** (73 satr, shablonlardan tashqari, 5 til):
  **ML F1 = 0.987** vs Regex baseline 0.676.

### Model 2 — dinamik
| Algoritm | F1-macro (test) |
|---|---|
| **Random Forest (asosiy)** | **0.9994** |
| Gradient Boosting | 0.9987 |
| Logistic Regression | 0.9956 |
| Rule baseline (an'anaviy) | 0.635 |

- 5-fold CV F1-macro: **0.9985 ± 0.0013** (8000 kuzatuv)
- Eng muhim belgilar: `foreign_marker` (IDOR), `sim_probe_alt`, `fail_kw`, `probe_sqli`.

### Skaner darajasidagi baholash (`benchmark.py`)
Jonli ilovalarga qarshi:
- **Zaif ilova** (`demo_app/vulnerable_app.py`): aniqlash darajasi **3/3 = 100%**.
- **Xavfsiz ilova** (`demo_app/secure_app.py`): **0 ta noto'g'ri ishorat**.

> Ikkala modelda ham ML yondashuv an'anaviy qoidaga (regex/signature) asoslangan
> yondashuvdan sezilarli ustun — dissertatsiyaning asosiy xulosasi.

---

### NoSQL Injection (MongoDB) — qo'shimcha sinf
SQLi'dan tashqari **NoSQL injection** (CWE-943) ham aniqlanadi: MongoDB/Express ilovalarida
foydalanuvchi kiritmasi operator obyekt (`$ne`, `$gt`, `$in`) sifatida qabul qilinsa, so'rov
mantig'i buziladi (masalan autentifikatsiyani chetlab o'tish). Endpoint turi `nosqli`:
```bash
python cli.py dynamic http://127.0.0.1:5058 --authorize \
  --endpoints nosql_app/endpoints.json
```
Tekshiruv: operator-injection (`$ne` vs `$eq` javob farqi, auth bypass) va error-based
(Mongo/JS xatosi). Test-ilova: `nosql_app/`.

### Dinamik SQLi — injektsiya nuqtalari, auto-discovery, DBMS/WAF, PoC
- **Injektsiya nuqtalari:** URL (GET) parametridan tashqari **POST tana**, **JSON tana** maydoni
  va **HTTP sarlavha** (Cookie, User-Agent, X-Forwarded-For va h.k.). Endpoint config'da:
  `{"type":"sqli","path":"/api","param":"name","where":"json"}` (`where`: query|body|json|header).
- **Rekursiv crawl (parametrlarni avtomatik topish):** endpoint berilmasa, skaner saytни
  **bir necha qavat (BFS, depth=2)** kezib, ichki sahifalardagi formalar va `?a=1` query
  parametrlarini ham topadi (bosh sahifadagina emas).
- **Butun-sayt sqlmap crawl:** har dinamik skan natijasiga tayyor `sqlmap --crawl=2 --forms`
  buyrug'i qo'shiladi (mustaqil chuqur tekshirish uchun). CLI'da `--sqlmap-crawl [DEPTH]` bilan
  skaner uni o'zi ishga tushiradi (sekin).
- **Avtomatik ikki bosqichli autentifikatsiyali crawl:** skaner avval **login QILMASDAN**
  (1-bosqich) umumiy sahifalarni tekshiradi. So'ng, agar autentifikatsiya mavjud bo'lsa, o'zi
  sessiya ochib **login ORTIDAGI himoyalangan sahifalarni** qayta crawl/skan qiladi (2-bosqich).
  Autentifikatsiya manbai avtomatik tanlanadi: (a) berilgan `--cookie`, (b) berilgan
  `--login-url/--login-user/--login-pass`, yoki (c) **1-bosqichda topilgan default hisob**
  (masalan `admin/admin`) — hech narsa bermasangiz ham skaner topgan hisob bilan login qilib,
  login'dan keyingi qo'nish sahifasidan (masalan `/dashboard`) crawl'ni davom ettiradi.
  Statistikada `1-bosqich topilmalar`, `autentifikatsiya` (cookie/login/discovered) va
  `2-bosqich (login ortida) topilmalar` ko'rsatiladi; login ortida topilganlar `bosqich`
  belgisi bilan ajratiladi. 2-bosqichni o'chirish: `--no-auto-auth`.
  Web-UI'da dinamik formaдagi "🔐 Autentifikatsiya" bo'limida (to'ldirish ixtiyoriy).
- **Samaradorlik (optimallashtirish):** 2-bosqich faqat login ORTIDA yangi ochilgan
  endpointlarни tekshiradi (ommaviylar 1-bosqichda tekshirilgan, natija auth'ga bog'liq emas);
  login/NoSQL qayta zondlash o'tkazib yuboriladi; crawler `logout`/`signout` havolalarини
  kezmaydi (sessiya saqlanadi). Natijada takroriy ish ~40% ga kamaydi (bir xil topilmalar bilan).
- **DBMS fingerprint:** orqa baza turi (MySQL/PostgreSQL/SQLite/MSSQL/Oracle) xato matnidan aniqlanadi.
- **WAF aniqlash:** payload bloklansa (403/406/429 yoki "mod_security/cloudflare/blocked") belgilanadi.
- **WAF bypass — sqlmap tamperlari:** WAF aniqlanganda uning turi (cloudflare, modsecurity,
  incapsula, akamai, sucuri, f5, aws-waf, wordfence) aniqlanadi va **DBMS + WAF'ga mos tamper
  skriptlari** tavsiya etiladi. Har bir topilmaga tayyor bypass buyrug'i qo'shiladi:
  `sqlmap ... --tamper=<...> --level=5 --risk=3 --random-agent --delay=1` (va butun-sayt crawl
  uchun ham tamper variantи). `--use-sqlmap` bilan ichki sqlmap ham WAF'da tamperlar bilan
  ishga tushadi. Masalan cloudflare + SQLite uchun:
  `--tamper=space2comment,charencode,randomcase,charunicodeencode,between`.
- **PoC (takrorlash) curl:** har tasdiqlangan SQLi uchun tayyor `curl` buyrug'i hisobotда.
- **Payload wordlist:** `wordlists/sqli_payloads.txt` — error-based tekshiruv bu payloadlar bilan
  kengaytiriladi (faylni to'ldirib ko'paytirish mumkin).

### SQLi ko'p-texnikali tasdiqlash (confirmation)
Dinamik skanда ML model (Model 2) shubha qilgач, zaiflik **to'rtta mustaqil, deterministik
texnika** bilan qayta tekshiriladi va kamida bittasi tasdiqlasa **"SQL Injection — TASDIQLANGAN"**
deyiladi:
- **error-based** — buzuq so'rov SQL xato matnini chiqaradimi (MySQL/PostgreSQL/Oracle/SQLite/MSSQL),
- **boolean-based** — rost-shart va yolg'on-shart javoblari izchil farq qiladimi,
- **union-based** — `UNION SELECT` orqali yuborilgan marker javobда aks etadimi (ustun sonini ham topadi),
- **time-based** — shartli `SLEEP()`/`pg_sleep()`/`WAITFOR` javobni sekinlashtiradimi (ko'r/blind SQLi).

Bu qatlam ikki tomonlama foyda beradi: (1) heuristik ML bashoratини aniq dalil bilan
**tasdiqlaydi** (noto'g'ri ishoratни kamaytiradi), (2) ML o'tkazib yuborgan holatlarni ham
**ushlaydi** (qamrovни oshiradi). Xavfsiz (parametrlangan) ilovaда hech biri yonmaydi.
O'chirish: `--no-verify`.

Qo'shimcha: tashqi vosita **sqlmap** bilan ham tasdiqlash — **default yoqilgan** (aniqroq,
lekin sekinroq; sqlmap o'rnatilgan bo'lsin, aks holda jim o'tkazib yuboriladi):
```bash
pip install sqlmap
python cli.py dynamic http://127.0.0.1:5001 --authorize            # sqlmap bilan (default)
python cli.py dynamic http://127.0.0.1:5001 --authorize --no-sqlmap # sqlmapsiz (tezroq)
```
Web-UI'da dinamik forma ostidagi "sqlmap bilan ham tasdiqlash" katagi (default belgilangan).

**Wordlist va brute-force:** default-cred aniqlash wordlist asosida ishlaydi:
- Ichki `wordlists/default_creds.txt` (keng tarqalgan `user:pass` juftliklari) **doim** sinaladi.
- `--brute` yoqilsa, `wordlists/usernames.txt` × `wordlists/passwords.txt` ko'paytmasidан
  (cheklangan, `--max-attempts`, default 500) brute-force qiladi. **Lockout/rate-limit**
  (429 yoki "too many/locked") aniqlansa — darhol to'xtaydi (ortiqcha urinish yo'q).
- O'z fayllaringiz (masalan SecLists): `--credlist user:pass.txt`, `--userlist`, `--passlist`.
```bash
python cli.py dynamic http://127.0.0.1:5001 --authorize --brute
python cli.py dynamic http://TARGET --authorize --credlist seclists/default-creds.txt
```
Login formasidagi maydon nomlari (`username`/`password`, `email`/`pwd`...) **avtomatik aniqlanadi**.
Ilovaga xos aniq hisobni config'da ham berish mumkin: `"creds": [["admin","parol"]]`.
Web-UI dinamik formasida "wordlist brute-force" katagi bor.

Topilgan zaif hisob natijaда **ochiq ko'rsatiladi** (masalan `admin/admin`, "topilgan login/parol").

### Login sahifasini avtomatik topish
Endpointlar berilmasa (`--endpoints`siz, yoki web formada endpoints bo'sh), skaner nishonni
o'zi tekshiradi: bosh sahifадаги parol formasi, umumiy login yo'llari (`/login`, `/signin`,
`/admin`, `/wp-login.php` ...) va "login/signin" havolalari. Topilgан login sahifaси avtomatik
skanerlanadi:
```bash
python cli.py dynamic http://127.0.0.1:5003 --authorize   # endpoints kerak emas — o'zi topadi
```

### IDOR va Default Credentials tasdiqlash
Xuddi SQLi kabi, bular ham ML belgilagач mustaqil tekshiriladi va "TASDIQLANGAN" deyiladi:
- **Default Credentials**: noto'g'ri login bilan solishtirib — muvaffaqiyat indikatori
  (dashboard/logout), xato xabarining yo'qolishi, yangi sessiya/redirect, javob farqi.
  - **CSRF/yashirin maydonlar (real saytlar uchun muhim):** login POST'idan oldin login
    sahifasi olinadi, barcha yashirin inputlar (CSRF token: `_token`, `csrf_token`,
    `authenticity_token`, `__RequestVerificationToken`, nonce...) va haqiqiy `action`/maydon
    nomlari yig'ilib, POST'ga qo'shiladi. CSRF xatosida (403/419 yoki "token mismatch/page
    expired") token yangilanib qayta urinadi. Shu tufayli CSRF himoyali saytlarда ham
    `admin/admin123` kabi haqiqiy default hisoblar aniqlanadi (ilgari token yuborilmagani
    uchun topilmas edi). Maydon nomlari nostandart bo'lsa ham (`login`/`pass`, `j_username`)
    avtomatik aniqlanadi.
  - **SPA / JSON API login (muhim):** zamonaviy saytlar login'ni HTML forma emas, balki
    JavaScript orqali JSON API ga yuboradi (masalan `POST /api/login` body `{"login":"...",
    "password":"..."}`). Skaner umumiy JSON login endpointlarini (`/api/login`, `/api/auth/login`,
    `/api/v1/login`, `/api/signin`, ...) avtomatik topadi va JSON tanasida bir nechta maydon
    nomi (`login`/`username`/`email` + `password`/`pass`/`parol`) bilan standart hisoblarni
    sinaydi. Muvaffaqiyat: token/JWT/`success:true`/role qaytishi, status farqi (200 va 401),
    yangi sessiya yoki xato xabarining yo'qolishi bilan tasdiqlanadi. Shu sabab SPA
    (React/Vue/Angular) saytlardagi `admin/admin123` kabi hisoblar ham aniqlanadi.
  - **Universal, saytdan o'rganadigan aniqlash:** endpoint va maydon nomlarini taxmin qilmay,
    bosh sahifa + JS bundle'lari o'qilib, login endpointi va maydon nomlari **saytning o'z
    kodidan** topiladi (`harvest_login_hints`). Shu bois ro'yxatda bo'lmagan nostandart
    yo'llar (masalan `/backend/v3/signin`) ham topiladi. JSON va form-encoded ikkala usul
    sinaladi. **CSRF cookie→header** avtomatik qo'llanadi: `XSRF-TOKEN` cookie → `X-XSRF-TOKEN`,
    `<meta name=csrf-token>` → `X-CSRF-TOKEN` (Angular/Laravel/axios uslubi). Shu tufayli
    skaner deyarli har qanday domen/ilovaga moslashadi.
- **IDOR / BOLA (kengaytirilgan):** bir nechta injeksiya nuqtasi — **query** (`?id=N`),
  **yo'l/path** (`/users/N`, `/api/orders/N`), body/JSON/header. Qo'shni ID'lar avtomatik
  hosil qilinadi (own±1, 1,2,3,...). Tasdiqlash usullari: begona-obyekt, rad-etilmagan,
  haqiqiy-ma'lumot (mavjud-emas ID'dan farq), **maxfiy-maydon** (begona obyektda o'zinikida
  yo'q email/telefon/balance/token), **egalik-farqi** (owner/username qiymati boshqa),
  **autentifikatsiyasiz-kirish** (sessiya bilan ochilган obyekt anonim ham ochilsa —
  buzilgan kirish nazorati). Tasdiq: obyekt ochildi + kamida bitta KUCHLI dalil
  (maxfiy-maydon / egalik-farqi / autentifikatsiyasiz-kirish) — bu public sahifalarда
  noto'g'ri ishoratni kamaytiradi. IDOR nomzodlari crawl davomida son id'li havolalardan
  avtomatik aniqlanadi. Test ilovasi: `idor_app/`.

### Hardcoded Credentials — keng imzo (signature) qatlami
Statik skanда ML model (Model 1) keng evristika beradi; unга qo'shimcha **imzo asosidagi**
aniqlash ko'plab maxfiy ma'lumot turlarini **nomi bilan** topadi (gitleaks/trufflehog uslubida):
AWS kaliti, GitHub/GitLab tokeni, Slack, Stripe, Google API kaliti, Twilio, SendGrid, npm/PyPI
tokeni, maxfiy kalit (`-----BEGIN ... PRIVATE KEY-----`), JWT, `Authorization: Basic/Bearer`,
va ulanish satrlari (`postgres://user:parol@...`, `mongodb://...`). Topilgan qiymat **to'liq
ko'rsatiladi** (pentest hisoboti uchun); niqoblash kerak bo'lsa `--mask` bayrog'i bilan
(`AKI**************`). Topilma modeli `Signature (<tur>)` ko'rinishida belgilanadi,
ya'ni ML belgilamаса ham aniq imzo topsa — ko'rsatiladi (qamrov kengroq).

> Diqqat: to'liq qiymat ko'rsatilgani uchun hisobot fayllarida (JSON/HTML) haqiqiy maxfiy
> ma'lumotlar bo'ladi — ularni ehtiyotkorlik bilan saqlang/ulashing.

### Explainability — "nega belgilandi?"
Har bir topilmага **eng ta'sirli belgilar** ilova qilinadi (`sabab` maydoni), shunда tahlilchи
qarorни tekshira oladi:
- Statik (Logistic Regression) — hissa aniq: `contribution = coef × belgi_qiymati`.
- Dinamik (Random Forest) — **SHAP** (TreeExplainer) orqали per-bashorat hissalar.

Masalan, statik SQLi topilmasида `has_sql_kw`, `has_concat` eng yuqori; dinamik IDOR'да
`foreign_marker` ustun chiqadi. CLI, web-UI va HTML hisobotда ko'rinadi.

### An'anaviy vosita bilan taqqoslash (benchmark)
```bash
python benchmark_tools.py      # VulnScan-ML (ML) ↔ Bandit (qoidaga asoslangan SAST)
```
Bir xil mustaqil test to'plamида (73 satr) natija: **ML F1 ≈ 0.97 ↔ Bandit F1 ≈ 0.56**.
Jadval `reports/benchmark_tools.md` va web-UI "Modellar metrikasi" sahifasida.

### Transformer bilan taqqoslash (№3, ixtiyoriy)
```bash
pip install torch transformers
python train_transformer.py --epochs 3   # CodeBERT'ni klassik ML bilan solishtirish
```
> Bu skript internet (HuggingFace modeli) talab qiladi; cheklangan tarmoqli muhitда ishlamaydi —
> internetли kompyuterда ishga tushiring. Dissertatsiyaning "klassik ML ↔ chuqur model" bobi uchun.

### Hammasi ishlayotganini tekshirish
Bitta buyruq bilan barcha imkoniyatlarни sinaydi (✓/✗ ko'rsatadi, internet talab qilmaydi):
```bash
python selfcheck.py
```
Tekshiradi: modellar yuklanishi, statik/dinamik skan (4 zaiflik), explainability, webhook
ogohlantirish, watch dedup, benchmark. Oxirida `NATIJA: N/N tekshiruv o'tdi` chiqadi.

## 3. O'rnatish va ishga tushirish

```bash
pip install -r requirements.txt      # yoki: ./run.sh install
python train.py                      # modellarni o'qitish (./run.sh train)
```

### Web-interfeys (Flask)
```bash
python webapp/app.py                 # http://127.0.0.1:5000  (./run.sh web)
```
- **Statik skan:** kod matnini yopishtiring yoki `.zip` loyiha yuklang.
- **Dinamik skan:** nishon URL va (ixtiyoriy) endpointlar JSON. Ruxsat katagi majburiy.
- **Modellar metrikasi** sahifasi barcha jadvallarni ko'rsatadi.
- Natijalarni **PDF**/HTML/JSON hisobot sifatida yuklab olish mumkin (professional PDF —
  xavf darajasi, CWE, dalil, sabab, tavsiya bilan). CLI'da: `--out hisobot.pdf`.
- **Dashboard** sahifasi (interaktiv): barcha skanlar jamlanmasi — xavf darajasi va
  zaiflik turi bo'yicha grafiklar (bosib **filtrlash**), skan tarixi trendi, qidiruv va
  saralanadigan topilmalar jadvali. Har bir web-skan avtomatik tarixga qo'shiladi.
- **Admin** sahifasi: tizim holati (modellar, wordlist'lar, tarix), ogohlantirish
  sozlamalarini tahrirlash (`vulnscan.config.json` ga yoziladi) va "Sinov yuborish",
  skan tarixini tozalash. Zamonaviy yon-menyuli (sidebar) professional interfeys.
- **Jonli (real vaqt) skan**: statik (kod matni) va dinamik skan natijalari oqimда —
  progress bar va topilmalar **topilishi bilan** paydo bo'ladi (NDJSON streaming), kutib
  o'tirmasdan. Har bir topilmага **bosib** to'liq tafsilot (sabab, ehtimolliklar, tavsiya)
  modal oynada ochiladi.

### Buyruq qatori (CLI)
```bash
python cli.py static ./demo_app --out reports/static.html
python cli.py dynamic http://127.0.0.1:5001 --authorize --out reports/dynamic.json
```

### Ogohlantirish yuborish (Webhook / Slack / Telegram)
Skan tugagach, belgilangan xavf darajasidan yuqori topilmalar tashqi kanalga yuboriladi.
```bash
# Umumiy webhook
python cli.py dynamic http://127.0.0.1:5001 --authorize \
    --notify-webhook https://example.com/hook --notify-min High

# Slack
python cli.py static ./demo_app --notify-slack https://hooks.slack.com/services/XXX

# Telegram
python cli.py static ./demo_app \
    --telegram-token 123456:ABC-... --telegram-chat -1001234567890
```
Muhit o'zgaruvchilari orqali ham sozlash mumkin: `VULNSCAN_WEBHOOK_URL`,
`VULNSCAN_SLACK_WEBHOOK`, `VULNSCAN_TELEGRAM_TOKEN`, `VULNSCAN_TELEGRAM_CHAT_ID`,
`VULNSCAN_NOTIFY_MIN`. Web-UI'da har bir forma ostidagi "🔔 Ogohlantirish yuborish"
bo'limida ham kiritiladi. Faqat `--notify-min` (default: `High`) darajasidan yuqori
zaifliklar yuboriladi.

### Avtomatik ogohlantirish (config fayl)
Bir marta sozlang — keyin har bir skan bayroqsiz ham avtomatik xabar yuboradi.
`vulnscan.config.example.json` ni `vulnscan.config.json` nomi bilan nusxalab, to'ldiring:
```jsonc
{
  "notify": {
    "telegram_token": "123456:ABC-...",
    "telegram_chat_id": "-1001234567890",
    "min_severity": "High"
  }
}
```
So'ng oddiygina `python cli.py static ./myproject` — ogohlantirish o'zi ketadi.
(Qidirish tartibi: `--config` → `VULNSCAN_CONFIG` → `vulnscan.config.json` → `~/.vulnscan.json`.
Bu fayl shaxsiy — `.gitignore`'da, GitHub'ga yuklanmaydi.)

### Telegram'ga ulash (qadamba-qadam)
1. Telegram'da **@BotFather** ni oching → `/newbot` → bot nomини bering → **token** oladi
   (masalan `123456789:AAE...`).
2. O'z botingizga Telegram'da biror xabar yozing (masalan "salom") — shart, aks holda
   chat ko'rinmaydi.
3. Chat ID ni toping:
   ```bash
   python cli.py telegram-chatid --telegram-token 123456789:AAE...
   ```
   Chiqqan `chat_id` ni oling (shaxsiy chat uchun musbat son, guruh uchun manfiy `-100...`).
4. `vulnscan.config.json` ga yozing:
   ```json
   { "notify": { "telegram_token": "123456789:AAE...", "telegram_chat_id": "852...", "min_severity": "High" } }
   ```
5. Sinab ko'ring:
   ```bash
   python cli.py notify-test
   ```
   `[OK] telegram` chiqsa va Telegram'ga xabar kelsa — tayyor. Endi har bir skan avtomatik yuboradi.

Guruhga yuborish uchun botni guruhga qo'shing, guruhda bir xabar yozing, so'ng 3-qadamni
takrorlang (chat_id manfiy bo'ladi).

### Avtomatik kuzatuv (watch rejimi)
Nishonlarni davriy skanerlab, **faqat yangi** zaifliklar topilsa xabar yuboradi
(holat faylida saqlanadi — takror ogohlantirmaydi). Nishonlar config'ning `watch`
bo'limida (`static_paths`, `dynamic`) ko'rsatiladi.
```bash
python cli.py watch                 # config'dagi interval bo'yicha doimiy kuzatuv
python cli.py watch --interval 600  # har 10 daqiqada
python cli.py watch --once          # bir marta (cron / rejalashtirilgan vazifa uchun)
```
`--once` ni tizim rejalashtiruvchisiga (Windows Task Scheduler, Linux `cron`) qo'shsangiz,
ilova doimiy ishlab turmasa ham avtomatik tekshiruv bo'ladi.

### Namoyish (demo)
```bash
python demo_app/vulnerable_app.py    # ataylab zaif ilova :5001
python demo_app/secure_app.py        # xavfsiz variant   :5002
python benchmark.py                  # ikkalasiga qarshi baholash
```

**Autentifikatsiyali SQLi namoyishi** (alohida papka: `auth_sqli_app/`): SQLi faqat login
ortidagi sahifalarda va ular bosh sahifaga bevosita bog'lanmagan. Default hisob: `admin/admin`.
To'liq avtomatik skan (hech narsa bermasdan): skaner 1-bosqichda `admin/admin` ni topadi,
2-bosqichda o'zi login qilib `/dashboard → /orders → /order?id=` (GET) va `/invoices` (POST `q`)
zaifliklarini **crawl orqali** topadi:
```bash
python auth_sqli_app/app.py                               # app :5010
python cli.py dynamic http://127.0.0.1:5010 --authorize   # vulnscan_ml ichida
```

---

## 4. Loyiha tuzilmasi
```
vulnscan_ml/
├── vulnscan/              # kutubxona (modellar, belgilar, skanerlar)
│   ├── features.py        #   ikkala model uchun belgi-ajratish
│   ├── models.py          #   StaticModel (Model 1), DynamicModel (Model 2)
│   ├── static_scanner.py  #   Model 1 asosidagi fayl/papka skaneri
│   ├── dynamic_scanner.py #   Model 2 asosidagi HTTP skaneri
│   ├── baseline.py        #   taqqoslash uchun an'anaviy regex/qoida detektorlari
│   └── report.py          #   Finding/ScanResult + HTML hisobot
├── datasets/              # sintetik dataset generatorlari + mustaqil test to'plami
├── demo_app/              # zaif va xavfsiz namunaviy Flask ilovalar
├── webapp/                # Flask web-interfeys (templates/ bilan)
├── train.py               # o'qitish, baholash, algoritm taqqoslovi, grafiklar
├── cli.py                 # buyruq qatori interfeysi
├── benchmark.py           # skaner darajasidagi baholash
├── models/                # saqlangan modellar (.joblib)
└── reports/               # metrics.json/md + grafiklar
```

---

## 5. Cheklovlar va axloqiy eslatma
- O'quv to'plamlari **sintetik** (shablon asosida generatsiya qilingan). Real loyihalarda
  F1 biroz pastroq bo'lishi tabiiy; `datasets/external_static_test.csv` qo'lda yozilgan
  mustaqil holatlar bilan buni qisman tekshiradi. Kelgusi ish — real ochiq kodli
  omborlar va CVE ma'lumotlari bilan to'ldirish.
- **Dinamik skaner faqat sizga tegishli yoki yozma ruxsat berilgan tizimlarda** ishlatilsin.
  CLI `--authorize`, web-UI esa majburiy ruxsat katagini talab qiladi. Ruxsatsiz
  skanerlash qonunga ziddir.
- `demo_app/vulnerable_app.py` **ataylab zaif**; faqat `localhost`da, namoyish uchun.
