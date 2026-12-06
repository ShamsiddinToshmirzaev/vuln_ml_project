"""ATAYLAB zaif sozlamalar — kodga qattiq yozilgan maxfiy ma'lumotlar (CWE-798).
VulnScan-ML statik skanerini (Model 1 + imzo qatlami) sinash uchun. Faqat o'quv/test."""

# --- Ma'lumotlar bazasi (hardcoded parol) ---
DB_HOST = "db.internal"
DB_USER = "app_admin"
DB_PASSWORD = "Pr0d_DB_P@ss_2024!"            # qattiq yozilgan parol
DATABASE_URL = "postgres://app_admin:Pr0d_DB_P@ss_2024!@db.internal:5432/app"  # ulanish satri

# --- Ilova maxfiy kalitlari ---
SECRET_KEY = "f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5"   # app imzo kaliti
JWT_SECRET = "sup3r-s3cr3t-jwt-signing-key-9f8e7d6c5b4a"
API_KEY = "a3f9c1e7b2d84f6a9e0c5b1d7f3a8e2c"
ENCRYPTION_KEY = "Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZmdoaWprbA=="

# --- AWS (namuna kalit) ---
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

# --- SMTP ---
SMTP_USER = "noreply@app.local"
SMTP_PASSWORD = "Mail_S3nder_2024"

# --- Redis ---
REDIS_URL = "redis://:r3d1sP@ssw0rd@cache.internal:6379/0"

# To'g'ri yondashuv:  DB_PASSWORD = os.environ["DB_PASSWORD"]
