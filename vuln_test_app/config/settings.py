"""Ilova sozlamalari.

OGOHLANTIRISH: bu fayl ATAYLAB kodga qattiq yozilgan maxfiy ma'lumotlar (Hardcoded
Credentials, CWE-798) bilan to'ldirilgan — faqat VulnScan-ML statik skanerini (Model 1)
sinash uchun. Hech qachon real loyihada bunday yozmang va bu faylni internetga chiqarmang.
"""

# --- Ma'lumotlar bazasi (hardcoded) ---
DB_HOST = "localhost"
DB_USER = "root"
DB_PASSWORD = "Sup3rS3cret!2024"          # <-- hardcoded parol
DB_NAME = "shop"

# --- Tashqi xizmatlar kalitlari (hardcoded) ---
SECRET_KEY = "django-insecure-8f#k2l!x9q@z7w$m4n^b6v&c1x*e3r5t7y9u"
API_KEY = "a3f9c1e7b2d84f6a9e0c5b1d7f3a8e2c"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "EXAMPLE_FAKE_aws_secret_do_not_use_0000"
STRIPE_SECRET = "sk_live_EXAMPLE_FAKE_not_a_real_key"
GITHUB_TOKEN = "ghp_EXAMPLE_FAKE_not_a_real_token"
JWT_SECRET = "my-very-secret-jwt-signing-key-9876543210"

# --- SMTP (hardcoded) ---
SMTP_USER = "noreply@shop.local"
SMTP_PASSWORD = "Mail2024Pass!"

# To'g'ri (xavfsiz) yondashuv quyidagicha bo'lardi:
#   import os
#   DB_PASSWORD = os.environ["DB_PASSWORD"]
