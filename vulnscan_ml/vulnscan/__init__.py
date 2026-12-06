"""VulnScan-ML: SQL Injection, Default Credentials, IDOR, Hardcoded Credentials,
NoSQL Injection va PII Exposure zaifliklarini mashinali o'qitish modeli va
qoidaviy tekshiruv yordamida aniqlovchi tizim.

Model 1 (StaticModel)  - manba kod satrlarini tahlil qiladi (SAST-ML):
                         safe / sqli / hardcoded_credential
Model 2 (DynamicModel) - web-ilovaga yuborilgan zondlar natijasini tahlil qiladi (DAST-ML):
                         normal / sqli / default_credential / idor
Qoidaviy (rule-based) - NoSQL Injection, PII Exposure (autentifikatsiyasiz)
"""

__version__ = "1.0.0"

STATIC_LABELS = ["safe", "sqli", "hardcoded_credential"]
DYNAMIC_LABELS = ["normal", "sqli", "default_credential", "idor"]

SEVERITY = {
    "sqli": "Critical",
    "hardcoded_credential": "High",
    "default_credential": "Critical",
    "idor": "High",
    "nosqli": "Critical",
    "pii_exposure": "High",
}

CWE = {
    "sqli": "CWE-89",
    "hardcoded_credential": "CWE-798",
    "default_credential": "CWE-1392",
    "idor": "CWE-639",
    "nosqli": "CWE-943",
    "pii_exposure": "CWE-359",
}

TITLE_UZ = {
    "sqli": "SQL Injection",
    "hardcoded_credential": "Kodga qattiq yozilgan maxfiy ma'lumot (Hardcoded Credentials)",
    "default_credential": "Standart (default) login/parol",
    "idor": "IDOR (Insecure Direct Object Reference)",
    "nosqli": "NoSQL Injection (MongoDB)",
    "pii_exposure": "Autentifikatsiyasiz shaxsiy ma'lumotlar oshkor bo'lishi (PII Exposure)",
}

RECOMMENDATION_UZ = {
    "sqli": "Parametrlangan so'rovlar (prepared statements) yoki ORM'dan foydalaning; "
            "foydalanuvchi kiritmasini SQL satriga hech qachon to'g'ridan-to'g'ri qo'shmang.",
    "hardcoded_credential": "Maxfiy ma'lumotlarni muhit o'zgaruvchilari yoki secrets manager "
                            "(Vault, AWS Secrets Manager) orqali yuklang; oshkor bo'lgan kalitlarni darhol almashtiring.",
    "default_credential": "Standart hisob ma'lumotlarini o'zgartiring, birinchi kirishda parol "
                          "almashtirishni majburiy qiling, brute-force himoyasini yoqing.",
    "idor": "Har bir obyektga murojaatda server tomonida egalik/ruxsat tekshiruvini bajaring; "
            "ketma-ket ID o'rniga UUID ishlating.",
    "nosqli": "Foydalanuvchi kiritmasini qat'iy turlashtiring (faqat satr kutilsa, obyekt/operator "
              "qabul qilmang); so'rov operatorlarini ($ne, $gt, $where) filtrlang; mongo-sanitize "
              "kabi vositalardan foydalaning.",
    "pii_exposure": "Shaxsiy ma'lumotlarni qaytaradigan API/sahifalarni autentifikatsiya bilan "
                    "himoyalang; foydalanuvchi faqat o'z ma'lumotlarini ko'rishi kerak; "
                    "ro'yxat endpointlariga access control qo'ying; PII ma'lumotlarni "
                    "niqoblang (masking) yoki tokenizatsiya qiling.",
}
