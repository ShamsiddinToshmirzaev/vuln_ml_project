// ATAYLAB zaif — JavaScriptда kodga qattiq yozilgan maxfiy ma'lumotlar (CWE-798).

const config = {
  // TODO: bu kalitlarni muhit o'zgaruvchisiga ko'chirish kerak edi
  apiKey: "a3f9c1e7b2d84f6a9e0c5b1d7f3a8e2c",        // ochiq API kaliti
  jwtSecret: "sup3r-s3cr3t-jwt-signing-key-9f8e7d6c5b4a",
  // AWS kaliti izohда qoldirib ketilgan: AKIAIOSFODNN7EXAMPLE
  dbUrl: "postgres://app_admin:Pr0d_DB_P@ss_2024!@db.internal:5432/app",
};

// Autentifikatsiya sarlavhasi kodда:
const AUTH_HEADER = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.s1gn4tur3V4lue123";

function connect() {
  const password = "Mail_S3nder_2024";   // qattiq yozilgan parol
  return fetch("/api", { headers: { "X-Api-Key": config.apiKey } });
}
