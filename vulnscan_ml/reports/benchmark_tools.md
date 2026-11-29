# Benchmark: VulnScan-ML (ML) vs Bandit (an'anaviy SAST)

Test to'plami: `datasets/external_static_test.csv` (73 satr), sinflar: safe, sqli, hardcoded_credential

## Umumiy (macro-o'rtacha)

| Usul | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| VulnScan-ML (Model 1) | 0.9726 | 0.974 | 0.9732 | 0.9732 |
| Bandit | 0.6301 | 0.85 | 0.55 | 0.5604 |

## VulnScan-ML (Model 1) — sinflar bo'yicha

| Sinf | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| safe | 0.97 | 0.97 | 0.97 | 33 |
| sqli | 0.952 | 1.0 | 0.976 | 20 |
| hardcoded_credential | 1.0 | 0.95 | 0.974 | 20 |

## Bandit — sinflar bo'yicha

| Sinf | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| safe | 0.55 | 1.0 | 0.71 | 33 |
| sqli | 1.0 | 0.4 | 0.571 | 20 |
| hardcoded_credential | 1.0 | 0.25 | 0.4 | 20 |

> Izoh: Bandit — qoidaga asoslangan statik tahlilchi. ML model kengroq naqshlarni (ko'p til, turli yozilish) qamrab oladi; Bandit esa Python'ga va aniq qoidalarga bog'liq. Taqqoslash bir xil test to'plamida bajarilgan.