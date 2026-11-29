# VulnScan-ML — o'qitish natijalari

## Model 1 — Statik kod tahlili (SAST-ML)

Namunalar soni: **6000**, 5-fold CV F1-macro: **0.9988 ± 0.001**

### Algoritmlar taqqoslovi (test to'plami, 20%)

| Algoritm | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| LogisticRegression | 1.0 | 1.0 | 1.0 | 1.0 |
| LinearSVC | 1.0 | 1.0 | 1.0 | 1.0 |
| RandomForest | 0.9933 | 0.9935 | 0.9933 | 0.9933 |
| Regex baseline | 0.655 | 0.7912 | 0.655 | 0.6436 |

### Sinflar bo'yicha (asosiy model)

| Sinf | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| safe | 1.0000 | 1.0000 | 1.0000 | 400 |
| sqli | 1.0000 | 1.0000 | 1.0000 | 400 |
| hardcoded_credential | 1.0000 | 1.0000 | 1.0000 | 400 |

### Mustaqil qo'lda yozilgan test to'plami (73 satr)

| Usul | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| ML (LogReg) | 0.9863 | 0.9841 | 0.9899 | 0.9867 |
| Regex baseline | 0.726 | 0.8562 | 0.6732 | 0.6756 |

## Model 2 — Dinamik HTTP tahlili (DAST-ML)

Namunalar soni: **8000**, 5-fold CV F1-macro: **0.9985 ± 0.0013**

### Algoritmlar taqqoslovi (test to'plami, 20%)

| Algoritm | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| RandomForest | 0.9994 | 0.9991 | 0.9997 | 0.9994 |
| GradientBoosting | 0.9988 | 0.9994 | 0.9981 | 0.9987 |
| LogisticRegression | 0.9956 | 0.9935 | 0.9978 | 0.9956 |
| Rule baseline | 0.6787 | 0.7191 | 0.6345 | 0.6353 |

### Sinflar bo'yicha (asosiy model)

| Sinf | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| normal | 1.0000 | 0.9988 | 0.9994 | 806 |
| sqli | 0.9962 | 1.0000 | 0.9981 | 263 |
| default_credential | 1.0000 | 1.0000 | 1.0000 | 266 |
| idor | 1.0000 | 1.0000 | 1.0000 | 265 |
