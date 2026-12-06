# SQLi — muvozanatsiz (imbalanced) ma'lumotlar tadqiqoti

Kamchilik sinf (SQLi) ulushi: **3%** · jami 8000 namuna (test SQLi: 60/2000)

| Usul | Precision | Recall | F1 | PR-AUC | ROC-AUC | Chegara |
|---|---|---|---|---|---|---|
| Baseline (ishlovsiz) | 0.6667 | 0.0667 | 0.1212 | 0.2542 | 0.9228 | 0.5 |
| class_weight=balanced | 0.1478 | 0.7167 | 0.245 | 0.202 | 0.9188 | 0.5 |
| Random Oversampling | 0.1536 | 0.6833 | 0.2508 | 0.2006 | 0.9171 | 0.5 |
| SMOTE | 0.1577 | 0.6833 | 0.2562 | 0.1795 | 0.9151 | 0.5 |
| Random Undersampling | 0.1297 | 0.9833 | 0.2291 | 0.1434 | 0.9052 | 0.5 |
| Threshold tuning (F1) | 0.1951 | 0.6667 | 0.3019 | 0.2542 | 0.9228 | 0.103 |

**Xulosa:** nomutanosib to'plamda Baseline SQLi'ni kam topadi (Recall past). class_weight / oversampling / SMOTE / threshold tuning Recall va F1 ni oshiradi. Accuracy bu yerda aldamchi (ko'pchilik sinf tufayli yuqori), shuning uchun PR-AUC va SQLi-sinf F1 asosiy ko'rsatkich sifatida olinadi.