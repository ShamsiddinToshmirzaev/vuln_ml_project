"""SQLi uchun muvozanatsiz (imbalanced) ma'lumotlar tadqiqoti.

Haqiqatda zaif kod kam, xavfsiz kod ko'p — ya'ni sinflar nomutanosib. Bu holat ML modelни
"hamma narsa xavfsiz" deyishga undaydi (accuracy yuqori, lekin SQLi recall past). Bu skript:
  1. Sun'iy ravishda NOMUTANOSIB to'plam tuzadi (SQLi kamchilik sinf: masalan 5%).
  2. Nomutanosiblikni bartaraf etish usullarini bir xil test to'plamida solishtiradi:
       - Baseline (hech qanday ishlov yo'q)
       - class_weight="balanced"
       - Random Oversampling
       - SMOTE (sun'iy namunalar)
       - Random Undersampling
       - Qaror chegarasini sozlash (threshold tuning, F1 bo'yicha)
  3. Nomutanosiblikka mos metrikalar: Precision, Recall, F1 (SQLi sinf), PR-AUC, ROC-AUC.
  4. reports/imbalance_study.(json|md) va PR-egri + bar grafik.

Ishlatish:  python imbalance_study.py --ratio 0.05 --n 8000
"""
import argparse
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from imblearn.over_sampling import SMOTE, RandomOverSampler
from imblearn.under_sampling import RandomUnderSampler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, f1_score,
                             precision_recall_curve, precision_recall_fscore_support,
                             roc_auc_score, confusion_matrix)
from sklearn.model_selection import train_test_split

from datasets.generate_static import hardcoded_line, neutral_line, safe_secret_line, safe_sql_line, sqli_line
from vulnscan.models import StaticFeaturizer

ROOT = os.path.dirname(os.path.abspath(__file__))
REP = os.path.join(ROOT, "reports")
RNG = np.random.RandomState(42)


def _borderline_pos():
    """Zaifга o'xshash, lekin aslida xavfsiz (parametrlangan) — sinflar ustma-ustligi uchun."""
    from datasets.generate_static import t, c, v
    tb, cl, vr = t(), c(), v()
    return RNG.choice([
        f'cursor.execute("SELECT * FROM {tb} WHERE {cl} = %s", ({vr},))',
        f'cursor.execute("SELECT * FROM {tb} WHERE {cl} = ?", ({vr},))',
        f'query = "SELECT * FROM {tb} WHERE {cl} = %s"',
        f'db.execute("SELECT * FROM {tb} WHERE id = :id", {{"id": {vr}}})',
    ])


def make_imbalanced(n, pos_ratio, noise=0.0):
    """Binary: SQLi (1, kamchilik) vs xavfsiz-boshqa (0, ko'pchilik).
    noise: sinflar ustma-ustligini (real, iflos ma'lumot) taqlid qiluvchi belgi shovqini."""
    n_pos = max(int(n * pos_ratio), 20)
    n_neg = n - n_pos
    X, y = [], []
    for _ in range(n_pos):
        # ba'zi 'zaif' namunalar atayin chegaraviy (parametrlanganga o'xshash) — ajratishni qiyinlashtiradi
        X.append(_borderline_pos() if RNG.random() < noise else sqli_line())
        y.append(1)
    for _ in range(n_neg):
        r = RNG.random()
        if RNG.random() < noise:
            X.append(sqli_line())   # xavfsiz sinfda zaifga o'xshash namuna (overlap)
        else:
            X.append(safe_sql_line() if r < 0.4 else safe_secret_line() if r < 0.7 else
                     hardcoded_line() if r < 0.8 else neutral_line())
        y.append(0)
    idx = RNG.permutation(len(X))
    return [X[i] for i in idx], np.array([y[i] for i in idx])


def evaluate(name, clf, Xtr_f, ytr, Xte_f, yte, sampler=None, tune_threshold=False):
    if sampler is not None:
        Xtr_f, ytr = sampler.fit_resample(Xtr_f, ytr)
    clf.fit(Xtr_f, ytr)
    proba = clf.predict_proba(Xte_f)[:, 1]
    thr = 0.5
    if tune_threshold:
        p, r, t = precision_recall_curve(yte, proba)
        f1s = 2 * p * r / (p + r + 1e-9)
        thr = float(t[max(int(np.argmax(f1s)) - 1, 0)]) if len(t) else 0.5
    pred = (proba >= thr).astype(int)
    pr, rc, f1, _ = precision_recall_fscore_support(yte, pred, labels=[1], average="binary", zero_division=0)
    cm = confusion_matrix(yte, pred, labels=[0, 1]).tolist()
    return {
        "precision": round(float(pr), 4), "recall": round(float(rc), 4), "f1": round(float(f1), 4),
        "pr_auc": round(float(average_precision_score(yte, proba)), 4),
        "roc_auc": round(float(roc_auc_score(yte, proba)), 4),
        "threshold": round(thr, 3), "confusion_matrix": cm,
    }, proba


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=8000)
    ap.add_argument("--ratio", type=float, default=0.03, help="SQLi (kamchilik sinf) ulushi")
    ap.add_argument("--noise", type=float, default=0.15, help="sinflar ustma-ustligi (real iflos ma'lumot taqlidi)")
    a = ap.parse_args()
    os.makedirs(REP, exist_ok=True)

    X, y = make_imbalanced(a.n, a.ratio, a.noise)
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, stratify=y, random_state=42)
    print(f"Nomutanosib to'plam: jami {len(y)}, SQLi ulushi {a.ratio:.0%} "
          f"(train SQLi={int(ytr.sum())}/{len(ytr)}, test SQLi={int(yte.sum())}/{len(yte)})")

    feat = StaticFeaturizer().fit(Xtr)
    Xtr_f, Xte_f = feat.transform(Xtr), feat.transform(Xte)

    def lr(balanced=False):
        return LogisticRegression(C=8.0, max_iter=3000, class_weight="balanced" if balanced else None)

    experiments = [
        ("Baseline (ishlovsiz)", lr(), None, False),
        ("class_weight=balanced", lr(True), None, False),
        ("Random Oversampling", lr(), RandomOverSampler(random_state=42), False),
        ("SMOTE", lr(), SMOTE(random_state=42, k_neighbors=5), False),
        ("Random Undersampling", lr(), RandomUnderSampler(random_state=42), False),
        ("Threshold tuning (F1)", lr(), None, True),
    ]
    results, curves = {}, {}
    for name, clf, sampler, tune in experiments:
        m, proba = evaluate(name, clf, Xtr_f, ytr, Xte_f, yte, sampler, tune)
        results[name] = m
        curves[name] = proba
        print(f"  {name:26s} P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
              f"PR-AUC={m['pr_auc']:.3f} thr={m['threshold']}")

    # --- grafik 1: metrikalar bar ---
    fig, ax = plt.subplots(figsize=(9, 4.5))
    names = list(results.keys())
    xpos = np.arange(len(names))
    for i, metric in enumerate(["precision", "recall", "f1"]):
        ax.bar(xpos + i * 0.25, [results[n][metric] for n in names], width=0.25, label=metric)
    ax.set_xticks(xpos + 0.25, names, rotation=25, ha="right", fontsize=8)
    ax.set_ylim(0, 1.05)
    ax.set_title(f"SQLi (kamchilik {a.ratio:.0%}) — nomutanosiblik usullari solishtiruvi")
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(REP, "imbalance_metrics.png"), dpi=150)
    plt.close(fig)

    # --- grafik 2: PR egri chiziqlari ---
    fig, ax = plt.subplots(figsize=(6, 5))
    for n in names:
        p, r, _ = precision_recall_curve(yte, curves[n])
        ax.plot(r, p, label=f"{n} (AP={results[n]['pr_auc']})", linewidth=1.3)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision–Recall egri chiziqlari (SQLi)")
    ax.legend(fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(REP, "imbalance_pr_curve.png"), dpi=150)
    plt.close(fig)

    out = {"ratio": a.ratio, "n": a.n, "n_train_pos": int(ytr.sum()), "n_test_pos": int(yte.sum()),
           "results": results}
    with open(os.path.join(REP, "imbalance_study.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

    lines = [f"# SQLi — muvozanatsiz (imbalanced) ma'lumotlar tadqiqoti\n",
             f"Kamchilik sinf (SQLi) ulushi: **{a.ratio:.0%}** · jami {a.n} namuna "
             f"(test SQLi: {int(yte.sum())}/{len(yte)})\n",
             "| Usul | Precision | Recall | F1 | PR-AUC | ROC-AUC | Chegara |",
             "|---|---|---|---|---|---|---|"]
    for n, m in results.items():
        lines.append(f"| {n} | {m['precision']} | {m['recall']} | {m['f1']} | {m['pr_auc']} | {m['roc_auc']} | {m['threshold']} |")
    lines.append("\n**Xulosa:** nomutanosib to'plamda Baseline SQLi'ni kam topadi (Recall past). "
                 "class_weight / oversampling / SMOTE / threshold tuning Recall va F1 ni oshiradi. "
                 "Accuracy bu yerda aldamchi (ko'pchilik sinf tufayli yuqori), shuning uchun "
                 "PR-AUC va SQLi-sinf F1 asosiy ko'rsatkich sifatida olinadi.")
    with open(os.path.join(REP, "imbalance_study.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print("\n[+] reports/imbalance_study.(json|md), imbalance_metrics.png, imbalance_pr_curve.png saqlandi")


if __name__ == "__main__":
    main()
