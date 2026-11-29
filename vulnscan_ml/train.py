"""Ikkala modelni o'qitish, baholash va algoritmlarni taqqoslash.

  python train.py            # datasetlar yo'q bo'lsa yaratadi, modellarni o'qitadi
  python train.py --regen    # datasetlarni qaytadan yaratadi

Natijalar:
  models/static_model.joblib, models/dynamic_model.joblib
  reports/metrics.json, reports/metrics.md, reports/*.png
"""
import argparse
import csv
import json
import os
import subprocess
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             precision_recall_fscore_support)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.svm import LinearSVC

from vulnscan import DYNAMIC_LABELS, STATIC_LABELS
from vulnscan.baseline import dynamic_rule, static_rule
from vulnscan.features import DYNAMIC_FEATURE_NAMES
from vulnscan.models import DynamicModel, StaticModel

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(ROOT, "data")
REP = os.path.join(ROOT, "reports")


def metrics(y_true, y_pred, labels):
    p, r, f, _ = precision_recall_fscore_support(y_true, y_pred, labels=labels, average="macro", zero_division=0)
    return {"accuracy": round(accuracy_score(y_true, y_pred), 4), "precision_macro": round(p, 4),
            "recall_macro": round(r, 4), "f1_macro": round(f, 4)}


def plot_cm(y_true, y_pred, labels, title, path):
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(labels)), labels, rotation=30, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, cm[i, j], ha="center", va="center", color="white" if cm[i, j] > cm.max() / 2 else "black")
    ax.set_xlabel("Bashorat")
    ax.set_ylabel("Haqiqiy")
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return cm.tolist()


def train_static(results):
    with open(os.path.join(DATA, "static_dataset.csv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    X = [r["code"] for r in rows]
    y = [r["label"] for r in rows]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    print(f"\n=== MODEL 1 (Statik) — train {len(Xtr)} / test {len(Xte)} ===")

    candidates = {
        "LogisticRegression": LogisticRegression(C=8.0, max_iter=3000, class_weight="balanced"),
        "LinearSVC": LinearSVC(C=1.0, class_weight="balanced", max_iter=10000),
        "RandomForest": RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42, n_jobs=-1),
    }
    comp = {}
    for name, clf in candidates.items():
        t0 = time.time()
        m = StaticModel(clf).fit(Xtr, ytr)
        pred = m.predict(Xte)
        comp[name] = {**metrics(yte, pred, STATIC_LABELS), "train_sec": round(time.time() - t0, 2)}
        print(f"  {name:20s} {comp[name]}")
    comp["Regex baseline"] = metrics(yte, [static_rule(x) for x in Xte], STATIC_LABELS)
    print(f"  {'Regex baseline':20s} {comp['Regex baseline']}")

    # 5-fold CV asosiy model uchun
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    Xa, ya = np.array(X, dtype=object), np.array(y)
    f1s = []
    for tr, te in skf.split(Xa, ya):
        m = StaticModel().fit(list(Xa[tr]), list(ya[tr]))
        f1s.append(metrics(list(ya[te]), m.predict(list(Xa[te])), STATIC_LABELS)["f1_macro"])
    print(f"  5-fold CV F1 (LogReg): {np.mean(f1s):.4f} ± {np.std(f1s):.4f}")

    final = StaticModel().fit(Xtr, ytr)
    pred = final.predict(Xte)
    report = classification_report(yte, pred, labels=STATIC_LABELS, output_dict=True, zero_division=0)
    cm = plot_cm(yte, pred, STATIC_LABELS, "Model 1 (Statik) — Confusion matrix", os.path.join(REP, "cm_static.png"))
    final = StaticModel().fit(X, y)   # yakuniy model butun to'plamda
    final.save()

    # Mustaqil (qo'lda yozilgan, shablonlardan tashqari) test to'plami
    ext = {}
    ext_path = os.path.join(ROOT, "datasets", "external_static_test.csv")
    if os.path.exists(ext_path):
        with open(ext_path, encoding="utf-8") as f:
            er = list(csv.DictReader(f))
        ex, ey = [r["code"] for r in er], [r["label"] for r in er]
        ext = {"n_samples": len(ex), "ML (LogReg)": metrics(ey, final.predict(ex), STATIC_LABELS),
               "Regex baseline": metrics(ey, [static_rule(x) for x in ex], STATIC_LABELS)}
        print(f"  Mustaqil test ({len(ex)}): ML {ext['ML (LogReg)']}\n{'':24s}baseline {ext['Regex baseline']}")
    results["static"] = {"external_test": ext}
    results["static"].update({"n_samples": len(X), "comparison": comp, "cv_f1_mean": round(float(np.mean(f1s)), 4),
                         "cv_f1_std": round(float(np.std(f1s)), 4), "per_class": report, "confusion_matrix": cm})


def train_dynamic(results):
    with open(os.path.join(DATA, "dynamic_dataset.json"), encoding="utf-8") as f:
        data = json.load(f)
    obs = [d["obs"] for d in data]
    y = np.array([d["label"] for d in data])
    print(f"\n=== MODEL 2 (Dinamik) — vektorlash {len(obs)} ta kuzatuv ...")
    X = DynamicModel.vectorize(obs)
    idx = np.arange(len(y))
    tr, te = train_test_split(idx, test_size=0.2, stratify=y, random_state=42)

    candidates = {
        "RandomForest": RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced", random_state=42, n_jobs=-1),
        "GradientBoosting": GradientBoostingClassifier(random_state=42),
        "LogisticRegression": LogisticRegression(max_iter=3000, class_weight="balanced"),
    }
    comp = {}
    for name, clf in candidates.items():
        t0 = time.time()
        m = DynamicModel(clf).fit_vectors(X[tr], y[tr])
        pred = m.clf.predict(X[te])
        comp[name] = {**metrics(y[te], pred, DYNAMIC_LABELS), "train_sec": round(time.time() - t0, 2)}
        print(f"  {name:20s} {comp[name]}")
    comp["Rule baseline"] = metrics(y[te], [dynamic_rule(obs[i]) for i in te], DYNAMIC_LABELS)
    print(f"  {'Rule baseline':20s} {comp['Rule baseline']}")

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    f1s = []
    for a, b in skf.split(X, y):
        m = DynamicModel().fit_vectors(X[a], y[a])
        f1s.append(metrics(y[b], m.clf.predict(X[b]), DYNAMIC_LABELS)["f1_macro"])
    print(f"  5-fold CV F1 (RF): {np.mean(f1s):.4f} ± {np.std(f1s):.4f}")

    final = DynamicModel().fit_vectors(X[tr], y[tr])
    pred = final.clf.predict(X[te])
    report = classification_report(y[te], pred, labels=DYNAMIC_LABELS, output_dict=True, zero_division=0)
    cm = plot_cm(y[te], pred, DYNAMIC_LABELS, "Model 2 (Dinamik) — Confusion matrix", os.path.join(REP, "cm_dynamic.png"))

    imp = final.clf.feature_importances_
    order = np.argsort(imp)
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.barh([DYNAMIC_FEATURE_NAMES[i] for i in order], imp[order], color="#3b6ea8")
    ax.set_title("Model 2 — belgilar ahamiyati (RandomForest)")
    fig.tight_layout()
    fig.savefig(os.path.join(REP, "feature_importance_dynamic.png"), dpi=150)
    plt.close(fig)

    DynamicModel().fit_vectors(X, y).save()
    results["dynamic"] = {"n_samples": len(y), "comparison": comp, "cv_f1_mean": round(float(np.mean(f1s)), 4),
                          "cv_f1_std": round(float(np.std(f1s)), 4), "per_class": report, "confusion_matrix": cm,
                          "feature_importance": {DYNAMIC_FEATURE_NAMES[i]: round(float(imp[i]), 4) for i in range(len(imp))}}


def write_md(res):
    L = ["# VulnScan-ML — o'qitish natijalari\n"]
    for key, title, labels in [("static", "Model 1 — Statik kod tahlili (SAST-ML)", STATIC_LABELS),
                               ("dynamic", "Model 2 — Dinamik HTTP tahlili (DAST-ML)", DYNAMIC_LABELS)]:
        r = res[key]
        L.append(f"## {title}\n\nNamunalar soni: **{r['n_samples']}**, 5-fold CV F1-macro: **{r['cv_f1_mean']} ± {r['cv_f1_std']}**\n")
        L.append("### Algoritmlar taqqoslovi (test to'plami, 20%)\n\n| Algoritm | Accuracy | Precision | Recall | F1 |\n|---|---|---|---|---|")
        for n, m in r["comparison"].items():
            L.append(f"| {n} | {m['accuracy']} | {m['precision_macro']} | {m['recall_macro']} | {m['f1_macro']} |")
        L.append("\n### Sinflar bo'yicha (asosiy model)\n\n| Sinf | Precision | Recall | F1 | Support |\n|---|---|---|---|---|")
        for lab in labels:
            c = r["per_class"][lab]
            L.append(f"| {lab} | {c['precision']:.4f} | {c['recall']:.4f} | {c['f1-score']:.4f} | {int(c['support'])} |")
        ext = r.get("external_test")
        if ext:
            L.append(f"\n### Mustaqil qo'lda yozilgan test to'plami ({ext['n_samples']} satr)\n\n| Usul | Accuracy | Precision | Recall | F1 |\n|---|---|---|---|---|")
            for n in ("ML (LogReg)", "Regex baseline"):
                m = ext[n]
                L.append(f"| {n} | {m['accuracy']} | {m['precision_macro']} | {m['recall_macro']} | {m['f1_macro']} |")
        L.append("")
    with open(os.path.join(REP, "metrics.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--regen", action="store_true")
    a = ap.parse_args()
    os.makedirs(DATA, exist_ok=True)
    os.makedirs(REP, exist_ok=True)
    if a.regen or not os.path.exists(os.path.join(DATA, "static_dataset.csv")):
        subprocess.run([sys.executable, os.path.join(ROOT, "datasets", "generate_static.py"), "--out", os.path.join(DATA, "static_dataset.csv")], check=True)
    if a.regen or not os.path.exists(os.path.join(DATA, "dynamic_dataset.json")):
        subprocess.run([sys.executable, os.path.join(ROOT, "datasets", "generate_dynamic.py"), "--out", os.path.join(DATA, "dynamic_dataset.json")], check=True)
    res = {}
    train_static(res)
    train_dynamic(res)
    with open(os.path.join(REP, "metrics.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)
    write_md(res)
    print("\n[+] Modellar saqlandi: models/   Hisobotlar: reports/")
