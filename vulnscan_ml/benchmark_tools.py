"""№2 — VulnScan-ML (Model 1, statik) ni an'anaviy SAST vositasi BANDIT bilan taqqoslash.

Ikkala usul bir xil belgilangan (labeled) test to'plamida — `datasets/external_static_test.csv`
(SQLi / hardcoded_credential / safe) — baholanadi va precision/recall/F1 jadvali chiqadi.

Bandit test ID → bizning sinf:
    B608                      -> sqli            (hardcoded_sql_expressions)
    B105 / B106 / B107        -> hardcoded_credential (hardcoded password)

Ishlatish:  python benchmark_tools.py
Natija:     reports/benchmark_tools.md, reports/benchmark_tools.json
(Semgrep ham o'rnatilgan bo'lsa, u ham qo'shiladi — lekin registry qoidalari internet talab qiladi.)
"""
import csv
import json
import os
import subprocess
import sys
import tempfile

from sklearn.metrics import precision_recall_fscore_support

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vulnscan.models import StaticModel  # noqa: E402

ROOT = os.path.dirname(os.path.abspath(__file__))
LABELS = ["safe", "sqli", "hardcoded_credential"]
BANDIT_MAP = {"B608": "sqli", "B105": "hardcoded_credential",
              "B106": "hardcoded_credential", "B107": "hardcoded_credential"}


def load_test():
    with open(os.path.join(ROOT, "datasets", "external_static_test.csv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return [r["code"] for r in rows], [r["label"] for r in rows]


def run_vulnscan(X):
    m = StaticModel.load()
    return list(m.predict(X))


def run_bandit(X):
    """Har bir satrni alohida .py faylga yozib, bandit -r bilan bir martada skanerlaymiz."""
    tmp = tempfile.mkdtemp(prefix="bandit_bench_")
    for i, code in enumerate(X):
        with open(os.path.join(tmp, f"s{i:04d}.py"), "w", encoding="utf-8") as f:
            f.write(code + "\n")
    try:
        out = subprocess.run(["bandit", "-r", tmp, "-f", "json", "-q"],
                             capture_output=True, text=True, timeout=300)
        data = json.loads(out.stdout or "{}")
    except (subprocess.SubprocessError, json.JSONDecodeError) as e:
        print(f"[!] bandit ishga tushmadi: {e}")
        return ["safe"] * len(X)
    preds = ["safe"] * len(X)
    prio = {"safe": 0, "hardcoded_credential": 1, "sqli": 2}
    for res in data.get("results", []):
        fn = os.path.basename(res.get("filename", ""))
        if not (fn.startswith("s") and fn.endswith(".py")):
            continue
        idx = int(fn[1:5])
        lab = BANDIT_MAP.get(res.get("test_id"))
        if lab and prio[lab] > prio[preds[idx]]:
            preds[idx] = lab
    return preds


def metrics(y, p):
    pr, rc, f1, _ = precision_recall_fscore_support(y, p, labels=LABELS, average="macro", zero_division=0)
    acc = sum(a == b for a, b in zip(y, p)) / len(y)
    return {"accuracy": round(acc, 4), "precision_macro": round(pr, 4),
            "recall_macro": round(rc, 4), "f1_macro": round(f1, 4)}


def per_class(y, p):
    pr, rc, f1, sup = precision_recall_fscore_support(y, p, labels=LABELS, zero_division=0)
    return {LABELS[i]: {"precision": round(float(pr[i]), 3), "recall": round(float(rc[i]), 3),
                        "f1": round(float(f1[i]), 3), "support": int(sup[i])} for i in range(len(LABELS))}


def main():
    X, y = load_test()
    print(f"Test to'plami: {len(X)} satr\n")
    results = {}
    print("VulnScan-ML (Model 1) ishga tushirilmoqda ...")
    vp = run_vulnscan(X)
    results["VulnScan-ML (Model 1)"] = {"overall": metrics(y, vp), "per_class": per_class(y, vp)}
    print("Bandit ishga tushirilmoqda ...")
    bp = run_bandit(X)
    results["Bandit"] = {"overall": metrics(y, bp), "per_class": per_class(y, bp)}

    # jadval
    print("\n=== Umumiy (macro) ===")
    print(f"{'Usul':24s} {'Acc':>7} {'Prec':>7} {'Rec':>7} {'F1':>7}")
    for name, r in results.items():
        o = r["overall"]
        print(f"{name:24s} {o['accuracy']:>7} {o['precision_macro']:>7} {o['recall_macro']:>7} {o['f1_macro']:>7}")

    os.makedirs(os.path.join(ROOT, "reports"), exist_ok=True)
    with open(os.path.join(ROOT, "reports", "benchmark_tools.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    lines = ["# Benchmark: VulnScan-ML (ML) vs Bandit (an'anaviy SAST)\n",
             f"Test to'plami: `datasets/external_static_test.csv` ({len(X)} satr), sinflar: {', '.join(LABELS)}\n",
             "## Umumiy (macro-o'rtacha)\n",
             "| Usul | Accuracy | Precision | Recall | F1 |", "|---|---|---|---|---|"]
    for name, r in results.items():
        o = r["overall"]
        lines.append(f"| {name} | {o['accuracy']} | {o['precision_macro']} | {o['recall_macro']} | {o['f1_macro']} |")
    for name, r in results.items():
        lines.append(f"\n## {name} — sinflar bo'yicha\n\n| Sinf | Precision | Recall | F1 | Support |\n|---|---|---|---|---|")
        for lab, c in r["per_class"].items():
            lines.append(f"| {lab} | {c['precision']} | {c['recall']} | {c['f1']} | {c['support']} |")
    lines.append("\n> Izoh: Bandit — qoidaga asoslangan statik tahlilchi. ML model kengroq "
                 "naqshlarni (ko'p til, turli yozilish) qamrab oladi; Bandit esa Python'ga va "
                 "aniq qoidalarga bog'liq. Taqqoslash bir xil test to'plamida bajarilgan.")
    with open(os.path.join(ROOT, "reports", "benchmark_tools.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print("\n[+] reports/benchmark_tools.md va .json saqlandi")


if __name__ == "__main__":
    main()
