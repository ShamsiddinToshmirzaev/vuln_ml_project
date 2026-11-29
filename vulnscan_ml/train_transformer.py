"""№3 (IXTIYORIY) — Statik model uchun transformer (CodeBERT) bilan taqqoslash.

Klassik ML (TF-IDF + Logistic Regression) ni oldindan o'qitilgan kod-transformeri
(microsoft/codebert-base) bilan solishtirish. Dissertatsiyaning "Metodologiya" va
"Natijalar" boblari uchun kuchli qo'shimcha.

⚠️ TALAB: internet (HuggingFace modelini yuklab olish uchun) va qo'shimcha kutubxonalar:
    pip install torch transformers datasets
Shuning uchun bu skript cheklangan tarmoqli muhitda (masalan, build-server) ISHLAMAYDI —
uni internetli kompyuteringizda ishga tushiring. GPU bo'lsa tezroq, bo'lmasa CPU'da ham ishlaydi.

Ishlatish:
    python train_transformer.py --epochs 3
Natija: reports/transformer_metrics.json (klassik ML bilan yonma-yon F1).
"""
import argparse
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
LABELS = ["safe", "sqli", "hardcoded_credential"]
L2I = {l: i for i, l in enumerate(LABELS)}


def load_csv(path):
    with open(path, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return [r["code"] for r in rows], [r["label"] for r in rows]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="microsoft/codebert-base")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max_len", type=int, default=128)
    a = ap.parse_args()

    try:
        import numpy as np
        import torch
        from torch.utils.data import DataLoader, Dataset
        from transformers import (AutoModelForSequenceClassification, AutoTokenizer,
                                  get_linear_schedule_with_warmup)
        from sklearn.metrics import f1_score, classification_report
        from sklearn.model_selection import train_test_split
    except ImportError as e:
        print(f"[!] Kerakli kutubxona topilmadi: {e}\n    O'rnating: pip install torch transformers")
        sys.exit(1)

    # Ma'lumot: katta sintetik to'plam (bo'lsa) + mustaqil test
    data_csv = os.path.join(ROOT, "data", "static_dataset.csv")
    if not os.path.exists(data_csv):
        print("[!] data/static_dataset.csv topilmadi. Avval `python train.py` ni ishga tushiring.")
        sys.exit(1)
    X, y = load_csv(data_csv)
    Xtr, Xte, ytr, yte = train_test_split(X, [L2I[t] for t in y], test_size=0.2,
                                          stratify=y, random_state=42)

    device = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"[*] Qurilma: {device} · Model: {a.model}")
    tok = AutoTokenizer.from_pretrained(a.model)
    model = AutoModelForSequenceClassification.from_pretrained(a.model, num_labels=len(LABELS)).to(device)

    class DS(Dataset):
        def __init__(self, texts, labels):
            self.texts, self.labels = texts, labels

        def __len__(self):
            return len(self.texts)

        def __getitem__(self, i):
            enc = tok(self.texts[i], truncation=True, padding="max_length",
                      max_length=a.max_len, return_tensors="pt")
            return {k: v.squeeze(0) for k, v in enc.items()}, self.labels[i]

    def collate(batch):
        encs, labs = zip(*batch)
        keys = encs[0].keys()
        return ({k: torch.stack([e[k] for e in encs]).to(device) for k in keys},
                torch.tensor(labs).to(device))

    tr_loader = DataLoader(DS(Xtr, ytr), batch_size=a.batch, shuffle=True, collate_fn=collate)
    te_loader = DataLoader(DS(Xte, yte), batch_size=a.batch, collate_fn=collate)

    opt = torch.optim.AdamW(model.parameters(), lr=2e-5)
    sched = get_linear_schedule_with_warmup(opt, 0, len(tr_loader) * a.epochs)

    for ep in range(a.epochs):
        model.train()
        tot = 0.0
        for enc, labs in tr_loader:
            opt.zero_grad()
            out = model(**enc, labels=labs)
            out.loss.backward()
            opt.step()
            sched.step()
            tot += out.loss.item()
        print(f"  epoch {ep+1}/{a.epochs}  loss={tot/len(tr_loader):.4f}")

    model.eval()
    preds, gold = [], []
    with torch.no_grad():
        for enc, labs in te_loader:
            logits = model(**enc).logits
            preds += logits.argmax(1).cpu().tolist()
            gold += labs.cpu().tolist()
    f1 = f1_score(gold, preds, average="macro")
    print(f"\n[+] CodeBERT F1-macro (test): {f1:.4f}")
    print(classification_report(gold, preds, target_names=LABELS, zero_division=0))

    out = {"model": a.model, "epochs": a.epochs, "f1_macro": round(float(f1), 4),
           "note": "Klassik ML (train.py) natijalari bilan reports/metrics.json da solishtiring."}
    os.makedirs(os.path.join(ROOT, "reports"), exist_ok=True)
    with open(os.path.join(ROOT, "reports", "transformer_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print("[+] reports/transformer_metrics.json saqlandi")


if __name__ == "__main__":
    main()
