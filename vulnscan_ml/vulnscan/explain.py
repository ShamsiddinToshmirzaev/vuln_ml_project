"""Explainability — har bir topilma qaysi belgilar tufayli shu sinfга tasniflangani.

- Statik model (Logistic Regression): hissani aniq hisoblaymiz — contribution = coef * belgi_qiymati
  (chiziqli modelда bu to'liq va aniq). Eng ko'p hissa qo'shgan tokenlar/belgilar qaytariladi.
- Dinamik model (Random Forest): SHAP (TreeExplainer) orqali per-bashorat hissalar; SHAP
  mavjud bo'lmasa, belgilar ahamiyati bilan taxminiy izoh.
"""
import numpy as np

from .features import STATIC_HANDCRAFTED_NAMES, DYNAMIC_FEATURE_NAMES

_static_cache = {}


def _static_feature_names(model):
    key = id(model)
    if key not in _static_cache:
        feat = model.feat
        char = list(feat.char.get_feature_names_out())
        tok = list(feat.tok.get_feature_names_out())
        _static_cache[key] = (char, tok, len(char), len(tok))
    return _static_cache[key]


def explain_static(model, line, top_k=5):
    """[(belgi_nomi, hissa), ...] — tanlangan sinfga eng ko'p ijobiy hissa qo'shganlar."""
    clf = model.clf
    x = model.feat.transform([line])
    classes = list(clf.classes_)
    probs = clf.predict_proba(x)[0]
    ci = int(probs.argmax())
    label = classes[ci]
    coef = clf.coef_
    w = (coef[0] if ci == 1 else -coef[0]) if coef.shape[0] == 1 else coef[ci]

    xcoo = x.tocoo()
    char, tok, n_char, n_tok = _static_feature_names(model)
    contribs = []
    for idx, val in zip(xcoo.col, xcoo.data):
        c = float(w[idx] * val)
        if idx < n_char:
            name = f"belgi-ketma: '{char[idx]}'"
        elif idx < n_char + n_tok:
            name = f"token: '{tok[idx - n_char]}'"
        else:
            name = f"[{STATIC_HANDCRAFTED_NAMES[idx - n_char - n_tok]}]"
        contribs.append((name, c))
    contribs.sort(key=lambda t: t[1], reverse=True)
    top = [(n, round(c, 3)) for n, c in contribs if c > 0][:top_k]
    return label, top


_shap_expl = {}


def explain_dynamic(model, obs, top_k=5):
    """[(belgi_nomi, hissa), ...] — tanlangan sinfga eng ko'p hissa qo'shgan belgilar (SHAP)."""
    from .features import dynamic_vector
    clf = model.clf
    vec = dynamic_vector(obs).reshape(1, -1)
    classes = list(clf.classes_)
    ci = int(clf.predict_proba(vec)[0].argmax())
    names = DYNAMIC_FEATURE_NAMES

    try:
        import shap
        key = id(model)
        if key not in _shap_expl:
            _shap_expl[key] = shap.TreeExplainer(clf)
        sv = _shap_expl[key].shap_values(vec)
        sv = np.array(sv)
        # shap chiqishi versiyaga qarab har xil shaklda bo'lishi mumkin
        if sv.ndim == 3 and sv.shape[0] == len(classes):      # (classes, samples, features)
            row = sv[ci, 0]
        elif sv.ndim == 3 and sv.shape[-1] == len(classes):   # (samples, features, classes)
            row = sv[0, :, ci]
        elif sv.ndim == 2:                                     # (samples, features)
            row = sv[0]
        else:
            row = np.array(sv).reshape(-1)[:len(names)]
        pairs = sorted(zip(names, row), key=lambda t: float(t[1]), reverse=True)
        return classes[ci], [(n, round(float(c), 3)) for n, c in pairs if c > 0][:top_k]
    except Exception:  # noqa: BLE001 — SHAP bo'lmasa, ahamiyat asosida taxminiy
        imp = clf.feature_importances_
        active = [(names[i], round(float(imp[i] * vec[0][i]), 3)) for i in range(len(names)) if vec[0][i] != 0]
        active.sort(key=lambda t: t[1], reverse=True)
        return classes[ci], active[:top_k]


def reason_text(pairs) -> str:
    """Izohni o'qiladigan qatorga aylantiradi."""
    return "; ".join(f"{n} (+{c})" for n, c in pairs) if pairs else "—"
