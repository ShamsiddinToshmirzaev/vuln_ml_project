"""Ikki ML model: StaticModel (Model 1) va DynamicModel (Model 2)."""
import os

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from .features import dynamic_vector, normalize_code, static_handcrafted

MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models")


class StaticFeaturizer(BaseEstimator, TransformerMixin):
    """TF-IDF (belgi n-gramlari + token) + 12 ta qo'lda tuzilgan belgi."""

    def __init__(self):
        self.char = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, max_features=30000, sublinear_tf=True)
        self.tok = TfidfVectorizer(token_pattern=r"[A-Za-z_$][A-Za-z0-9_]*|[^\sA-Za-z0-9_]", ngram_range=(1, 2),
                                   min_df=2, max_features=15000, sublinear_tf=True, lowercase=True)
        self.scaler = StandardScaler()

    def fit(self, X, y=None):
        norm = [normalize_code(x) for x in X]
        self.char.fit(norm)
        self.tok.fit(norm)
        self.scaler.fit(np.array([static_handcrafted(x) for x in X]))
        return self

    def transform(self, X):
        norm = [normalize_code(x) for x in X]
        hand = self.scaler.transform(np.array([static_handcrafted(x) for x in X]))
        return hstack([self.char.transform(norm), self.tok.transform(norm), csr_matrix(hand * 2.0)]).tocsr()


class StaticModel:
    """MODEL 1 - manba kod satrlari klassifikatori (SAST-ML).
    Sinflar: safe / sqli / hardcoded_credential."""
    name = "static_model.joblib"

    def __init__(self, clf=None):
        self.feat = StaticFeaturizer()
        self.clf = clf if clf is not None else LogisticRegression(C=8.0, max_iter=3000, class_weight="balanced")

    def fit(self, X, y):
        self.clf.fit(self.feat.fit_transform(X), y)
        return self

    def predict(self, X):
        return self.clf.predict(self.feat.transform(X))

    def predict_proba(self, X):
        return self.clf.predict_proba(self.feat.transform(X))

    @property
    def classes_(self):
        return list(self.clf.classes_)

    def save(self, path=None):
        os.makedirs(MODEL_DIR, exist_ok=True)
        joblib.dump(self, path or os.path.join(MODEL_DIR, self.name))

    @classmethod
    def load(cls, path=None):
        return joblib.load(path or os.path.join(MODEL_DIR, cls.name))


class DynamicModel:
    """MODEL 2 - HTTP zond kuzatuvlari klassifikatori (DAST-ML).
    Sinflar: normal / sqli / default_credential / idor."""
    name = "dynamic_model.joblib"

    def __init__(self, clf=None):
        self.clf = clf if clf is not None else RandomForestClassifier(n_estimators=300, max_depth=None, min_samples_leaf=2,
                                                 class_weight="balanced", random_state=42, n_jobs=-1)

    @staticmethod
    def vectorize(observations):
        return np.vstack([dynamic_vector(o) for o in observations])

    def fit(self, observations, y):
        self.clf.fit(self.vectorize(observations), y)
        return self

    def fit_vectors(self, X, y):
        self.clf.fit(X, y)
        return self

    def predict(self, observations):
        return self.clf.predict(self.vectorize(observations))

    def predict_proba(self, observations):
        return self.clf.predict_proba(self.vectorize(observations))

    @property
    def classes_(self):
        return list(self.clf.classes_)

    def save(self, path=None):
        os.makedirs(MODEL_DIR, exist_ok=True)
        joblib.dump(self, path or os.path.join(MODEL_DIR, self.name))

    @classmethod
    def load(cls, path=None):
        return joblib.load(path or os.path.join(MODEL_DIR, cls.name))
