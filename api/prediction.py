from pathlib import Path
import hashlib
import math
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from .schemas import FEATURES


class Predictor:
    version = 'rf-e0-v1'

    def __init__(self, path: Path):
        # Only load the locally trusted Sprint 1 artifact, never a client upload.
        self.sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        self.model = joblib.load(path)
        if not isinstance(self.model, RandomForestClassifier):
            raise ValueError('Expected a RandomForestClassifier')
        if self.model.n_features_in_ != 78 or tuple(self.model.feature_names_in_) != FEATURES:
            raise ValueError('E0 feature names/order mismatch')
        if list(self.model.classes_) != [0, 1]:
            raise ValueError('Expected classes [0, 1]')

    def predict(self, features):
        # Named values are explicitly reordered to the fitted column order.
        row = pd.DataFrame([[features[name] for name in FEATURES]], columns=FEATURES, dtype='float64')
        label = int(self.model.predict(row)[0])
        score = float(self.model.predict_proba(row)[0, 1])
        if label not in (0, 1) or not math.isfinite(score) or not 0 <= score <= 1:
            raise RuntimeError('Invalid model output')
        return ('ATTACK' if label == 1 else 'BENIGN'), score
