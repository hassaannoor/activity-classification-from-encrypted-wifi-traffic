"""Loads the trained classifier and provides flow-level prediction."""

from __future__ import annotations
import json
import warnings
from pathlib import Path

import joblib
import numpy as np

from .iscx_features import FEATURE_NAMES, extract
from .flow_aggregator import CompletedFlow

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "artifacts"


class FlowClassifier:
    def __init__(self, artifacts_dir: Path = ARTIFACTS_DIR):
        self.model = joblib.load(artifacts_dir / "model.joblib")
        self.label_encoder = joblib.load(artifacts_dir / "label_encoder.joblib")
        self.feature_names: list[str] = json.loads(
            (artifacts_dir / "feature_names.json").read_text()
        )

        unknown = [n for n in self.feature_names if n not in FEATURE_NAMES]
        if unknown:
            warnings.warn(
                f"Trained schema includes columns not produced by iscx_features: "
                f"{unknown}. Inference will pass 0.0 for these. Either rename or "
                f"extend iscx_features.extract() to match.",
                stacklevel=2,
            )

    def predict_flow(self, flow: CompletedFlow) -> tuple[str, np.ndarray]:
        feats = extract(flow.packets)
        row = np.array([feats.get(k, 0.0) for k in self.feature_names], dtype=np.float64)
        proba = None
        pred = self.model.predict(row.reshape(1, -1))
        try:
            proba = self.model.predict_proba(row.reshape(1, -1))[0]
        except AttributeError:
            pass
        label = self.label_encoder.inverse_transform(pred)[0]
        return label, proba

    @property
    def classes(self) -> list[str]:
        return list(self.label_encoder.classes_)
