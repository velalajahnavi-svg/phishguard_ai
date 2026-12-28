"""
Singleton ML inference & SHAP explainability engine for PhishGuard AI.

Guarantees:
- Uses the exact shared feature extractor from `core_ml.feature_extractor`.
- Never fabricates ML predictions, probabilities, or SHAP explanations.
- If trained artifacts are missing, reports `available=False` honestly and clearly.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from django.conf import settings

from core_ml.feature_extractor import (
    FEATURE_LABELS,
    FEATURE_NAMES,
    features_to_vector,
)

logger = logging.getLogger(__name__)


class MLEngine:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loaded = False
        self._model = None
        self._explainer = None
        self._metadata: dict[str, Any] = {}
        self._load_error: str | None = None

    def _artifacts_dir(self) -> Path:
        return Path(settings.ML_ARTIFACTS_DIR)

    def load(self, force: bool = False) -> bool:
        with self._lock:
            if self._loaded and not force:
                return self._model is not None

            artifacts = self._artifacts_dir()
            model_path = artifacts / "model.joblib"
            meta_path = artifacts / "metadata.json"
            shap_path = artifacts / "shap_explainer.joblib"

            self._model = None
            self._explainer = None
            self._metadata = {}
            self._load_error = None

            if not model_path.exists() or not meta_path.exists():
                self._load_error = (
                    "Trained ML model artifacts not found. "
                    "Run `python ml/download_dataset.py` and `python ml/train.py` to enable ML inference."
                )
                self._loaded = True
                return False

            try:
                self._model = joblib.load(model_path)
                with open(meta_path, "r", encoding="utf-8") as f:
                    self._metadata = json.load(f)
                if shap_path.exists():
                    try:
                        self._explainer = joblib.load(shap_path)
                    except Exception as exc:
                        logger.warning("SHAP explainer failed to load: %s", exc)
                        self._explainer = None
                self._loaded = True
                return True
            except Exception as exc:
                self._load_error = f"Failed to load ML artifacts: {exc}"
                logger.exception("Error loading ML model")
                self._loaded = True
                return False

    @property
    def is_available(self) -> bool:
        self.load()
        return self._model is not None

    @property
    def metadata(self) -> dict[str, Any]:
        self.load()
        return self._metadata

    @property
    def model_version(self) -> str:
        self.load()
        return self._metadata.get("model_version", "unavailable")

    @property
    def load_error(self) -> str | None:
        self.load()
        return self._load_error

    def predict(self, features: dict[str, float]) -> dict[str, Any]:
        """Run genuine ML inference and SHAP explanation for a single feature dict."""
        if not self.is_available:
            return {
                "available": False,
                "probability": None,
                "predicted_class": None,
                "model_version": "unavailable",
                "algorithm": None,
                "error": self._load_error,
                "shap": {
                    "available": False,
                    "reason": self._load_error or "ML model not loaded.",
                    "explainer_type": None,
                    "contributions": [],
                    "base_value": None,
                    "summary": "Explainable AI (SHAP) is unavailable because no trained ML model is loaded.",
                },
            }

        active_features = self._metadata.get("feature_names") or FEATURE_NAMES
        vector = np.asarray([features_to_vector(features, active_features)], dtype=np.float32)
        probs = self._model.predict_proba(vector)[0]
        phishing_prob = float(probs[1])
        pred_class = int(phishing_prob >= 0.5)
        algorithm = self._metadata.get("selected_model", type(self._model).__name__)

        shap_payload = self._compute_shap(vector, features, algorithm, phishing_prob)

        return {
            "available": True,
            "probability": round(phishing_prob, 5),
            "predicted_class": pred_class,
            "model_version": self.model_version,
            "algorithm": algorithm,
            "error": None,
            "shap": shap_payload,
        }

    def _compute_shap(
        self,
        vector: np.ndarray,
        features: dict[str, float],
        algorithm: str,
        phishing_prob: float,
    ) -> dict[str, Any]:
        if self._explainer is None:
            return {
                "available": False,
                "reason": "SHAP explainer artifact is not installed for the active model.",
                "explainer_type": None,
                "contributions": [],
                "base_value": None,
                "summary": "SHAP feature attribution is currently unavailable for this model.",
            }

        try:
            input_for_shap = vector
            if hasattr(self._model, "named_steps") and "scaler" in self._model.named_steps:
                input_for_shap = self._model.named_steps["scaler"].transform(vector)

            raw_values = self._explainer.shap_values(input_for_shap)
            # Handle binary classifier output formats across SHAP versions:
            # - list of two arrays [class0, class1]
            # - 3D ndarray (n_samples, n_features, n_classes)
            # - 2D ndarray (n_samples, n_features)
            if isinstance(raw_values, list):
                sv = np.asarray(raw_values[1 if len(raw_values) > 1 else 0])[0]
            else:
                arr = np.asarray(raw_values)
                if arr.ndim == 3:
                    sv = arr[0, :, 1 if arr.shape[2] > 1 else 0]
                elif arr.ndim == 2:
                    sv = arr[0]
                else:
                    sv = arr.reshape(-1)

            expected = getattr(self._explainer, "expected_value", None)
            base_val = None
            if expected is not None:
                exp_arr = np.asarray(expected).reshape(-1)
                base_val = float(exp_arr[1] if len(exp_arr) > 1 else exp_arr[0])

            active_features = self._metadata.get("feature_names") or FEATURE_NAMES
            contributions = []
            for idx, name in enumerate(active_features):
                impact = float(sv[idx])
                contributions.append({
                    "feature": name,
                    "label": FEATURE_LABELS.get(name, name),
                    "value": round(float(features.get(name, 0.0)), 4),
                    "shap_value": round(impact, 5),
                    "direction": "increases_risk" if impact > 0 else "reduces_risk",
                })

            contributions.sort(key=lambda c: abs(c["shap_value"]), reverse=True)
            top_contributions = contributions[:12]

            # Build grounded human-readable summary directly from top SHAP drivers
            top_risk = [c["label"].lower() for c in contributions if c["shap_value"] > 0.01][:3]
            top_safe = [c["label"].lower() for c in contributions if c["shap_value"] < -0.01][:3]

            if phishing_prob >= 0.5 and top_risk:
                summary = (
                    f"The {algorithm} model flagged elevated phishing risk primarily driven by "
                    f"{', '.join(top_risk)}."
                )
            elif phishing_prob < 0.5 and top_safe:
                summary = (
                    f"The {algorithm} model assessed lower risk primarily due to "
                    f"{', '.join(top_safe)}."
                )
            else:
                summary = (
                    f"The {algorithm} model weighed all {len(active_features)} URL features; "
                    f"no single feature dominated this prediction."
                )

            return {
                "available": True,
                "reason": None,
                "explainer_type": self._metadata.get("shap_explainer_type", type(self._explainer).__name__),
                "base_value": round(base_val, 5) if base_val is not None else None,
                "contributions": top_contributions,
                "summary": summary,
            }
        except Exception as exc:
            logger.warning("Failed to compute SHAP explanation: %s", exc)
            return {
                "available": False,
                "reason": f"SHAP calculation failed: {exc}",
                "explainer_type": self._metadata.get("shap_explainer_type"),
                "contributions": [],
                "base_value": None,
                "summary": "SHAP explanation could not be generated for this scan.",
            }


# Process-wide singleton
ml_engine = MLEngine()
