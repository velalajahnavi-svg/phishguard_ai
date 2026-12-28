"""
PhishGuard AI - Reproducible ML Training & Evaluation Pipeline

Features:
- Loads real, publicly available URL phishing dataset (UCI PhiUSIIL by default,
  or any CSV with `url` and `label` columns).
- Cleans, normalizes, and deduplicates URLs.
- Extracts pure lexical/structural URL features via the exact same
  `backend/core_ml/feature_extractor.py` module used in production inference.
- Prevents data leakage by splitting on registrable domain groups
  (train / validation / test = 70% / 15% / 15%).
- Trains & compares:
    1. Logistic Regression (baseline, class-weighted, StandardScaler)
    2. Random Forest Classifier (class-weighted)
    3. XGBoost Classifier (scale_pos_weight)
- Selects best model on validation set prioritizing F1 + phishing recall.
- Reports honest held-out test set metrics (never fabricated).
- Builds and persists a genuine SHAP explainer alongside the trained model.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import shap
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from core_ml.feature_extractor import (  # noqa: E402
    FEATURE_LABELS,
    MODEL_FEATURE_NAMES,
    extract_url_features,
    features_to_vector,
    split_domain,
)

ACTIVE_FEATURES = MODEL_FEATURE_NAMES

DEFAULT_CSV = Path(__file__).resolve().parent / "data" / "raw" / "PhiUSIIL_Phishing_URL_Dataset.csv"
ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"


def load_and_clean_dataset(csv_path: Path, max_samples: int | None = None, seed: int = 42) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load CSV, verify URL & label columns, ensure binary label 1=phishing / 0=legitimate."""
    if not csv_path.exists():
        raise FileNotFoundError(
            f"Dataset CSV not found at {csv_path}. "
            "Run `python ml/download_dataset.py` or pass `--csv path/to/dataset.csv`."
        )

    df_raw = pd.read_csv(csv_path)
    cols_lower = {c.lower().strip(): c for c in df_raw.columns}

    url_col = cols_lower.get("url") or cols_lower.get("urls")
    label_col = cols_lower.get("label") or cols_lower.get("target") or cols_lower.get("is_phishing")
    if not url_col or not label_col:
        raise ValueError(
            f"CSV must contain URL and label columns. Found columns: {list(df_raw.columns)}"
        )

    df = df_raw[[url_col, label_col]].copy()
    df.columns = ["url", "raw_label"]
    df = df.dropna(subset=["url", "raw_label"])
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].str.len() >= 4]

    # Map labels to canonical binary encoding: 1 = PHISHING, 0 = LEGITIMATE
    is_phiusiil = "filename" in cols_lower or "phiusiil" in csv_path.name.lower() or "urlsimilarityindex" in cols_lower
    raw_vals = df["raw_label"]
    if raw_vals.dtype == object:
        mapped = raw_vals.astype(str).str.lower().str.strip().map({
            "phishing": 1, "bad": 1, "malicious": 1, "1": 1, "true": 1,
            "legitimate": 0, "benign": 0, "good": 0, "safe": 0, "0": 0, "false": 0,
        })
        if mapped.isna().any():
            raise ValueError(f"Unrecognized string labels: {raw_vals[mapped.isna()].unique()[:10]}")
        df["label"] = mapped.astype(int)
        label_note = "Mapped string labels to 1=phishing, 0=legitimate."
    elif is_phiusiil:
        # Verified UCI PhiUSIIL convention: 1 = legitimate, 0 = phishing -> invert!
        df["label"] = (raw_vals.astype(int) == 0).astype(int)
        label_note = "Inverted UCI PhiUSIIL label convention (raw 1=legitimate, 0=phishing -> canonical 1=phishing, 0=legitimate)."
    else:
        df["label"] = raw_vals.astype(int)
        label_note = "Used numeric label convention (1=phishing, 0=legitimate)."

    initial_count = len(df)
    df["url_norm"] = df["url"].str.lower().str.rstrip("/")
    df = df.drop_duplicates(subset=["url_norm"]).drop(columns=["url_norm", "raw_label"])
    deduped_count = len(df)

    # Sanity-check class distribution
    counts = df["label"].value_counts().to_dict()
    if 0 not in counts or 1 not in counts:
        raise ValueError(f"Dataset must contain both classes (0 and 1). Found: {counts}")

    # Optional stratified subsampling for faster reproducible training on laptops
    if max_samples and len(df) > max_samples:
        df = (
            df.groupby("label", group_keys=False)
            .apply(lambda g: g.sample(n=max(1, int(round(max_samples * len(g) / len(df)))), random_state=seed))
            .sample(frac=1.0, random_state=seed)
            .reset_index(drop=True)
        )

    dataset_info = {
        "source_name": "UCI PhiUSIIL Phishing URL Dataset" if is_phiusiil else csv_path.name,
        "source_url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset" if is_phiusiil else "User-supplied CSV",
        "license": "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)" if is_phiusiil else "Verify dataset license before redistribution",
        "label_mapping_note": label_note,
        "initial_rows": int(initial_count),
        "rows_after_deduplication": int(deduped_count),
        "rows_used_for_training_eval": int(len(df)),
        "class_distribution": {
            "legitimate": int((df["label"] == 0).sum()),
            "phishing": int((df["label"] == 1).sum()),
        },
        "note": "Only URL strings and ground-truth labels were used; no webpage HTML/content features were included.",
    }
    return df, dataset_info


def extract_feature_matrix(urls: list[str]) -> tuple[np.ndarray, list[str]]:
    """Extract numeric feature matrix and registrable domain groups (for leakage-free splitting)."""
    rows: list[list[float]] = []
    groups: list[str] = []
    total = len(urls)
    t0 = time.time()
    for i, url in enumerate(urls, 1):
        feats, details = extract_url_features(url)
        rows.append(features_to_vector(feats, ACTIVE_FEATURES))
        reg_dom = details["registrable_domain"] or details["hostname"] or f"unknown_{i}"
        groups.append(reg_dom)
        if i % 10000 == 0 or i == total:
            elapsed = time.time() - t0
            print(f"  Extracted features: {i:,}/{total:,} ({elapsed:.1f}s)", flush=True)
    return np.asarray(rows, dtype=np.float32), groups


def evaluate_model(model: Any, X: np.ndarray, y: np.ndarray) -> dict[str, Any]:
    preds = model.predict(X)
    probs = model.predict_proba(X)[:, 1]
    cm = confusion_matrix(y, preds, labels=[0, 1])
    tn, fp, fn, tp = (int(v) for v in cm.ravel())
    fpr, tpr, _ = roc_curve(y, probs)
    # Downsample ROC curve to max 40 points for compact API payload
    step = max(1, len(fpr) // 40)
    roc_points = [
        {"fpr": round(float(fpr[i]), 4), "tpr": round(float(tpr[i]), 4)}
        for i in range(0, len(fpr), step)
    ]
    if roc_points[-1]["fpr"] != 1.0 or roc_points[-1]["tpr"] != 1.0:
        roc_points.append({"fpr": 1.0, "tpr": 1.0})

    return {
        "accuracy": round(float(accuracy_score(y, preds)), 5),
        "precision": round(float(precision_score(y, preds, zero_division=0)), 5),
        "recall": round(float(recall_score(y, preds, zero_division=0)), 5),
        "f1_score": round(float(f1_score(y, preds, zero_division=0)), 5),
        "roc_auc": round(float(roc_auc_score(y, probs)), 5),
        "false_negative_rate": round(float(fn / max(fn + tp, 1)), 5),
        "confusion_matrix": {
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "true_positive": tp,
        },
        "roc_curve": roc_points,
    }


def compute_selection_score(metrics: dict[str, Any]) -> float:
    """
    Selection objective balancing overall F1 and phishing recall
    (prioritizing fewer false negatives on malicious URLs).
    """
    return 0.55 * metrics["f1_score"] + 0.35 * metrics["recall"] + 0.10 * metrics["roc_auc"]


def extract_global_feature_importance(model: Any, model_name: str) -> list[dict[str, Any]]:
    raw_imp = None
    if hasattr(model, "feature_importances_"):
        raw_imp = np.asarray(model.feature_importances_, dtype=float)
    elif hasattr(model, "named_steps") and "clf" in model.named_steps:
        clf = model.named_steps["clf"]
        if hasattr(clf, "coef_"):
            raw_imp = np.abs(np.asarray(clf.coef_[0], dtype=float))
    if raw_imp is None or raw_imp.sum() == 0:
        return []
    norm = raw_imp / raw_imp.sum()
    items = [
        {
            "feature": name,
            "label": FEATURE_LABELS.get(name, name),
            "importance": round(float(val), 5),
        }
        for name, val in zip(ACTIVE_FEATURES, norm)
    ]
    items.sort(key=lambda x: x["importance"], reverse=True)
    return items


def build_shap_explainer(model: Any, model_name: str, X_train: np.ndarray) -> tuple[Any, str]:
    rng = np.random.default_rng(42)
    sample_size = min(200, len(X_train))
    idx = rng.choice(len(X_train), size=sample_size, replace=False)
    background = X_train[idx]

    if model_name in {"Random Forest", "XGBoost"}:
        explainer = shap.TreeExplainer(model)
        explainer_type = "TreeExplainer"
    else:
        scaler = model.named_steps["scaler"]
        clf = model.named_steps["clf"]
        explainer = shap.LinearExplainer(clf, scaler.transform(background))
        explainer_type = "LinearExplainer"
    return explainer, explainer_type


def train_and_save(
    csv_path: Path,
    artifacts_dir: Path,
    max_samples: int | None = 50000,
    seed: int = 42,
) -> dict[str, Any]:
    print(f"[1/6] Loading and cleaning dataset: {csv_path}")
    df, dataset_info = load_and_clean_dataset(csv_path, max_samples=max_samples, seed=seed)
    print(f"      Using {len(df):,} unique URLs | Distribution: {dataset_info['class_distribution']}")

    print("[2/6] Extracting lexical URL features (zero network fetches) ...")
    X, groups = extract_feature_matrix(df["url"].tolist())
    y = df["label"].to_numpy(dtype=np.int32)
    groups_arr = np.asarray(groups)

    print("[3/6] Performing domain-grouped train/val/test split (70/15/15) to prevent data leakage ...")
    gss_test = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=seed)
    train_val_idx, test_idx = next(gss_test.split(X, y, groups=groups_arr))

    gss_val = GroupShuffleSplit(n_splits=1, test_size=0.1765, random_state=seed)
    train_rel, val_rel = next(gss_val.split(X[train_val_idx], y[train_val_idx], groups=groups_arr[train_val_idx]))
    train_idx = train_val_idx[train_rel]
    val_idx = train_val_idx[val_rel]

    X_train, y_train = X[train_idx], y[train_idx]
    X_val, y_val = X[val_idx], y[val_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    # Assert zero domain overlap across splits
    train_domains = set(groups_arr[train_idx])
    val_domains = set(groups_arr[val_idx])
    test_domains = set(groups_arr[test_idx])
    assert train_domains.isdisjoint(val_domains), "Leakage detected between train and val domains!"
    assert train_domains.isdisjoint(test_domains), "Leakage detected between train and test domains!"
    assert val_domains.isdisjoint(test_domains), "Leakage detected between val and test domains!"

    split_info = {
        "strategy": "Domain-grouped split (GroupShuffleSplit) — zero registrable domain overlap across splits",
        "train_samples": int(len(train_idx)),
        "val_samples": int(len(val_idx)),
        "test_samples": int(len(test_idx)),
        "train_phishing": int(y_train.sum()),
        "val_phishing": int(y_val.sum()),
        "test_phishing": int(y_test.sum()),
        "unique_domains_train": int(len(train_domains)),
        "unique_domains_val": int(len(val_domains)),
        "unique_domains_test": int(len(test_domains)),
    }
    print(f"      Split sizes -> train: {len(train_idx):,}, val: {len(val_idx):,}, test: {len(test_idx):,}")

    # Class imbalance ratio for XGBoost
    neg_count = int((y_train == 0).sum())
    pos_count = int((y_train == 1).sum())
    scale_pos_weight = float(neg_count / max(pos_count, 1))

    candidates: dict[str, Any] = {
        "Logistic Regression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                C=1.0,
                random_state=seed,
            )),
        ]),
        "Random Forest": RandomForestClassifier(
            n_estimators=220,
            max_depth=22,
            min_samples_split=4,
            min_samples_leaf=2,
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed,
        ),
        "XGBoost": XGBClassifier(
            n_estimators=260,
            max_depth=7,
            learning_rate=0.08,
            subsample=0.85,
            colsample_bytree=0.85,
            scale_pos_weight=scale_pos_weight,
            eval_metric="logloss",
            n_jobs=-1,
            random_state=seed,
        ),
    }

    print("[4/6] Training and comparing models on validation set ...")
    comparison: list[dict[str, Any]] = []
    trained_models: dict[str, Any] = {}
    for name, model in candidates.items():
        t_start = time.time()
        model.fit(X_train, y_train)
        fit_secs = round(time.time() - t_start, 2)
        val_metrics = evaluate_model(model, X_val, y_val)
        sel_score = compute_selection_score(val_metrics)
        trained_models[name] = model
        comparison.append({
            "name": name,
            "train_seconds": fit_secs,
            "selection_score": round(sel_score, 5),
            "validation_metrics": val_metrics,
        })
        print(
            f"      {name:20s} | Acc={val_metrics['accuracy']:.4f} "
            f"Prec={val_metrics['precision']:.4f} Rec={val_metrics['recall']:.4f} "
            f"F1={val_metrics['f1_score']:.4f} AUC={val_metrics['roc_auc']:.4f} "
            f"FNR={val_metrics['false_negative_rate']:.4f} ({fit_secs:.1f}s)"
        )

    comparison.sort(key=lambda c: c["selection_score"], reverse=True)
    best_name = comparison[0]["name"]
    best_model = trained_models[best_name]
    print(f"[5/6] Selected best model: {best_name}. Evaluating on held-out test set ...")
    test_metrics = evaluate_model(best_model, X_test, y_test)
    print(
        f"      TEST ({best_name}) | Acc={test_metrics['accuracy']:.4f} "
        f"Prec={test_metrics['precision']:.4f} Rec={test_metrics['recall']:.4f} "
        f"F1={test_metrics['f1_score']:.4f} AUC={test_metrics['roc_auc']:.4f} "
        f"CM={test_metrics['confusion_matrix']}"
    )

    # Feature medians for safe vs phishing context in UI
    legit_medians = {
        name: round(float(np.median(X_train[y_train == 0, i])), 4)
        for i, name in enumerate(ACTIVE_FEATURES)
    }
    phish_medians = {
        name: round(float(np.median(X_train[y_train == 1, i])), 4)
        for i, name in enumerate(ACTIVE_FEATURES)
    }

    print(f"[6/6] Building SHAP explainer and saving artifacts to {artifacts_dir} ...")
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    explainer_type = "unavailable"
    try:
        explainer, explainer_type = build_shap_explainer(best_model, best_name, X_train)
        joblib.dump(explainer, artifacts_dir / "shap_explainer.joblib")
        print(f"      SHAP {explainer_type} saved successfully.")
    except Exception as exc:
        print(f"      [WARN] Could not build/save SHAP explainer: {exc}")

    version = f"{best_name.lower().replace(' ', '_')}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}"
    joblib.dump(best_model, artifacts_dir / "model.joblib")

    global_importance = extract_global_feature_importance(best_model, best_name)
    metadata: dict[str, Any] = {
        "model_version": version,
        "selected_model": best_name,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": ACTIVE_FEATURES,
        "feature_count": len(ACTIVE_FEATURES),
        "dataset_bias_mitigation": (
            "Dataset audit revealed UCI PhiUSIIL legitimate URLs are 100% HTTPS bare root homepages "
            "(0% paths/queries). Excluded scheme and path/full-URL-length artifacts from ML inputs "
            "to prevent false positives on legitimate deep links; trained on 24 domain-structural and "
            "security-indicator features instead."
        ),
        "shap_explainer_type": explainer_type,
        "dataset": dataset_info,
        "split": split_info,
        "validation_comparison": comparison,
        "test_metrics": test_metrics,
        "global_feature_importance": global_importance[:20],
        "feature_reference_medians": {
            "legitimate": legit_medians,
            "phishing": phish_medians,
        },
        "disclaimer": (
            "Metrics are measured on a domain-grouped held-out test split using only "
            "lexical/structural URL features. Predictions produce a model-generated risk "
            "indicator (0-100), not a guaranteed probability of maliciousness."
        ),
    }

    with open(artifacts_dir / "metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[DONE] Saved model ({version}) and real evaluation metadata.")
    return metadata


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train PhishGuard AI URL phishing models.")
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="Path to labeled URL CSV dataset.")
    parser.add_argument("--output", type=Path, default=ARTIFACTS_DIR, help="Output directory for model artifacts.")
    parser.add_argument(
        "--max-samples",
        type=int,
        default=80000,
        help="Optional stratified sample cap (0 = use full dataset).",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    cap = None if args.max_samples == 0 else args.max_samples
    train_and_save(args.csv, args.output, max_samples=cap, seed=args.seed)
