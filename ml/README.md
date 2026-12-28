# PhishGuard AI — Machine Learning Pipeline

## Dataset Source & License

By default, `ml/download_dataset.py` downloads the **UCI PhiUSIIL Phishing URL Dataset**:

- **Official Page:** https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- **Authors:** A. Prasad and S. Chandra (2024)
- **License:** Creative Commons Attribution 4.0 International (**CC BY 4.0**)
- **Size:** 235,795 URLs (134,850 legitimate, 100,945 phishing)

Alternative public sources (check terms of use before downloading/redistributing):
- **PhishTank:** https://phishtank.org/developer_info.php
- **OpenPhish Community Feed:** https://openphish.com/feed.txt (non-commercial use only)
- **Tranco Top Sites (benign):** https://tranco-list.eu/

## Why Only Lexical URL Features (and Bias Mitigation)?

PhishGuard AI intentionally **ignores webpage HTML/content columns** from PhiUSIIL and extracts **36 pure lexical/structural/domain features** using the exact shared module `backend/core_ml/feature_extractor.py`. This ensures:
1. **Zero train/serve skew** between offline training and live inference.
2. **Zero SSRF / malware risk** — the platform never fetches or renders untrusted URLs.
3. **Real-world generalization** on newly submitted URLs and QR-extracted links.

**Dataset Bias Audit (Important):** Inspecting the raw UCI PhiUSIIL sample revealed that `label=1` (legitimate) entries are **100% HTTPS bare root homepages (`0%` have paths or queries)**, whereas phishing entries often include paths, queries, or HTTP. To prevent the model from falsely flagging legitimate deep links (e.g., `https://www.google.com/search?q=...`), `ml/train.py` trains on the **24 bias-mitigated domain-structural and explicit security-indicator features** (`MODEL_FEATURE_NAMES`). All 36 features remain extracted and shown in the UI for complete analytical transparency.

## Preventing Data Leakage

`ml/train.py` uses **domain-grouped splitting (`GroupShuffleSplit`)** across registrable domains so that URLs from the same domain never appear simultaneously in training, validation, and test splits.

## How to Train

From the repository root using the backend virtual environment:

```bash
# 1. Download the official UCI PhiUSIIL dataset
backend/.venv/Scripts/python.exe ml/download_dataset.py

# 2. Train, compare Logistic Regression / Random Forest / XGBoost, and save artifacts
backend/.venv/Scripts/python.exe ml/train.py --max-samples 80000

# (Use --max-samples 0 to train on the entire 235k+ deduplicated dataset)
```

Artifacts produced in `ml/artifacts/`:
- `model.joblib` — selected best classifier
- `shap_explainer.joblib` — real SHAP explainer (`TreeExplainer` / `LinearExplainer`)
- `metadata.json` — actual measured validation comparison, held-out test metrics, confusion matrix, ROC curve points, global feature importances, dataset attribution, and feature medians
