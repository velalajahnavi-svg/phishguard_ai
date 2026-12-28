# PhishGuard AI — Intelligent URL & QR Code Phishing Detection System

A production-style, defensive cybersecurity web application focused **exclusively** on:
1. **Website URL Phishing Detection**
2. **QR Code Phishing Detection**

Built with **React + Vite + Tailwind CSS + Recharts**, **Django + Django REST Framework + JWT**, **PostgreSQL**, **Scikit-learn / XGBoost**, **SHAP (Explainable AI)**, and **OpenCV / Pyzbar**.

> **Scope Note:** This project intentionally contains **no** email scanner, spam classifier, or email classification components.

---

## Key Features

- **Website URL Scanner:** Extracts **36 lexical, structural, domain entropy, punycode, redirect, and keyword features** without ever fetching or opening the submitted URL.
- **QR Code Scanner:** Upload PNG, JPG, or JPEG images; supports **single and multiple QR codes** via OpenCV & Pyzbar; clearly separates plain-text non-URL QR payloads; never auto-opens or redirects to decoded links.
- **Genuine Machine Learning Pipeline (`ml/`):** Compares **Logistic Regression** (baseline), **Random Forest**, and **XGBoost** using **domain-grouped train/val/test splits** (zero data leakage) on real publicly available URL datasets (**UCI PhiUSIIL Phishing URL Dataset**, CC BY 4.0).
- **Explainable AI (SHAP):** Real per-prediction SHAP feature contributions (`TreeExplainer` / `LinearExplainer`), diverging impact charts, and grounded human-readable summaries. Never generates fake SHAP explanations.
- **Typosquatting & Lookalike Detection:** Homoglyph normalization + normalized Levenshtein edit distance against major legitimate domains (presented as an explainable indicator, not proof).
- **Intelligent Risk Scoring (0–100):** `0–30 Low (Safe)` · `31–60 Medium (Suspicious)` · `61–100 High (Phishing)` — transparently labeled as a model-generated risk indicator, not a guaranteed probability of maliciousness.
- **Optional Threat Intelligence:** Backend-only **Google Safe Browsing v4** and **VirusTotal v3** integrations with SHA-256 DB caching, timeouts, rate-limit handling, SSRF guards, and honest status reporting (`queried_clean`, `queried_flagged`, `not_configured`, `failed`, `rate_limited`).
- **Secure Authentication & Data Isolation:** Email-based custom User model, password hashing, JWT access/refresh rotation with logout blacklisting, protected routes, strict per-user scan ownership.
- **Real Database-Backed Dashboard & Analytics:** Interactive Recharts visualizations, empty states, date range filters, search/filter scan history, CSV export (with formula-injection neutralization), and measured ML model evaluation metrics.

---

## Project Structure

```text
phishguard_ai/
├── backend/
│   ├── core_ml/                  # Shared feature extractor & SSRF/upload security validators
│   ├── accounts/                 # Custom User model & JWT auth endpoints
│   ├── scanner/                  # Models, ML/SHAP engine, QR decoder, threat intel, REST APIs, tests
│   ├── phishguard/               # Django settings, URLs, WSGI/ASGI
│   ├── requirements.txt
│   ├── Procfile
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── api/                  # Axios client with JWT refresh interceptor
│   │   ├── context/              # AuthContext
│   │   ├── components/           # RiskGauge, ShapChart, ScanResultView, WarningModal, Layout
│   │   ├── pages/                # All 10 pages (Landing, Register, Login, Dashboard, Scanners, History, Analytics, Detail, Profile)
│   │   └── utils/
│   ├── package.json
│   ├── vercel.json
│   └── .env.example
├── ml/
│   ├── download_dataset.py       # Downloads UCI PhiUSIIL dataset (CC BY 4.0)
│   ├── train.py                  # Leak-free domain-grouped training, comparison & SHAP builder
│   ├── artifacts/                # Generated model.joblib, shap_explainer.joblib, metadata.json
│   └── README.md
├── docs/
│   ├── API.md
│   └── DEPLOYMENT.md
├── docker-compose.yml            # Local PostgreSQL 16 service
└── render.yaml                   # Render backend + managed PostgreSQL blueprint
```

---

## Quick Start (Local Development)

### 1. Start PostgreSQL (Recommended)

Using Docker Compose:
```bash
docker compose up -d
```
Or point `DATABASE_URL` in `backend/.env` to any running PostgreSQL instance.

> For quick local testing without PostgreSQL installed, set `USE_SQLITE=True` in `backend/.env`.

### 2. Backend Setup

```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
# Edit backend/.env with your DJANGO_SECRET_KEY and PostgreSQL DATABASE_URL (optional: API keys)

python manage.py makemigrations
python manage.py migrate
python manage.py runserver
```

API docs (Swagger UI): `http://127.0.0.1:8000/api/docs/`  
Health check: `http://127.0.0.1:8000/api/health/`

### 3. Train the ML Model (Genuine Dataset + Real Metrics)

From the repository root:
```bash
backend/.venv/Scripts/python.exe ml/download_dataset.py
backend/.venv/Scripts/python.exe ml/train.py --max-samples 80000
```
Pass `--max-samples 0` to train on all 235,000+ deduplicated UCI PhiUSIIL URLs.  
Artifacts are written to `ml/artifacts/` and loaded automatically by Django.

### 4. Frontend Setup

```bash
cd frontend
npm install
cp .env.example .env
npm run dev
```
Open `http://localhost:5173`.

---

## Running Tests

```bash
cd backend
set USE_SQLITE=True   # or PowerShell: $env:USE_SQLITE="True"
.venv\Scripts\python.exe manage.py test
```

Frontend production build check:
```bash
cd frontend
npm run build
```

---

## Documentation

- [API Documentation](docs/API.md)
- [Deployment Guide (Vercel + Render + PostgreSQL)](docs/DEPLOYMENT.md)
- [ML Pipeline & Dataset Attribution](ml/README.md)

---

## Security Highlights

- Never automatically opens or redirects to analyzed URLs.
- External navigation displays an explicit safety warning modal and uses `rel="noopener noreferrer nofollow"`.
- Strict SSRF guard blocks `localhost`, RFC1918 private IPs, link-local (`169.254.169.254`), and DNS rebinding targets.
- QR uploads enforce extension, MIME, Pillow integrity verification, pixel limit, and max file size (5 MB).
- CSV exports neutralize spreadsheet formula-injection characters (`=`, `+`, `-`, `@`).
- Backend API keys are never exposed in frontend code or health responses.
# phishguard_ai
