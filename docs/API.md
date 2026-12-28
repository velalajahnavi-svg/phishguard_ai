# PhishGuard AI — REST API Reference

Base URL: `/api`  
Interactive Swagger UI: `/api/docs/`  
OpenAPI Schema: `/api/schema/`

All protected endpoints require header:
```http
Authorization: Bearer <access_token>
```

## Health Check
- `GET /api/health/` (public) — database connectivity, ML model status, QR engine availability, threat intelligence configuration flags (booleans only, never keys).

## Authentication (`/api/auth/`)
- `POST /api/auth/register/` — register user and receive JWT tokens.
- `POST /api/auth/login/` — authenticate with `email` and `password`.
- `POST /api/auth/logout/` — blacklist refresh token.
- `POST /api/auth/refresh/` — rotate refresh token and obtain new access token.
- `GET /api/auth/profile/` — retrieve authenticated user's profile and scan counts.
- `PATCH /api/auth/profile/` — update `username`, `full_name`, `organization`, `job_title`, `enable_threat_intel`.
- `POST /api/auth/change-password/` — change account password.

## URL & QR Scanning (`/api/scanner/`)
- `POST /api/scanner/url/` — body: `{ "url": "https://example.com", "check_threat_intel": true }`.
- `POST /api/scanner/qr/` — `multipart/form-data` with `image` (PNG/JPG/JPEG, max 5 MB) and optional `check_threat_intel`. Returns single or multiple decoded QR results.
- `GET /api/scanner/scans/` — paginated list of authenticated user's scans. Supports query params: `search`, `scan_type` (`URL`/`QR`), `classification` (`SAFE`/`SUSPICIOUS`/`PHISHING`/`NOT_APPLICABLE`), `date_from`, `date_to`.
- `GET /api/scanner/scans/{uuid}/` — detailed scan report (owner only).
- `DELETE /api/scanner/scans/{uuid}/` — delete scan record (owner only).
- `GET /api/scanner/scans/export-csv/` — download filtered user scans as CSV.
- `GET /api/scanner/model-info/` — retrieve real ML model evaluation metrics & dataset metadata.

## Analytics (`/api/analytics/`)
- `GET /api/analytics/dashboard/` — KPI counts, URL vs QR breakdown, risk distribution, 14-day trend, recent scans.
- `GET /api/analytics/overview/` — full analytics supporting `days`, `date_from`, `date_to` (daily & monthly trends, classification dist, URL vs QR, top indicators, risk score histogram).
