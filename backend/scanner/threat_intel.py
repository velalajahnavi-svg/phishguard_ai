"""
Optional external threat intelligence integrations:
  - Google Safe Browsing API v4
  - VirusTotal API v3

Strict guarantees:
- API keys come strictly from backend environment variables.
- Never exposes API keys to frontend clients.
- Honors timeouts, handles HTTP 429 rate limits, and caches results in PostgreSQL/DB.
- NEVER claims a URL was checked if credentials are missing or the request failed.
"""

from __future__ import annotations

import base64
import hashlib
import logging
from datetime import timedelta
from typing import Any

import requests
from django.conf import settings
from django.utils import timezone

from core_ml.security_validators import assert_safe_ssrf_target

from .models import ThreatIntelligenceResult

logger = logging.getLogger(__name__)


def _url_sha256(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _find_cached_result(url_hash: str, provider: str) -> ThreatIntelligenceResult | None:
    now = timezone.now()
    return (
        ThreatIntelligenceResult.objects.filter(
            url_hash=url_hash,
            provider=provider,
            was_queried=True,
            expires_at__gt=now,
        )
        .exclude(status__in=[
            ThreatIntelligenceResult.Status.FAILED,
            ThreatIntelligenceResult.Status.RATE_LIMITED,
            ThreatIntelligenceResult.Status.NOT_CONFIGURED,
        ])
        .order_by("-checked_at")
        .first()
    )


def _check_google_safe_browsing(url: str, url_hash: str) -> dict[str, Any]:
    provider = ThreatIntelligenceResult.Provider.GOOGLE_SAFE_BROWSING
    api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY
    if not api_key:
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.NOT_CONFIGURED,
            "is_flagged": False,
            "was_queried": False,
            "summary": "Google Safe Browsing API key is not configured on the backend.",
            "details": {},
            "expires_at": None,
        }

    cached = _find_cached_result(url_hash, provider)
    if cached:
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.CACHED,
            "is_flagged": cached.is_flagged,
            "was_queried": True,
            "summary": f"Cached result: {cached.summary}",
            "details": {**cached.details, "cached_from": cached.checked_at.isoformat()},
            "expires_at": cached.expires_at,
        }

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "phishguard-ai", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    expires_at = timezone.now() + timedelta(hours=settings.THREAT_INTEL_CACHE_TTL_HOURS)
    try:
        resp = requests.post(endpoint, json=payload, timeout=settings.THREAT_INTEL_TIMEOUT_SECONDS)
        if resp.status_code == 429:
            return {
                "provider": provider,
                "url_hash": url_hash,
                "status": ThreatIntelligenceResult.Status.RATE_LIMITED,
                "is_flagged": False,
                "was_queried": False,
                "summary": "Google Safe Browsing rate limit reached; try again later.",
                "details": {"http_status": 429},
                "expires_at": None,
            }
        resp.raise_for_status()
        data = resp.json()
        matches = data.get("matches") or []
        if matches:
            threat_types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
            return {
                "provider": provider,
                "url_hash": url_hash,
                "status": ThreatIntelligenceResult.Status.QUERIED_FLAGGED,
                "is_flagged": True,
                "was_queried": True,
                "summary": f"Flagged by Google Safe Browsing ({', '.join(threat_types)}).",
                "details": {"threat_types": threat_types, "match_count": len(matches)},
                "expires_at": expires_at,
            }
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.QUERIED_CLEAN,
            "is_flagged": False,
            "was_queried": True,
            "summary": "No matches found in Google Safe Browsing.",
            "details": {"match_count": 0},
            "expires_at": expires_at,
        }
    except requests.Timeout:
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.FAILED,
            "is_flagged": False,
            "was_queried": False,
            "summary": "Google Safe Browsing request timed out.",
            "details": {"error": "timeout"},
            "expires_at": None,
        }
    except requests.RequestException as exc:
        logger.warning("Google Safe Browsing lookup failed: %s", type(exc).__name__)
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.FAILED,
            "is_flagged": False,
            "was_queried": False,
            "summary": "Google Safe Browsing lookup failed due to a network or API error.",
            "details": {"error": type(exc).__name__},
            "expires_at": None,
        }


def _check_virustotal(url: str, url_hash: str) -> dict[str, Any]:
    provider = ThreatIntelligenceResult.Provider.VIRUSTOTAL
    api_key = settings.VIRUSTOTAL_API_KEY
    if not api_key:
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.NOT_CONFIGURED,
            "is_flagged": False,
            "was_queried": False,
            "summary": "VirusTotal API key is not configured on the backend.",
            "details": {},
            "expires_at": None,
        }

    cached = _find_cached_result(url_hash, provider)
    if cached:
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.CACHED,
            "is_flagged": cached.is_flagged,
            "was_queried": True,
            "summary": f"Cached result: {cached.summary}",
            "details": {**cached.details, "cached_from": cached.checked_at.isoformat()},
            "expires_at": cached.expires_at,
        }

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": api_key}
    expires_at = timezone.now() + timedelta(hours=settings.THREAT_INTEL_CACHE_TTL_HOURS)
    try:
        resp = requests.get(endpoint, headers=headers, timeout=settings.THREAT_INTEL_TIMEOUT_SECONDS)
        if resp.status_code == 429:
            return {
                "provider": provider,
                "url_hash": url_hash,
                "status": ThreatIntelligenceResult.Status.RATE_LIMITED,
                "is_flagged": False,
                "was_queried": False,
                "summary": "VirusTotal API rate limit reached; try again later.",
                "details": {"http_status": 429},
                "expires_at": None,
            }
        if resp.status_code == 404:
            return {
                "provider": provider,
                "url_hash": url_hash,
                "status": ThreatIntelligenceResult.Status.QUERIED_CLEAN,
                "is_flagged": False,
                "was_queried": True,
                "summary": "No existing VirusTotal report found for this URL.",
                "details": {"http_status": 404},
                "expires_at": timezone.now() + timedelta(hours=2),
            }
        resp.raise_for_status()
        data = resp.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        flagged = (malicious > 0) or (suspicious >= 2)
        summary = (
            f"Flagged by {malicious} malicious and {suspicious} suspicious engine(s)."
            if flagged
            else f"No threat consensus ({malicious} malicious, {suspicious} suspicious, {harmless} harmless)."
        )
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.QUERIED_FLAGGED if flagged else ThreatIntelligenceResult.Status.QUERIED_CLEAN,
            "is_flagged": flagged,
            "was_queried": True,
            "summary": summary,
            "details": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": int(stats.get("undetected", 0)),
            },
            "expires_at": expires_at,
        }
    except requests.Timeout:
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.FAILED,
            "is_flagged": False,
            "was_queried": False,
            "summary": "VirusTotal request timed out.",
            "details": {"error": "timeout"},
            "expires_at": None,
        }
    except requests.RequestException as exc:
        logger.warning("VirusTotal lookup failed: %s", type(exc).__name__)
        return {
            "provider": provider,
            "url_hash": url_hash,
            "status": ThreatIntelligenceResult.Status.FAILED,
            "is_flagged": False,
            "was_queried": False,
            "summary": "VirusTotal lookup failed due to a network or API error.",
            "details": {"error": type(exc).__name__},
            "expires_at": None,
        }


def run_threat_intelligence_checks(url: str, enabled: bool = True) -> list[dict[str, Any]]:
    """Run configured external threat intelligence checks safely (never fetches target URL)."""
    url_hash = _url_sha256(url)
    if not enabled:
        return []

    is_safe, reason = assert_safe_ssrf_target(url)
    if not is_safe:
        return [
            {
                "provider": provider,
                "url_hash": url_hash,
                "status": ThreatIntelligenceResult.Status.SKIPPED_SSRF,
                "is_flagged": False,
                "was_queried": False,
                "summary": reason,
                "details": {},
                "expires_at": None,
            }
            for provider in (
                ThreatIntelligenceResult.Provider.GOOGLE_SAFE_BROWSING,
                ThreatIntelligenceResult.Provider.VIRUSTOTAL,
            )
        ]

    return [
        _check_google_safe_browsing(url, url_hash),
        _check_virustotal(url, url_hash),
    ]


def get_threat_intel_config_status() -> dict[str, bool]:
    """Return boolean flags only — never leak API keys."""
    return {
        "google_safe_browsing_configured": bool(settings.GOOGLE_SAFE_BROWSING_API_KEY),
        "virustotal_configured": bool(settings.VIRUSTOTAL_API_KEY),
    }
