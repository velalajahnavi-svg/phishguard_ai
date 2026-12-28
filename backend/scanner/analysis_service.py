"""
Unified URL risk assessment and scan persistence service.
Shared by BOTH URL Scanner and QR Code Scanner so QR-extracted URLs
go through the exact same detection engine, XAI, typosquatting, and threat intel pipeline.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from core_ml.feature_extractor import extract_url_features
from core_ml.security_validators import is_likely_url, validate_submitted_url

from .ml_engine import ml_engine
from .models import MLModelInformation, ScanIndicator, ScanRecord, ThreatIntelligenceResult
from .threat_intel import run_threat_intelligence_checks


def get_or_sync_active_model_info() -> MLModelInformation | None:
    """Sync active model metadata from disk into the database so scans have a proper FK."""
    if not ml_engine.is_available:
        return None
    meta = ml_engine.metadata
    version = meta.get("model_version")
    if not version:
        return None

    dataset = meta.get("dataset", {})
    split = meta.get("split", {})
    test_m = meta.get("test_metrics", {})
    trained_at = None
    raw_ts = meta.get("trained_at")
    if raw_ts:
        try:
            trained_at = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        except ValueError:
            trained_at = None

    obj, _ = MLModelInformation.objects.update_or_create(
        model_version=version,
        defaults={
            "algorithm": meta.get("selected_model", "Unknown"),
            "dataset_name": dataset.get("source_name", "Unknown"),
            "dataset_source_url": dataset.get("source_url", ""),
            "dataset_license": dataset.get("license", ""),
            "training_samples": int(split.get("train_samples", 0)),
            "validation_samples": int(split.get("val_samples", 0)),
            "test_samples": int(split.get("test_samples", 0)),
            "accuracy": test_m.get("accuracy"),
            "precision": test_m.get("precision"),
            "recall": test_m.get("recall"),
            "f1_score": test_m.get("f1_score"),
            "roc_auc": test_m.get("roc_auc"),
            "shap_explainer_type": meta.get("shap_explainer_type", ""),
            "metrics_json": meta,
            "is_active": True,
            "trained_at": trained_at,
        },
    )
    MLModelInformation.objects.exclude(pk=obj.pk).filter(is_active=True).update(is_active=False)
    return obj


def _compute_risk_score(
    ml_result: dict[str, Any],
    indicators: list[dict[str, str]],
    typosquat_score: float,
    threat_intel_results: list[dict[str, Any]],
) -> tuple[int, str, str, dict[str, Any]]:
    """
    Combine ML model probability, verified structural/lexical indicators,
    typosquatting similarity, and external threat intelligence flags into
    a transparent 0-100 risk indicator.

    Score bands:
      0-30  : LOW      -> SAFE
      31-60 : MEDIUM   -> SUSPICIOUS
      61-100: HIGH     -> PHISHING
    """
    high_count = sum(1 for i in indicators if i["severity"] == "high")
    med_count = sum(1 for i in indicators if i["severity"] == "medium")
    low_count = sum(1 for i in indicators if i["severity"] == "low")

    # Deterministic indicator weight (capped)
    heuristic_points = min(high_count * 16 + med_count * 7 + low_count * 3, 75)
    typo_points = round(typosquat_score * 20) if typosquat_score >= 0.7 else 0
    ti_flagged = any(r.get("is_flagged") for r in threat_intel_results)
    ti_points = 35 if ti_flagged else 0

    if ml_result["available"] and ml_result["probability"] is not None:
        ml_component = round(ml_result["probability"] * 100)
        # Blend 70% genuine ML output + 30% verified heuristic indicator signal
        base_score = 0.70 * ml_component + 0.30 * min(heuristic_points + typo_points, 100)
        # Allow strong verified red flags (threat intel match or exact brand homoglyph + high indicator count) to elevate score
        if ti_flagged:
            base_score = max(base_score, 85.0)
        elif typosquat_score >= 0.90 and high_count >= 1:
            base_score = max(base_score, 72.0)
        score = int(round(max(0.0, min(100.0, base_score))))
        formula = (
            "Weighted combination: 70% ML model phishing probability + 30% verified "
            "structural/lexical indicator score"
            + (" + threat intelligence elevation (flagged externally)" if ti_flagged else "")
            + "."
        )
    else:
        # Honest fallback when ML model has not yet been trained
        score = int(min(100, heuristic_points + typo_points + ti_points))
        ml_component = None
        formula = (
            "Heuristic-only mode (trained ML model artifacts not loaded). "
            "Based strictly on verified structural/lexical indicators, typosquatting checks, and threat intel."
        )

    if score >= 61:
        classification = ScanRecord.Classification.PHISHING
        risk_level = ScanRecord.RiskLevel.HIGH
    elif score >= 31:
        classification = ScanRecord.Classification.SUSPICIOUS
        risk_level = ScanRecord.RiskLevel.MEDIUM
    else:
        classification = ScanRecord.Classification.SAFE
        risk_level = ScanRecord.RiskLevel.LOW

    breakdown = {
        "ml_probability_score": ml_component,
        "ml_weight": 0.70 if ml_result["available"] else 0.0,
        "indicator_score": min(heuristic_points, 100),
        "typosquatting_bonus": typo_points,
        "threat_intel_flagged": ti_flagged,
        "high_severity_indicators": high_count,
        "medium_severity_indicators": med_count,
        "low_severity_indicators": low_count,
        "formula_explanation": formula,
        "score_note": "This score (0-100) is a model-generated risk indicator, not a guaranteed probability of maliciousness.",
    }
    return score, classification, risk_level, breakdown


def _recommendation_for(classification: str, details: dict[str, Any]) -> str:
    if classification == ScanRecord.Classification.PHISHING:
        return (
            "High phishing risk detected. Do NOT open this link, enter personal information, "
            "or submit login credentials. Verify the destination independently using the "
            "organization's official website or app."
        )
    if classification == ScanRecord.Classification.SUSPICIOUS:
        extra = ""
        if details.get("is_shortener"):
            extra = " Because this is a shortened URL, its true destination is hidden."
        return (
            "Caution advised: this URL shows suspicious characteristics."
            f"{extra} Double-check the exact domain spelling before proceeding and avoid entering sensitive data."
        )
    if classification == ScanRecord.Classification.SAFE:
        return (
            "Low risk detected based on URL structure and model analysis. "
            "Still exercise normal caution — remember that HTTPS encryption alone does not guarantee safety."
        )
    return (
        "This QR code does not appear to contain a website URL, so URL phishing analysis is not applicable. "
        "Review the decoded content carefully before taking any action."
    )


def analyze_and_save_url(
    user,
    raw_url: str,
    scan_type: str = ScanRecord.ScanType.URL,
    qr_image=None,
    qr_codes_found: int = 0,
    qr_decoder_used: str = "",
    parent_scan: ScanRecord | None = None,
    use_threat_intel: bool | None = None,
) -> ScanRecord:
    """Validate, extract features, run ML + SHAP + threat intel, and save ScanRecord."""
    valid, normalized_url, err = validate_submitted_url(raw_url)
    if not valid:
        raise ValueError(err)

    features, details = extract_url_features(normalized_url)
    ml_result = ml_engine.predict(features)
    model_info = get_or_sync_active_model_info() if ml_result["available"] else None

    should_check_ti = user.enable_threat_intel if use_threat_intel is None else bool(use_threat_intel)
    ti_results = run_threat_intelligence_checks(normalized_url, enabled=should_check_ti)

    score, classification, risk_level, breakdown = _compute_risk_score(
        ml_result=ml_result,
        indicators=details["indicators"],
        typosquat_score=features["typosquatting_score"],
        threat_intel_results=ti_results,
    )
    recommendation = _recommendation_for(classification, details)

    record = ScanRecord.objects.create(
        user=user,
        scan_type=scan_type,
        content_type=ScanRecord.ContentType.URL,
        submitted_content=raw_url.strip(),
        extracted_url=normalized_url,
        domain=details.get("registrable_domain") or details.get("hostname", "")[:255],
        qr_image=qr_image,
        qr_codes_found=qr_codes_found,
        qr_decoder_used=qr_decoder_used,
        parent_scan=parent_scan,
        classification=classification,
        risk_score=score,
        risk_level=risk_level,
        ml_probability=ml_result["probability"],
        recommendation=recommendation,
        risk_breakdown=breakdown,
        shap_explanation=ml_result["shap"],
        typosquatting_result=details["typosquatting"],
        extracted_features={
            "numeric": features,
            "metadata": {
                "scheme": details["scheme"],
                "hostname": details["hostname"],
                "subdomain": details["subdomain"],
                "registrable_domain": details["registrable_domain"],
                "tld": details["tld"],
                "port": details["port"],
                "is_shortener": details["is_shortener"],
                "is_https": details["is_https"],
                "is_ip_address": details["is_ip_address"],
                "has_punycode": details["has_punycode"],
                "found_keywords": details["found_keywords"],
                "found_path_query_keywords": details["found_path_query_keywords"],
            },
        },
        model_info=model_info,
        model_version=ml_result["model_version"],
        model_available=ml_result["available"],
    )

    if details["indicators"]:
        ScanIndicator.objects.bulk_create([
            ScanIndicator(
                scan=record,
                code=ind["code"],
                title=ind["title"],
                severity=ind["severity"],
                category=ind.get("category", "structure"),
                description=ind["description"],
            )
            for ind in details["indicators"]
        ])

    if ti_results:
        ThreatIntelligenceResult.objects.bulk_create([
            ThreatIntelligenceResult(
                scan=record,
                provider=res["provider"],
                url_hash=res["url_hash"],
                status=res["status"],
                is_flagged=res["is_flagged"],
                was_queried=res["was_queried"],
                summary=res["summary"],
                details=res["details"],
                expires_at=res["expires_at"],
            )
            for res in ti_results
        ])

    return record


def save_non_url_qr_record(
    user,
    payload: str,
    qr_image=None,
    qr_codes_found: int = 1,
    qr_decoder_used: str = "",
    parent_scan: ScanRecord | None = None,
) -> ScanRecord:
    """Persist a decoded QR code whose content is plain text / non-URL (not analyzed as a URL)."""
    stripped = payload.strip()
    lower = stripped.lower()
    if lower.startswith(("javascript:", "data:", "vbscript:", "file:")):
        content_type = ScanRecord.ContentType.UNSUPPORTED
        classification = ScanRecord.Classification.SUSPICIOUS
        risk_level = ScanRecord.RiskLevel.MEDIUM
        risk_score = 55
        recommendation = (
            "This QR code contains a potentially unsafe non-HTTP URI scheme. "
            "Do NOT execute or open this payload."
        )
    else:
        content_type = ScanRecord.ContentType.TEXT
        classification = ScanRecord.Classification.NOT_APPLICABLE
        risk_level = ScanRecord.RiskLevel.NA
        risk_score = None
        recommendation = _recommendation_for(classification, {})

    record = ScanRecord.objects.create(
        user=user,
        scan_type=ScanRecord.ScanType.QR,
        content_type=content_type,
        submitted_content=stripped,
        extracted_url="",
        domain="",
        qr_image=qr_image,
        qr_codes_found=qr_codes_found,
        qr_decoder_used=qr_decoder_used,
        parent_scan=parent_scan,
        classification=classification,
        risk_score=risk_score,
        risk_level=risk_level,
        ml_probability=None,
        recommendation=recommendation,
        risk_breakdown={
            "note": "URL phishing detection is only applied to HTTP/HTTPS URL payloads.",
        },
        shap_explanation={
            "available": False,
            "reason": "Non-URL QR payload; ML URL classifier was not invoked.",
            "contributions": [],
            "summary": "SHAP explanation is not applicable for non-URL QR text.",
        },
        model_available=ml_engine.is_available,
        model_version=ml_engine.model_version if ml_engine.is_available else "",
    )

    if content_type == ScanRecord.ContentType.UNSUPPORTED:
        ScanIndicator.objects.create(
            scan=record,
            code="UNSAFE_URI_SCHEME",
            title="Potentially Unsafe URI Scheme in QR Payload",
            severity=ScanIndicator.Severity.HIGH,
            category="obfuscation",
            description="The QR payload uses a non-HTTP scheme that could trigger unsafe behavior in some readers.",
        )

    return record


def classify_qr_payload_is_url(payload: str) -> bool:
    return is_likely_url(payload)
