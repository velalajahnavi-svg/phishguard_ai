import uuid

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class MLModelInformation(models.Model):
    """Stores metadata and genuine measured evaluation metrics for trained ML models."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    model_version = models.CharField(max_length=100, unique=True, db_index=True)
    algorithm = models.CharField(max_length=100)
    dataset_name = models.CharField(max_length=200)
    dataset_source_url = models.URLField(max_length=500, blank=True)
    dataset_license = models.CharField(max_length=200, blank=True)
    training_samples = models.PositiveIntegerField(default=0)
    validation_samples = models.PositiveIntegerField(default=0)
    test_samples = models.PositiveIntegerField(default=0)
    accuracy = models.FloatField(null=True, blank=True)
    precision = models.FloatField(null=True, blank=True)
    recall = models.FloatField(null=True, blank=True)
    f1_score = models.FloatField(null=True, blank=True)
    roc_auc = models.FloatField(null=True, blank=True)
    shap_explainer_type = models.CharField(max_length=64, blank=True)
    metrics_json = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=False, db_index=True)
    trained_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "pg_ml_model_info"
        ordering = ["-trained_at", "-created_at"]

    def __str__(self) -> str:
        return f"{self.algorithm} ({self.model_version})"


class ScanRecord(models.Model):
    """Stores each URL or QR code phishing analysis record, strictly scoped to its owner."""

    class ScanType(models.TextChoices):
        URL = "URL", "Website URL"
        QR = "QR", "QR Code"

    class Classification(models.TextChoices):
        SAFE = "SAFE", "Safe"
        SUSPICIOUS = "SUSPICIOUS", "Suspicious"
        PHISHING = "PHISHING", "Phishing"
        NOT_APPLICABLE = "NOT_APPLICABLE", "Non-URL Content"

    class RiskLevel(models.TextChoices):
        LOW = "LOW", "Low Risk"
        MEDIUM = "MEDIUM", "Medium Risk"
        HIGH = "HIGH", "High Risk"
        NA = "N/A", "Not Applicable"

    class ContentType(models.TextChoices):
        URL = "url", "URL"
        TEXT = "text", "Plain Text"
        UNSUPPORTED = "unsupported", "Unsupported"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="scans",
        db_index=True,
    )
    scan_type = models.CharField(max_length=10, choices=ScanType.choices, db_index=True)
    content_type = models.CharField(max_length=20, choices=ContentType.choices, default=ContentType.URL)
    submitted_content = models.TextField(help_text="Original submitted URL or decoded QR payload.")
    extracted_url = models.TextField(blank=True, help_text="Normalized URL analyzed by the detection engine.")
    domain = models.CharField(max_length=255, blank=True, db_index=True)

    # QR-specific metadata
    qr_image = models.ImageField(upload_to="qr_uploads/%Y/%m/", null=True, blank=True)
    qr_codes_found = models.PositiveSmallIntegerField(default=0)
    qr_decoder_used = models.CharField(max_length=64, blank=True)
    parent_scan = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="additional_qr_results",
    )

    # Core detection outputs
    classification = models.CharField(max_length=20, choices=Classification.choices, db_index=True)
    risk_score = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(0), MaxValueValidator(100)],
        help_text="Model-generated risk indicator (0-100), not a guaranteed probability of maliciousness.",
    )
    risk_level = models.CharField(max_length=10, choices=RiskLevel.choices, default=RiskLevel.NA)
    ml_probability = models.FloatField(
        null=True,
        blank=True,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
    )
    recommendation = models.TextField(blank=True)

    # Explainability & structured breakdown
    risk_breakdown = models.JSONField(default=dict, blank=True)
    shap_explanation = models.JSONField(default=dict, blank=True)
    typosquatting_result = models.JSONField(default=dict, blank=True)
    extracted_features = models.JSONField(default=dict, blank=True)

    # Model attribution
    model_info = models.ForeignKey(
        MLModelInformation,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="scans",
    )
    model_version = models.CharField(max_length=100, blank=True)
    model_available = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = "pg_scan_records"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "-created_at"]),
            models.Index(fields=["user", "scan_type"]),
            models.Index(fields=["user", "classification"]),
            models.Index(fields=["user", "risk_score"]),
        ]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(risk_score__isnull=True)
                | (models.Q(risk_score__gte=0) & models.Q(risk_score__lte=100)),
                name="valid_risk_score_range",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.scan_type} | {self.classification} | {self.domain or self.submitted_content[:40]}"


class ScanIndicator(models.Model):
    """Individual security indicators detected during a scan (normalized for analytics)."""

    class Severity(models.TextChoices):
        INFO = "info", "Info"
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"

    scan = models.ForeignKey(ScanRecord, on_delete=models.CASCADE, related_name="indicators")
    code = models.CharField(max_length=64, db_index=True)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=10, choices=Severity.choices, default=Severity.LOW)
    category = models.CharField(max_length=40, default="structure")
    description = models.TextField()

    class Meta:
        db_table = "pg_scan_indicators"
        indexes = [
            models.Index(fields=["code", "severity"]),
        ]

    def __str__(self) -> str:
        return f"[{self.severity}] {self.title}"


class ThreatIntelligenceResult(models.Model):
    """Stores optional external threat intelligence lookups (cached by SHA-256 URL hash)."""

    class Provider(models.TextChoices):
        GOOGLE_SAFE_BROWSING = "google_safe_browsing", "Google Safe Browsing"
        VIRUSTOTAL = "virustotal", "VirusTotal"

    class Status(models.TextChoices):
        QUERIED_CLEAN = "queried_clean", "Checked — No Match"
        QUERIED_FLAGGED = "queried_flagged", "Checked — Flagged"
        CACHED = "cached", "Cached Result"
        NOT_CONFIGURED = "not_configured", "Not Configured"
        FAILED = "failed", "Request Failed"
        RATE_LIMITED = "rate_limited", "Rate Limited"
        SKIPPED_SSRF = "skipped_ssrf", "Skipped (Internal Target)"

    scan = models.ForeignKey(ScanRecord, on_delete=models.CASCADE, related_name="threat_intel_results")
    provider = models.CharField(max_length=40, choices=Provider.choices, db_index=True)
    url_hash = models.CharField(max_length=64, db_index=True)
    status = models.CharField(max_length=30, choices=Status.choices)
    is_flagged = models.BooleanField(default=False)
    was_queried = models.BooleanField(default=False)
    summary = models.CharField(max_length=300, blank=True)
    details = models.JSONField(default=dict, blank=True)
    checked_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "pg_threat_intel_results"
        indexes = [
            models.Index(fields=["url_hash", "provider", "-checked_at"]),
        ]
        unique_together = (("scan", "provider"),)

    def __str__(self) -> str:
        return f"{self.provider}: {self.status}"
