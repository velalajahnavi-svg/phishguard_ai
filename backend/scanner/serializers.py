from rest_framework import serializers

from .models import MLModelInformation, ScanIndicator, ScanRecord, ThreatIntelligenceResult


class ScanIndicatorSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanIndicator
        fields = ["id", "code", "title", "severity", "category", "description"]


class ThreatIntelligenceResultSerializer(serializers.ModelSerializer):
    provider_display = serializers.CharField(source="get_provider_display", read_only=True)
    status_display = serializers.CharField(source="get_status_display", read_only=True)

    class Meta:
        model = ThreatIntelligenceResult
        fields = [
            "id",
            "provider",
            "provider_display",
            "status",
            "status_display",
            "is_flagged",
            "was_queried",
            "summary",
            "details",
            "checked_at",
            "expires_at",
        ]


class ScanSummarySerializer(serializers.ModelSerializer):
    indicator_count = serializers.IntegerField(source="indicators.count", read_only=True)
    qr_image_url = serializers.SerializerMethodField()

    class Meta:
        model = ScanRecord
        fields = [
            "id",
            "scan_type",
            "content_type",
            "submitted_content",
            "extracted_url",
            "domain",
            "qr_image_url",
            "qr_codes_found",
            "classification",
            "risk_score",
            "risk_level",
            "ml_probability",
            "model_version",
            "model_available",
            "indicator_count",
            "created_at",
        ]

    def get_qr_image_url(self, obj) -> str | None:
        if not obj.qr_image:
            return None
        request = self.context.get("request")
        if request:
            return request.build_absolute_uri(obj.qr_image.url)
        return obj.qr_image.url


class ScanDetailSerializer(serializers.ModelSerializer):
    indicators = ScanIndicatorSerializer(many=True, read_only=True)
    threat_intel_results = ThreatIntelligenceResultSerializer(many=True, read_only=True)
    additional_qr_results = serializers.SerializerMethodField()
    qr_image_url = serializers.SerializerMethodField()

    class Meta:
        model = ScanRecord
        fields = [
            "id",
            "scan_type",
            "content_type",
            "submitted_content",
            "extracted_url",
            "domain",
            "qr_image_url",
            "qr_codes_found",
            "qr_decoder_used",
            "parent_scan",
            "additional_qr_results",
            "classification",
            "risk_score",
            "risk_level",
            "ml_probability",
            "recommendation",
            "risk_breakdown",
            "shap_explanation",
            "typosquatting_result",
            "extracted_features",
            "model_version",
            "model_available",
            "indicators",
            "threat_intel_results",
            "created_at",
        ]

    def get_qr_image_url(self, obj) -> str | None:
        if not obj.qr_image:
            return None
        request = self.context.get("request")
        if request:
            return request.build_absolute_uri(obj.qr_image.url)
        return obj.qr_image.url

    def get_additional_qr_results(self, obj):
        children = obj.additional_qr_results.all().order_by("created_at")
        if not children.exists():
            return []
        return ScanDetailSerializer(children, many=True, context=self.context).data


class URLScanInputSerializer(serializers.Serializer):
    url = serializers.CharField(max_length=2048, trim_whitespace=True)
    check_threat_intel = serializers.BooleanField(required=False, default=None, allow_null=True)


class QRScanInputSerializer(serializers.Serializer):
    image = serializers.FileField()
    check_threat_intel = serializers.BooleanField(required=False, default=None, allow_null=True)


class MLModelInformationSerializer(serializers.ModelSerializer):
    class Meta:
        model = MLModelInformation
        fields = [
            "model_version",
            "algorithm",
            "dataset_name",
            "dataset_source_url",
            "dataset_license",
            "training_samples",
            "validation_samples",
            "test_samples",
            "accuracy",
            "precision",
            "recall",
            "f1_score",
            "roc_auc",
            "shap_explainer_type",
            "metrics_json",
            "is_active",
            "trained_at",
        ]
