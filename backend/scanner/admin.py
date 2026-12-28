from django.contrib import admin

from .models import MLModelInformation, ScanIndicator, ScanRecord, ThreatIntelligenceResult


class ScanIndicatorInline(admin.TabularInline):
    model = ScanIndicator
    extra = 0
    readonly_fields = ("code", "title", "severity", "category", "description")


class ThreatIntelInline(admin.TabularInline):
    model = ThreatIntelligenceResult
    extra = 0
    readonly_fields = ("provider", "status", "is_flagged", "was_queried", "summary", "checked_at")


@admin.register(ScanRecord)
class ScanRecordAdmin(admin.ModelAdmin):
    list_display = ("scan_type", "domain", "classification", "risk_score", "user", "model_version", "created_at")
    list_filter = ("scan_type", "classification", "risk_level", "model_available")
    search_fields = ("submitted_content", "extracted_url", "domain", "user__email")
    readonly_fields = ("id", "created_at")
    inlines = [ScanIndicatorInline, ThreatIntelInline]


@admin.register(MLModelInformation)
class MLModelInformationAdmin(admin.ModelAdmin):
    list_display = ("model_version", "algorithm", "dataset_name", "accuracy", "recall", "f1_score", "roc_auc", "is_active")
    list_filter = ("algorithm", "is_active")
    readonly_fields = ("id", "created_at")
