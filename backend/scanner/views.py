import csv
from collections import Counter
from datetime import datetime, timedelta

from django.conf import settings
from django.core.files.base import ContentFile
from django.db import connection
from django.db.models import Avg, Count, Q
from django.db.models.functions import TruncDate, TruncMonth
from django.http import HttpResponse
from django.utils import timezone
from rest_framework import generics, permissions, status
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from core_ml.security_validators import validate_qr_image_upload

from .analysis_service import (
    analyze_and_save_url,
    classify_qr_payload_is_url,
    save_non_url_qr_record,
)
from .ml_engine import ml_engine
from .models import ScanIndicator, ScanRecord
from .qr_decoder import decode_qr_image, get_qr_engine_status
from .serializers import (
    QRScanInputSerializer,
    ScanDetailSerializer,
    ScanSummarySerializer,
    URLScanInputSerializer,
)
from .threat_intel import get_threat_intel_config_status


def _sanitize_csv_cell(value) -> str:
    """Prevent CSV formula injection when exported files are opened in spreadsheet apps."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _apply_scan_filters(queryset, params):
    scan_type = params.get("scan_type", "").strip().upper()
    if scan_type in (ScanRecord.ScanType.URL, ScanRecord.ScanType.QR):
        queryset = queryset.filter(scan_type=scan_type)

    classification = params.get("classification", "").strip().upper()
    if classification in {c[0] for c in ScanRecord.Classification.choices}:
        queryset = queryset.filter(classification=classification)

    search = params.get("search", "").strip()
    if search:
        queryset = queryset.filter(
            Q(submitted_content__icontains=search)
            | Q(extracted_url__icontains=search)
            | Q(domain__icontains=search)
        )

    date_from = params.get("date_from", "").strip()
    if date_from:
        try:
            dt = datetime.strptime(date_from, "%Y-%m-%d").date()
            queryset = queryset.filter(created_at__date__gte=dt)
        except ValueError:
            pass

    date_to = params.get("date_to", "").strip()
    if date_to:
        try:
            dt = datetime.strptime(date_to, "%Y-%m-%d").date()
            queryset = queryset.filter(created_at__date__lte=dt)
        except ValueError:
            pass

    return queryset


class HealthCheckView(APIView):
    permission_classes = [permissions.AllowAny]

    def get(self, request):
        db_ok = True
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
        except Exception:
            db_ok = False

        return Response({
            "status": "ok" if db_ok else "degraded",
            "database_connected": db_ok,
            "database_engine": settings.DATABASES["default"]["ENGINE"].split(".")[-1],
            "ml_model": {
                "available": ml_engine.is_available,
                "version": ml_engine.model_version,
                "algorithm": ml_engine.metadata.get("selected_model") if ml_engine.is_available else None,
                "shap_explainer": ml_engine.metadata.get("shap_explainer_type") if ml_engine.is_available else None,
                "error": ml_engine.load_error,
            },
            "qr_engine": get_qr_engine_status(),
            "threat_intelligence": get_threat_intel_config_status(),
        })


class ModelInfoView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        if not ml_engine.is_available:
            return Response(
                {
                    "available": False,
                    "message": ml_engine.load_error,
                },
                status=status.HTTP_200_OK,
            )
        return Response({"available": True, **ml_engine.metadata}, status=status.HTTP_200_OK)


class URLScanView(APIView):
    permission_classes = [permissions.IsAuthenticated]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "scan"

    def post(self, request):
        serializer = URLScanInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        raw_url = serializer.validated_data["url"]
        check_ti = serializer.validated_data.get("check_threat_intel")

        try:
            record = analyze_and_save_url(
                user=request.user,
                raw_url=raw_url,
                scan_type=ScanRecord.ScanType.URL,
                use_threat_intel=check_ti,
            )
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response(
            ScanDetailSerializer(record, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )


class QRScanView(APIView):
    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [MultiPartParser, FormParser]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "scan"

    def post(self, request):
        serializer = QRScanInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        uploaded = serializer.validated_data["image"]
        check_ti = serializer.validated_data.get("check_threat_intel")

        is_valid, err = validate_qr_image_upload(uploaded, settings.MAX_QR_UPLOAD_SIZE_BYTES)
        if not is_valid:
            return Response({"error": err}, status=status.HTTP_400_BAD_REQUEST)

        raw_bytes = uploaded.read()
        uploaded.seek(0)

        try:
            decoded = decode_qr_image(raw_bytes)
        except Exception:
            return Response(
                {"error": "Unable to process this image. Ensure it is a clear PNG, JPG, or JPEG."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        payloads = decoded["payloads"]
        if not payloads:
            return Response(
                {
                    "error": (
                        "No QR code could be detected in the uploaded image. "
                        "Try uploading a clearer, cropped image with good contrast."
                    ),
                    "qr_codes_found": 0,
                    "decoder_used": decoded["decoder_used"],
                },
                status=status.HTTP_422_UNPROCESSABLE_ENTITY,
            )

        # Save a single safe copy of the image attached to the primary scan record
        ext = ".png" if uploaded.name.lower().endswith(".png") else ".jpg"
        safe_name = f"qr_{int(timezone.now().timestamp() * 1000)}{ext}"
        image_file = ContentFile(raw_bytes, name=safe_name)

        created_records: list[ScanRecord] = []
        primary_record: ScanRecord | None = None
        for idx, payload in enumerate(payloads):
            attach_img = image_file if idx == 0 else None
            if classify_qr_payload_is_url(payload):
                try:
                    rec = analyze_and_save_url(
                        user=request.user,
                        raw_url=payload,
                        scan_type=ScanRecord.ScanType.QR,
                        qr_image=attach_img,
                        qr_codes_found=len(payloads),
                        qr_decoder_used=decoded["decoder_used"],
                        parent_scan=primary_record,
                        use_threat_intel=check_ti,
                    )
                except ValueError:
                    rec = save_non_url_qr_record(
                        user=request.user,
                        payload=payload,
                        qr_image=attach_img,
                        qr_codes_found=len(payloads),
                        qr_decoder_used=decoded["decoder_used"],
                        parent_scan=primary_record,
                    )
            else:
                rec = save_non_url_qr_record(
                    user=request.user,
                    payload=payload,
                    qr_image=attach_img,
                    qr_codes_found=len(payloads),
                    qr_decoder_used=decoded["decoder_used"],
                    parent_scan=primary_record,
                )

            if primary_record is None:
                primary_record = rec
            created_records.append(rec)

        return Response(
            {
                "qr_codes_found": len(payloads),
                "decoder_used": decoded["decoder_used"],
                "pyzbar_available": decoded["pyzbar_available"],
                "primary_scan": ScanDetailSerializer(primary_record, context={"request": request}).data,
                "results": ScanDetailSerializer(created_records, many=True, context={"request": request}).data,
            },
            status=status.HTTP_201_CREATED,
        )


class ScanListView(generics.ListAPIView):
    serializer_class = ScanSummarySerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        qs = ScanRecord.objects.filter(user=self.request.user).prefetch_related("indicators")
        return _apply_scan_filters(qs, self.request.query_params)


class ScanDetailView(generics.RetrieveDestroyAPIView):
    serializer_class = ScanDetailSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        # Strict user-level data isolation
        return (
            ScanRecord.objects.filter(user=self.request.user)
            .prefetch_related("indicators", "threat_intel_results", "additional_qr_results")
        )


class ScanExportCSVView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        qs = ScanRecord.objects.filter(user=request.user).prefetch_related(
            "indicators", "threat_intel_results"
        )
        qs = _apply_scan_filters(qs, request.query_params).order_by("-created_at")

        response = HttpResponse(content_type="text/csv; charset=utf-8")
        timestamp = timezone.now().strftime("%Y%m%d_%H%M%S")
        response["Content-Disposition"] = f'attachment; filename="phishguard_scans_{timestamp}.csv"'

        writer = csv.writer(response)
        writer.writerow([
            "Scan ID",
            "Timestamp (UTC)",
            "Scan Type",
            "Content Type",
            "Submitted Content",
            "Extracted URL",
            "Domain",
            "Classification",
            "Risk Score (0-100)",
            "Risk Level",
            "ML Probability",
            "Model Version",
            "Detected Indicators",
            "Threat Intel Status",
        ])

        for scan in qs:
            ind_list = "; ".join(i.title for i in scan.indicators.all())
            ti_list = "; ".join(f"{t.provider}: {t.status}" for t in scan.threat_intel_results.all())
            writer.writerow([
                _sanitize_csv_cell(scan.id),
                _sanitize_csv_cell(scan.created_at.isoformat()),
                _sanitize_csv_cell(scan.scan_type),
                _sanitize_csv_cell(scan.content_type),
                _sanitize_csv_cell(scan.submitted_content),
                _sanitize_csv_cell(scan.extracted_url),
                _sanitize_csv_cell(scan.domain),
                _sanitize_csv_cell(scan.classification),
                _sanitize_csv_cell("" if scan.risk_score is None else scan.risk_score),
                _sanitize_csv_cell(scan.risk_level),
                _sanitize_csv_cell("" if scan.ml_probability is None else round(scan.ml_probability, 4)),
                _sanitize_csv_cell(scan.model_version),
                _sanitize_csv_cell(ind_list),
                _sanitize_csv_cell(ti_list),
            ])

        return response


class DashboardAnalyticsView(APIView):
    """Real database-backed statistics for the authenticated user's Dashboard."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        user_scans = ScanRecord.objects.filter(user=request.user)
        agg = user_scans.aggregate(
            total_scans=Count("id"),
            url_scans=Count("id", filter=Q(scan_type=ScanRecord.ScanType.URL)),
            qr_scans=Count("id", filter=Q(scan_type=ScanRecord.ScanType.QR)),
            safe_count=Count("id", filter=Q(classification=ScanRecord.Classification.SAFE)),
            suspicious_count=Count("id", filter=Q(classification=ScanRecord.Classification.SUSPICIOUS)),
            phishing_count=Count("id", filter=Q(classification=ScanRecord.Classification.PHISHING)),
            not_applicable_count=Count("id", filter=Q(classification=ScanRecord.Classification.NOT_APPLICABLE)),
            avg_risk_score=Avg("risk_score", filter=Q(risk_score__isnull=False)),
        )

        # Risk level distribution
        risk_dist = [
            {
                "name": "Low Risk (0-30)",
                "key": "LOW",
                "value": user_scans.filter(risk_level=ScanRecord.RiskLevel.LOW).count(),
            },
            {
                "name": "Medium Risk (31-60)",
                "key": "MEDIUM",
                "value": user_scans.filter(risk_level=ScanRecord.RiskLevel.MEDIUM).count(),
            },
            {
                "name": "High Risk (61-100)",
                "key": "HIGH",
                "value": user_scans.filter(risk_level=ScanRecord.RiskLevel.HIGH).count(),
            },
        ]

        # Last 14 days daily trend (only actual DB rows)
        since_14 = timezone.now() - timedelta(days=13)
        daily_rows = (
            user_scans.filter(created_at__date__gte=since_14.date())
            .annotate(day=TruncDate("created_at"))
            .values("day")
            .annotate(
                total=Count("id"),
                safe=Count("id", filter=Q(classification=ScanRecord.Classification.SAFE)),
                suspicious=Count("id", filter=Q(classification=ScanRecord.Classification.SUSPICIOUS)),
                phishing=Count("id", filter=Q(classification=ScanRecord.Classification.PHISHING)),
                url=Count("id", filter=Q(scan_type=ScanRecord.ScanType.URL)),
                qr=Count("id", filter=Q(scan_type=ScanRecord.ScanType.QR)),
            )
            .order_by("day")
        )
        trends = [
            {
                "date": r["day"].isoformat(),
                "total": r["total"],
                "safe": r["safe"],
                "suspicious": r["suspicious"],
                "phishing": r["phishing"],
                "url": r["url"],
                "qr": r["qr"],
            }
            for r in daily_rows
        ]

        recent = user_scans.prefetch_related("indicators").order_by("-created_at")[:8]

        return Response({
            "summary": {
                "total_scans": agg["total_scans"] or 0,
                "url_scans": agg["url_scans"] or 0,
                "qr_scans": agg["qr_scans"] or 0,
                "safe_count": agg["safe_count"] or 0,
                "suspicious_count": agg["suspicious_count"] or 0,
                "phishing_count": agg["phishing_count"] or 0,
                "not_applicable_count": agg["not_applicable_count"] or 0,
                "avg_risk_score": round(agg["avg_risk_score"], 1) if agg["avg_risk_score"] is not None else None,
            },
            "url_vs_qr": [
                {"name": "URL Scans", "value": agg["url_scans"] or 0},
                {"name": "QR Scans", "value": agg["qr_scans"] or 0},
            ],
            "risk_distribution": risk_dist,
            "classification_distribution": [
                {"name": "Safe", "value": agg["safe_count"] or 0},
                {"name": "Suspicious", "value": agg["suspicious_count"] or 0},
                {"name": "Phishing", "value": agg["phishing_count"] or 0},
                {"name": "Non-URL Text", "value": agg["not_applicable_count"] or 0},
            ],
            "daily_trends": trends,
            "recent_scans": ScanSummarySerializer(recent, many=True, context={"request": request}).data,
            "ml_status": {
                "available": ml_engine.is_available,
                "model_version": ml_engine.model_version,
                "algorithm": ml_engine.metadata.get("selected_model") if ml_engine.is_available else None,
            },
        })


class AnalyticsOverviewView(APIView):
    """Comprehensive database-backed analytics endpoint with date range filters."""

    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        qs = ScanRecord.objects.filter(user=request.user)
        days_param = request.query_params.get("days", "").strip()
        date_from = request.query_params.get("date_from", "").strip()
        date_to = request.query_params.get("date_to", "").strip()

        if date_from:
            try:
                qs = qs.filter(created_at__date__gte=datetime.strptime(date_from, "%Y-%m-%d").date())
            except ValueError:
                pass
        elif days_param.isdigit():
            days_val = max(1, min(int(days_param), 365))
            qs = qs.filter(created_at__date__gte=(timezone.now() - timedelta(days=days_val - 1)).date())

        if date_to:
            try:
                qs = qs.filter(created_at__date__lte=datetime.strptime(date_to, "%Y-%m-%d").date())
            except ValueError:
                pass

        agg = qs.aggregate(
            total=Count("id"),
            url_count=Count("id", filter=Q(scan_type=ScanRecord.ScanType.URL)),
            qr_count=Count("id", filter=Q(scan_type=ScanRecord.ScanType.QR)),
            safe=Count("id", filter=Q(classification=ScanRecord.Classification.SAFE)),
            suspicious=Count("id", filter=Q(classification=ScanRecord.Classification.SUSPICIOUS)),
            phishing=Count("id", filter=Q(classification=ScanRecord.Classification.PHISHING)),
            not_applicable=Count("id", filter=Q(classification=ScanRecord.Classification.NOT_APPLICABLE)),
            avg_risk=Avg("risk_score", filter=Q(risk_score__isnull=False)),
        )

        # Daily trends
        daily_rows = (
            qs.annotate(day=TruncDate("created_at"))
            .values("day")
            .annotate(
                total=Count("id"),
                safe=Count("id", filter=Q(classification=ScanRecord.Classification.SAFE)),
                suspicious=Count("id", filter=Q(classification=ScanRecord.Classification.SUSPICIOUS)),
                phishing=Count("id", filter=Q(classification=ScanRecord.Classification.PHISHING)),
                url=Count("id", filter=Q(scan_type=ScanRecord.ScanType.URL)),
                qr=Count("id", filter=Q(scan_type=ScanRecord.ScanType.QR)),
            )
            .order_by("day")
        )
        daily_trends = [
            {
                "date": r["day"].isoformat(),
                "total": r["total"],
                "safe": r["safe"],
                "suspicious": r["suspicious"],
                "phishing": r["phishing"],
                "url": r["url"],
                "qr": r["qr"],
            }
            for r in daily_rows
        ]

        # Monthly trends
        monthly_rows = (
            qs.annotate(month=TruncMonth("created_at"))
            .values("month")
            .annotate(
                total=Count("id"),
                safe=Count("id", filter=Q(classification=ScanRecord.Classification.SAFE)),
                suspicious=Count("id", filter=Q(classification=ScanRecord.Classification.SUSPICIOUS)),
                phishing=Count("id", filter=Q(classification=ScanRecord.Classification.PHISHING)),
                url=Count("id", filter=Q(scan_type=ScanRecord.ScanType.URL)),
                qr=Count("id", filter=Q(scan_type=ScanRecord.ScanType.QR)),
            )
            .order_by("month")
        )
        monthly_trends = [
            {
                "month": r["month"].strftime("%Y-%m"),
                "total": r["total"],
                "safe": r["safe"],
                "suspicious": r["suspicious"],
                "phishing": r["phishing"],
                "url": r["url"],
                "qr": r["qr"],
            }
            for r in monthly_rows
        ]

        # Top detected indicators (excluding informational HTTPS_PRESENT)
        ind_rows = (
            ScanIndicator.objects.filter(scan__in=qs)
            .exclude(severity=ScanIndicator.Severity.INFO)
            .values("code", "title", "severity")
            .annotate(count=Count("id"))
            .order_by("-count")[:10]
        )
        top_indicators = list(ind_rows)

        # Risk score distribution histogram (buckets of 20)
        buckets = Counter({"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0})
        for score in qs.filter(risk_score__isnull=False).values_list("risk_score", flat=True):
            if score <= 20:
                buckets["0-20"] += 1
            elif score <= 40:
                buckets["21-40"] += 1
            elif score <= 60:
                buckets["41-60"] += 1
            elif score <= 80:
                buckets["61-80"] += 1
            else:
                buckets["81-100"] += 1
        risk_histogram = [{"range": k, "count": v} for k, v in buckets.items()]

        return Response({
            "summary": {
                "total_scans": agg["total"] or 0,
                "url_scans": agg["url_count"] or 0,
                "qr_scans": agg["qr_count"] or 0,
                "safe_count": agg["safe"] or 0,
                "suspicious_count": agg["suspicious"] or 0,
                "phishing_count": agg["phishing"] or 0,
                "not_applicable_count": agg["not_applicable"] or 0,
                "avg_risk_score": round(agg["avg_risk"], 1) if agg["avg_risk"] is not None else None,
            },
            "daily_trends": daily_trends,
            "monthly_trends": monthly_trends,
            "classification_distribution": [
                {"name": "Safe", "value": agg["safe"] or 0},
                {"name": "Suspicious", "value": agg["suspicious"] or 0},
                {"name": "Phishing", "value": agg["phishing"] or 0},
                {"name": "Non-URL Text", "value": agg["not_applicable"] or 0},
            ],
            "url_vs_qr": [
                {"name": "Website URL", "value": agg["url_count"] or 0},
                {"name": "QR Code", "value": agg["qr_count"] or 0},
            ],
            "top_indicators": top_indicators,
            "risk_histogram": risk_histogram,
        })
