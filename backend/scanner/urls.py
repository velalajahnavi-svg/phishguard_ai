from django.urls import path

from .views import (
    ModelInfoView,
    QRScanView,
    ScanDetailView,
    ScanExportCSVView,
    ScanListView,
    URLScanView,
)

urlpatterns = [
    path("url/", URLScanView.as_view(), name="scan-url"),
    path("qr/", QRScanView.as_view(), name="scan-qr"),
    path("scans/", ScanListView.as_view(), name="scan-list"),
    path("scans/export-csv/", ScanExportCSVView.as_view(), name="scan-export-csv"),
    path("scans/<uuid:pk>/", ScanDetailView.as_view(), name="scan-detail"),
    path("model-info/", ModelInfoView.as_view(), name="model-info"),
]
