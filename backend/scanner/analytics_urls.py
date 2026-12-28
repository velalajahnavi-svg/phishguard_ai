from django.urls import path

from .views import AnalyticsOverviewView, DashboardAnalyticsView

urlpatterns = [
    path("dashboard/", DashboardAnalyticsView.as_view(), name="analytics-dashboard"),
    path("overview/", AnalyticsOverviewView.as_view(), name="analytics-overview"),
]
