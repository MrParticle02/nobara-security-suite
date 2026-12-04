from django.urls import path
from .views import PacketsView, StatsView, ControlView, ExportPcapView, ExportReportView, AiAnalyzeView

urlpatterns = [
    path("packets/", PacketsView.as_view(), name="packets"),
    path("stats/", StatsView.as_view(), name="stats"),
    path("control/", ControlView.as_view(), name="control"),
    path("export/", ExportPcapView.as_view(), name="export_pcap"),
    path("export-report/", ExportReportView.as_view(), name="export_report"),
    path("ai-analyze/", AiAnalyzeView.as_view(), name="ai_analyze"),
]
