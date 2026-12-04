from django.urls import path
from . import views
urlpatterns = [
    path("", views.index),
    path("api/events/", views.events_api),
    path("api/simulate/", views.simulate_probe),
    path("api/export/", views.export_json),
    path("api/clear/", views.clear_events),
]
