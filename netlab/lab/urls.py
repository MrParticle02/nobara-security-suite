from django.urls import path
from . import views

urlpatterns = [
    path("", views.index, name="index"),
    path("api/inspect/", views.inspect_target, name="inspect"),
    path("api/socket-lab/", views.socket_lab, name="socket_lab"),
    path("api/lan-scan/", views.lan_scan, name="lan_scan"),
]
