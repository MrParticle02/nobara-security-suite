from django.urls import path
from . import views

urlpatterns = [
    path("", views.index, name="index"),
    path("unlock/", views.unlock_vault, name="unlock_vault"),
    path("lock/", views.lock_vault, name="lock_vault"),
    path("save/", views.save_password, name="save_password"),
    path("edit/<int:pk>/", views.edit_password, name="edit_password"),
    path("delete/<int:pk>/", views.delete_password, name="delete_password"),
    path("totp/", views.get_totp_codes, name="totp_codes"),
    path("export/", views.export_backup, name="export_backup"),
    path("import/", views.import_backup, name="import_backup"),
    path("change-master/", views.change_master, name="change_master"),
]
