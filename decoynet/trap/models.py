from django.db import models

class TrapEvent(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True)
    service = models.CharField(max_length=32)
    port = models.IntegerField()
    source_ip = models.CharField(max_length=64)
    source_port = models.IntegerField()
    credentials = models.CharField(max_length=255, blank=True)
    payload_ascii = models.TextField(blank=True)
    payload_hex = models.TextField(blank=True)
