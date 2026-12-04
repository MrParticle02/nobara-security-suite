from django.db import models

class VaultConfig(models.Model):
    salt = models.BinaryField()
    verifier = models.BinaryField()

class SavedPassword(models.Model):
    label = models.CharField(max_length=100)
    username = models.CharField(max_length=150, blank=True)
    encrypted_password = models.BinaryField()
    encrypted_totp = models.BinaryField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
