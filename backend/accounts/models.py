from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """Custom PhishGuard AI user using email as the primary login identifier."""

    email = models.EmailField(unique=True, db_index=True)
    full_name = models.CharField(max_length=150, blank=True)
    organization = models.CharField(max_length=150, blank=True)
    job_title = models.CharField(max_length=100, blank=True)
    enable_threat_intel = models.BooleanField(
        default=True,
        help_text="Automatically query configured external threat intelligence APIs during scans.",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["username"]

    class Meta:
        db_table = "pg_users"
        ordering = ["-date_joined"]

    def __str__(self) -> str:
        return self.email
