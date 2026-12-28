from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin

from .models import User


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    list_display = ("email", "username", "full_name", "organization", "is_staff", "date_joined")
    search_fields = ("email", "username", "full_name", "organization")
    ordering = ("-date_joined",)
    fieldsets = BaseUserAdmin.fieldsets + (
        ("Profile Details", {"fields": ("full_name", "organization", "job_title", "enable_threat_intel")}),
    )
