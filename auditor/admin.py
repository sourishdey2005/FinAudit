from django.contrib import admin
from .models import AuditorProfile, AuditBatch, AuditDocument, AuditFinding


@admin.register(AuditorProfile)
class AuditorProfileAdmin(admin.ModelAdmin):
    list_display = ("user", "role")
    list_filter = ("role",)
    search_fields = ("user__username",)


@admin.register(AuditBatch)
class AuditBatchAdmin(admin.ModelAdmin):
    list_display = ("title", "status", "signed_off_by", "created_at")
    list_filter = ("status", "created_at")
    search_fields = ("title",)


@admin.register(AuditDocument)
class AuditDocumentAdmin(admin.ModelAdmin):
    list_display = ("original_filename", "batch", "created_at")
    list_filter = ("batch",)
    search_fields = ("original_filename",)


@admin.register(AuditFinding)
class AuditFindingAdmin(admin.ModelAdmin):
    list_display = ("rule_code", "severity", "reviewer_status", "document", "created_at")
    list_filter = ("severity", "reviewer_status", "document__batch__status")
    search_fields = ("rule_code", "policy_citation")