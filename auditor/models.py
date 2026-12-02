import hashlib
from django.conf import settings
from django.db import models


class AuditorProfile(models.Model):
    ROLE_CHOICES = [
        ("MAKER", "Junior Auditor (Maker)"),
        ("CHECKER", "Senior Compliance Lead (Checker)"),
        ("ADMIN", "System Admin"),
    ]
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="auditor_profile")
    role = models.CharField(max_length=16, choices=ROLE_CHOICES, default="MAKER")

    def __str__(self):
        return f"{self.user.username} ({self.get_role_display()})"


class AuditBatch(models.Model):
    STATUS_CHOICES = [
        ("QUEUED", "Queued"),
        ("PROCESSING", "Processing"),
        ("NEEDS_REVIEW", "Needs Human Review"),
        ("APPROVED", "Approved & Signed Off"),
        ("REJECTED", "Rejected"),
    ]
    title = models.CharField(max_length=255)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="uploaded_batches"
    )
    ledger_csv = models.FileField(upload_to="ledgers/%Y/%m/")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="QUEUED")
    nim_calls_used = models.PositiveIntegerField(default=0)
    signed_off_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="signed_batches"
    )
    signed_off_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Batch #{self.id} — {self.title} [{self.status}]"


class AuditDocument(models.Model):
    batch = models.ForeignKey(AuditBatch, on_delete=models.CASCADE, related_name="documents")
    file = models.FileField(upload_to="documents/%Y/%m/")
    original_filename = models.CharField(max_length=255)
    sha256_hash = models.CharField(max_length=64, db_index=True, blank=True)
    page_count = models.PositiveIntegerField(default=1)
    ocr_tokens_json = models.JSONField(default=list, help_text="Normalized [x1, y1, x2, y2] tokens from Docling/PaddleOCR")
    extracted_json = models.JSONField(default=dict, help_text="Structured JSON mapped by nemotron-3.5-lightning-30b-a3b")
    vlm_artifacts_json = models.JSONField(default=list, help_text="Cropped chart/stamp interpretations from nemotron-3.5-super-vl")
    pii_redactions_count = models.PositiveIntegerField(default=0)
    guardrail_flags = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    def save(self, *args, **kwargs):
        if self.file and not self.sha256_hash:
            hasher = hashlib.sha256()
            for chunk in self.file.chunks():
                hasher.update(chunk)
            self.sha256_hash = hasher.hexdigest()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.original_filename} (Batch #{self.batch_id})"


class AuditFinding(models.Model):
    SEVERITY_CHOICES = [
        ("PASS", "Verified Pass"),
        ("AMBER", "Needs Review"),
        ("FAIL", "Compliance / Math Failure"),
    ]
    REVIEW_CHOICES = [
        ("PENDING", "Pending Review"),
        ("ACCEPTED", "Exception Accepted"),
        ("DISMISSED", "Flag Dismissed"),
    ]
    document = models.ForeignKey(AuditDocument, on_delete=models.CASCADE, related_name="findings")
    rule_code = models.CharField(max_length=64)
    rule_description = models.CharField(max_length=255)
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES, default="PASS")
    expected_value = models.CharField(max_length=128, blank=True, default="")
    actual_value = models.CharField(max_length=128, blank=True, default="")
    delta_value = models.CharField(max_length=128, blank=True, default="")
    python_trace = models.TextField(help_text="Deterministic Python Decimal/Pandas assertion log")
    policy_citation = models.TextField(blank=True, default="", help_text="Reranked compliance policy clause from ChromaDB")
    bbox_citations = models.JSONField(default=list, help_text="List of {page, bbox_id, coords: [x1, y1, x2, y2], label}")
    reviewer_status = models.CharField(max_length=16, choices=REVIEW_CHOICES, default="PENDING")
    reviewer_note = models.TextField(blank=True, default="")

    class Meta:
        ordering = ["id"]

    def __str__(self):
        return f"[{self.severity}] {self.rule_code} - {self.document.original_filename}"