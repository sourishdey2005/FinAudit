import json
from django.contrib import messages
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from .forms import BatchAuditUploadForm
from .models import AuditBatch, AuditDocument, AuditFinding, AuditorProfile
from .services.nim_client import NvidiaNimGateway
from .services.pipeline import process_audit_batch
from .services.rate_limiter import nim_rate_limiter
from .services.vector_store import ComplianceVectorStore


def _get_user_role(user) -> str:
    if not user.is_authenticated:
        return "GUEST"
    if user.is_superuser:
        return "ADMIN"
    profile, _ = AuditorProfile.objects.get_or_create(user=user, defaults={"role": "CHECKER"})
    return profile.role


def dashboard(request):
    if request.method == "POST":
        form = BatchAuditUploadForm(request.POST, request.FILES)
        if form.is_valid():
            batch = AuditBatch.objects.create(
                title=form.cleaned_data["title"],
                uploaded_by=request.user if request.user.is_authenticated else None,
                ledger_csv=form.cleaned_data["ledger_csv"],
            )
            for pdf_file in form.cleaned_data["documents"]:
                AuditDocument.objects.create(
                    batch=batch,
                    file=pdf_file,
                    original_filename=pdf_file.name,
                )
            try:
                process_audit_batch(batch.id)
                messages.success(request, f"Audit batch '{batch.title}' completed deterministically.")
            except Exception as exc:
                messages.error(request, f"Pipeline error: {exc}")
            return redirect("auditor:workbench", batch_id=batch.id)
    else:
        form = BatchAuditUploadForm()

    batches = AuditBatch.objects.prefetch_related("documents__findings").order_by("-created_at")
    quota = nim_rate_limiter.get_quota_status()
    return render(request, "auditor/dashboard.html", {
        "form": form,
        "batches": batches,
        "quota": quota,
        "user_role": _get_user_role(request.user),
    })


def workbench(request, batch_id: int):
    batch = get_object_or_404(AuditBatch.objects.prefetch_related("documents__findings"), id=batch_id)
    documents = list(batch.documents.all())
    active_doc_id = request.GET.get("doc")
    active_doc = next((d for d in documents if str(d.id) == str(active_doc_id)), documents[0] if documents else None)

    findings_payload = []
    if active_doc:
        for f in active_doc.findings.all():
            findings_payload.append({
                "id": f.id,
                "rule_code": f.rule_code,
                "rule_description": f.rule_description,
                "severity": f.severity,
                "expected_value": f.expected_value,
                "actual_value": f.actual_value,
                "delta_value": f.delta_value,
                "python_trace": f.python_trace,
                "policy_citation": f.policy_citation,
                "bbox_citations": f.bbox_citations,
                "reviewer_status": f.reviewer_status,
            })

    return render(request, "auditor/workbench.html", {
        "batch": batch,
        "documents": documents,
        "active_doc": active_doc,
        "findings_json": json.dumps(findings_payload),
        "quota": nim_rate_limiter.get_quota_status(),
        "user_role": _get_user_role(request.user),
    })


@require_POST
def review_finding(request, finding_id: int):
    finding = get_object_or_404(AuditFinding, id=finding_id)
    status = request.POST.get("reviewer_status")
    if status in {"ACCEPTED", "DISMISSED", "PENDING"}:
        finding.reviewer_status = status
        finding.reviewer_note = request.POST.get("reviewer_note", "")
        finding.save(update_fields=["reviewer_status", "reviewer_note"])
    return redirect("auditor:workbench", batch_id=finding.document.batch_id)


@require_POST
def sign_off_batch(request, batch_id: int):
    batch = get_object_or_404(AuditBatch, id=batch_id)
    decision = request.POST.get("decision")
    if decision in {"APPROVED", "REJECTED"}:
        batch.status = decision
        if request.user.is_authenticated:
            batch.signed_off_by = request.user
        batch.signed_off_at = timezone.now()
        batch.save(update_fields=["status", "signed_off_by", "signed_off_at"])
        messages.success(request, f"Batch #{batch.id} marked as {decision}.")
    return redirect("auditor:workbench", batch_id=batch.id)


@require_POST
def ingest_policy_api(request):
    policy_id = request.POST.get("policy_id", "").strip()
    hsn_prefix = request.POST.get("hsn_prefix", "GENERAL").strip()
    tax_rate = request.POST.get("tax_rate", "18.0").strip()
    text = request.POST.get("text", "").strip()
    if policy_id and text:
        store = ComplianceVectorStore(NvidiaNimGateway())
        store.ingest_policy_document(policy_id=policy_id, text=text, hsn_prefix=hsn_prefix, tax_rate=tax_rate)
        messages.success(request, f"Policy '{policy_id}' embedded into ChromaDB via nemotron-3.5-embed-1b.")
    return redirect("auditor:dashboard")


def quota_status_api(request):
    return JsonResponse(nim_rate_limiter.get_quota_status())