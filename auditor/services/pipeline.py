import json
import logging
from django.db import transaction

from auditor.models import AuditBatch, AuditDocument, AuditFinding
from .deterministic_audit import DeterministicAuditEngine
from .extractor import HybridSpatialExtractor
from .guardrails import (
    ComplianceGuardrails,
    INVOICE_EXTRACTION_SYSTEM_PROMPT,
    VLM_VISUAL_AUDIT_SYSTEM_PROMPT,
)
from .nim_client import NvidiaNimGateway
from .vector_store import ComplianceVectorStore

logger = logging.getLogger(__name__)


def process_audit_batch(batch_id: int) -> None:
    batch = AuditBatch.objects.get(id=batch_id)
    batch.status = "PROCESSING"
    batch.save(update_fields=["status"])

    nim = NvidiaNimGateway()
    guardrails = ComplianceGuardrails(nim)
    extractor = HybridSpatialExtractor()
    vector_store = ComplianceVectorStore(nim)

    total_nim_calls = 0
    any_review_needed = False

    for doc_obj in batch.documents.all():
        prior = (
            AuditDocument.objects.filter(sha256_hash=doc_obj.sha256_hash)
            .exclude(id=doc_obj.id)
            .exclude(extracted_json={})
            .first()
        )
        if prior:
            ocr_tokens = prior.ocr_tokens_json
            extracted_json = prior.extracted_json
            vlm_results = prior.vlm_artifacts_json
            page_count = prior.page_count
            injection_flags = []
            pii_count = 0
        else:
            # Stage 1: Local Spatial Extraction (0 NIM calls)
            ocr_tokens, visual_crops, page_count = extractor.extract_document(doc_obj.file.path)

            # Stage 2: Guardrails Input (Injection Filter + GLiNER2 PII Vault = 1 NIM call)
            injection_flags = guardrails.check_prompt_injection(ocr_tokens)
            masked_tokens, pii_vault, pii_count = guardrails.redact_pii_with_gliner2([dict(t) for t in ocr_tokens])
            total_nim_calls += 1

            # Stage 3: Structured JSON Mapping via Nemotron-3.5-Lightning-30B-A3B (1 NIM call)
            compact_ocr_payload = "<ocr_document>\n" + json.dumps(
                [{"bbox_id": t["bbox_id"], "page": t["page"], "text": t["text"]} for t in masked_tokens],
                ensure_ascii=False,
            ) + "\n</ocr_document>"

            raw_extracted = nim.extract_structured_invoice(
                system_prompt=INVOICE_EXTRACTION_SYSTEM_PROMPT,
                ocr_payload_json=compact_ocr_payload,
            )
            total_nim_calls += 1

            # Stage 4: Restore PII locally & verify BBox citation grounding
            extracted_json = guardrails.restore_pii_in_extracted_json(raw_extracted, pii_vault)
            bbox_warnings = guardrails.validate_bbox_grounding(extracted_json, ocr_tokens)
            if bbox_warnings:
                extracted_json.setdefault("extraction_flags", []).extend(bbox_warnings)

            # Stage 5: Selective Multimodal VLM ONLY on cropped chart/stamp regions (0-1 NIM call)
            vlm_results = []
            for crop in visual_crops[:1]:
                analysis = nim.analyze_visual_crop(
                    system_prompt=VLM_VISUAL_AUDIT_SYSTEM_PROMPT,
                    image_bytes=crop["image_bytes"],
                    context_hint=crop["label"],
                )
                total_nim_calls += 1
                vlm_results.append({
                    "crop_id": crop["crop_id"],
                    "page": crop["page"],
                    "coords": crop["coords"],
                    "label": crop["label"],
                    "analysis": analysis,
                })

        # Stage 6: ChromaDB Compliance RAG Lookup (Embed-1B + Rerank-1B = 2 NIM calls)
        first_item = (extracted_json.get("line_items") or [{}])[0]
        hsn_code = first_item.get("hsn_code") or extracted_json.get("hsn_sac_code", {}).get("value")
        desc = first_item.get("description") or "General enterprise vendor services"
        policy_info = vector_store.retrieve_applicable_policy(hsn_code=hsn_code, description=desc)
        total_nim_calls += 2

        # Stage 7: Deterministic Python Decimal & Pandas Audit Engine (0 NIM calls)
        engine = DeterministicAuditEngine(
            ledger_csv_path=batch.ledger_csv.path,
            ocr_tokens=ocr_tokens,
        )
        findings_data = engine.run_audit(
            extracted=extracted_json,
            policy_info=policy_info,
            vlm_artifacts=vlm_results,
            guardrail_flags=injection_flags,
        )

        with transaction.atomic():
            doc_obj.page_count = page_count
            doc_obj.ocr_tokens_json = ocr_tokens
            doc_obj.extracted_json = extracted_json
            doc_obj.vlm_artifacts_json = vlm_results
            doc_obj.pii_redactions_count = pii_count
            doc_obj.guardrail_flags = injection_flags
            doc_obj.save()

            doc_obj.findings.all().delete()
            for f in findings_data:
                if f["severity"] in {"FAIL", "AMBER"}:
                    any_review_needed = True
                AuditFinding.objects.create(document=doc_obj, **f)

    batch.nim_calls_used = total_nim_calls
    batch.status = "NEEDS_REVIEW" if any_review_needed else "APPROVED"
    batch.save(update_fields=["nim_calls_used", "status"])