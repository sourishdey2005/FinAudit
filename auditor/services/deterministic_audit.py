import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Dict, List, Optional
import pandas as pd


def parse_decimal(raw_val: Any) -> Optional[Decimal]:
    if raw_val is None:
        return None
    cleaned = re.sub(r"[^\d.\-]", "", str(raw_val))
    if not cleaned or cleaned in {".", "-"}:
        return None
    try:
        return Decimal(cleaned).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except InvalidOperation:
        return None


class DeterministicAuditEngine:
    """
    Executes deterministic financial verification using Python Decimal & Pandas.
    Never delegates arithmetic to an LLM.
    """

    TOLERANCE = Decimal("1.00")

    def __init__(self, ledger_csv_path: str, ocr_tokens: List[Dict[str, Any]]):
        self.ledger_df = pd.read_csv(ledger_csv_path)
        self.ledger_df.columns = [c.strip().lower() for c in self.ledger_df.columns]
        self.token_lookup = {t["bbox_id"]: t for t in ocr_tokens}

    def _cite(self, field_obj: Optional[Dict[str, Any]], label: str) -> List[Dict[str, Any]]:
        if not isinstance(field_obj, dict):
            return []
        bid = field_obj.get("bbox_id")
        if bid and bid in self.token_lookup:
            tok = self.token_lookup[bid]
            return [{
                "page": tok["page"],
                "bbox_id": bid,
                "coords": tok["coords"],
                "label": label,
            }]
        return []

    def run_audit(
        self,
        extracted: Dict[str, Any],
        policy_info: Dict[str, Any],
        vlm_artifacts: List[Dict[str, Any]],
        guardrail_flags: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []

        # 0. Security / Prompt-Injection Check
        for sec in guardrail_flags:
            findings.append({
                "rule_code": sec["code"],
                "rule_description": "Prompt-Injection / Untrusted Instruction Blocked",
                "severity": "FAIL",
                "expected_value": "Clean Document Text",
                "actual_value": sec["matched_snippet"],
                "delta_value": "SECURITY_QUARANTINE",
                "python_trace": f"ASSERT no_injection_pattern == False -> Quarantined token {sec['bbox_id']} on page {sec['page']}.",
                "policy_citation": "Enterprise Security Rail: Untrusted vendor document sanitization.",
                "bbox_citations": self._cite({"bbox_id": sec["bbox_id"]}, "Injected Text"),
            })

        # 1. Line-Item Arithmetic Verification
        computed_subtotal = Decimal("0.00")
        computed_tax_sum = Decimal("0.00")
        expected_gst_rate = parse_decimal(policy_info.get("expected_tax_rate", "18.0")) or Decimal("18.00")

        for idx, item in enumerate(extracted.get("line_items", []), start=1):
            qty = parse_decimal(item.get("quantity", {}).get("raw"))
            unit_price = parse_decimal(item.get("unit_price", {}).get("raw"))
            discount = parse_decimal(item.get("discount", {}).get("raw")) or Decimal("0.00")
            stated_taxable = parse_decimal(item.get("taxable_amount", {}).get("raw"))
            stated_tax = parse_decimal(item.get("tax_amount", {}).get("raw"))
            stated_rate = parse_decimal(item.get("tax_rate_percent", {}).get("raw"))

            citations = (
                self._cite(item.get("quantity"), f"Line {idx} Qty")
                + self._cite(item.get("unit_price"), f"Line {idx} Price")
                + self._cite(item.get("taxable_amount"), f"Line {idx} Taxable")
            )

            if qty is not None and unit_price is not None and stated_taxable is not None:
                expected_taxable = (qty * unit_price - discount).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                delta = abs(expected_taxable - stated_taxable)
                passed = delta <= self.TOLERANCE
                computed_subtotal += expected_taxable

                findings.append({
                    "rule_code": f"LINE_{idx}_ARITHMETIC",
                    "rule_description": f"Line {idx}: Qty ({qty}) × Price ({unit_price}) − Discount ({discount}) == Taxable",
                    "severity": "PASS" if passed else "FAIL",
                    "expected_value": f"₹{expected_taxable}",
                    "actual_value": f"₹{stated_taxable}",
                    "delta_value": f"₹{delta}",
                    "python_trace": f"Decimal('{qty}') * Decimal('{unit_price}') - Decimal('{discount}') = {expected_taxable} | Stated = {stated_taxable} | Delta = {delta}",
                    "policy_citation": "",
                    "bbox_citations": citations,
                })
            elif stated_taxable is not None:
                computed_subtotal += stated_taxable

            # 2. Tax Slab & GST Computation Check against ChromaDB Reranked Policy
            if stated_taxable is not None and stated_tax is not None:
                expected_tax = (stated_taxable * (expected_gst_rate / Decimal("100"))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                tax_delta = abs(expected_tax - stated_tax)
                tax_passed = tax_delta <= self.TOLERANCE
                computed_tax_sum += expected_tax

                tax_citations = self._cite(item.get("tax_amount"), f"Line {idx} Tax") + self._cite(item.get("tax_rate_percent"), f"Line {idx} Rate")
                findings.append({
                    "rule_code": f"LINE_{idx}_GST_COMPLIANCE",
                    "rule_description": f"Line {idx}: GST Slab Verification ({expected_gst_rate}% per RAG Policy)",
                    "severity": "PASS" if tax_passed else "FAIL",
                    "expected_value": f"₹{expected_tax} (@ {expected_gst_rate}%)",
                    "actual_value": f"₹{stated_tax} (@ {stated_rate or '?'}%)",
                    "delta_value": f"₹{tax_delta}",
                    "python_trace": f"Decimal('{stated_taxable}') * Decimal('{expected_gst_rate}%') = {expected_tax} | Stated Tax = {stated_tax} | Delta = {tax_delta}",
                    "policy_citation": policy_info.get("citation", ""),
                    "bbox_citations": tax_citations,
                })

        # 3. Document Grand Total Check
        stated_subtotal = parse_decimal(extracted.get("subtotal_taxable", {}).get("raw"))
        stated_total_tax = parse_decimal(extracted.get("total_tax", {}).get("raw"))
        stated_grand_total = parse_decimal(extracted.get("grand_total", {}).get("raw"))

        base_sub = stated_subtotal if stated_subtotal is not None else computed_subtotal
        base_tax = stated_total_tax if stated_total_tax is not None else computed_tax_sum

        if stated_grand_total is not None:
            expected_grand = (base_sub + base_tax).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            grand_delta = abs(expected_grand - stated_grand_total)
            grand_passed = grand_delta <= self.TOLERANCE

            findings.append({
                "rule_code": "DOC_GRAND_TOTAL",
                "rule_description": "Invoice Grand Total Reconciliation (Subtotal + Total Tax)",
                "severity": "PASS" if grand_passed else "FAIL",
                "expected_value": f"₹{expected_grand}",
                "actual_value": f"₹{stated_grand_total}",
                "delta_value": f"₹{grand_delta}",
                "python_trace": f"Decimal('{base_sub}') + Decimal('{base_tax}') = {expected_grand} | Document Grand Total = {stated_grand_total}",
                "policy_citation": "",
                "bbox_citations": (
                    self._cite(extracted.get("subtotal_taxable"), "Subtotal")
                    + self._cite(extracted.get("total_tax"), "Total Tax")
                    + self._cite(extracted.get("grand_total"), "Grand Total")
                ),
            })

        # 4. General Ledger CSV Cross-Check via Pandas
        inv_num = str(extracted.get("invoice_number", {}).get("value") or "").strip()
        inv_citations = self._cite(extracted.get("invoice_number"), "Invoice Number") + self._cite(extracted.get("grand_total"), "Grand Total")

        if inv_num and "invoice_number" in self.ledger_df.columns:
            matches = self.ledger_df[self.ledger_df["invoice_number"].astype(str).str.strip().str.upper() == inv_num.upper()]
            if matches.empty:
                findings.append({
                    "rule_code": "LEDGER_ROW_LOOKUP",
                    "rule_description": f"General Ledger CSV Lookup for Invoice '{inv_num}'",
                    "severity": "FAIL",
                    "expected_value": f"Present in Ledger CSV ({inv_num})",
                    "actual_value": "MISSING_IN_LEDGER",
                    "delta_value": "UNRECORDED",
                    "python_trace": f"df[df['invoice_number'] == '{inv_num}'] -> 0 rows found.",
                    "policy_citation": "",
                    "bbox_citations": inv_citations,
                })
            else:
                row = matches.iloc[0]
                ledger_total = parse_decimal(row.get("total_amount"))
                if ledger_total is not None and stated_grand_total is not None:
                    l_delta = abs(ledger_total - stated_grand_total)
                    l_passed = l_delta <= self.TOLERANCE
                    findings.append({
                        "rule_code": "LEDGER_AMOUNT_MATCH",
                        "rule_description": f"Ledger CSV Total Reconciliation for '{inv_num}'",
                        "severity": "PASS" if l_passed else "FAIL",
                        "expected_value": f"₹{ledger_total} (Ledger CSV)",
                        "actual_value": f"₹{stated_grand_total} (PDF Invoice)",
                        "delta_value": f"₹{l_delta}",
                        "python_trace": f"Ledger['{inv_num}'].total_amount = {ledger_total} vs PDF = {stated_grand_total} | Delta = {l_delta}",
                        "policy_citation": "",
                        "bbox_citations": inv_citations,
                    })

        # 5. VLM Visual Stamp / Signature / Chart Audit Findings
        for art in vlm_artifacts:
            vlm_data = art.get("analysis", {})
            status_lbl = str(vlm_data.get("status_label") or "").upper()
            sig_present = bool(vlm_data.get("signature_present", False))
            art_type = vlm_data.get("artifact_type", "VISUAL")

            is_flagged_stamp = any(word in status_lbl for word in ["PROVISIONAL", "DRAFT", "CANCELLED", "VOID"])
            severity = "FAIL" if is_flagged_stamp else ("AMBER" if (art_type == "STAMP" and not sig_present) else "PASS")

            findings.append({
                "rule_code": f"VLM_{art_type}_CHECK",
                "rule_description": f"Visual Forensic Check ({art_type}: {status_lbl or 'Analyzed'})",
                "severity": severity,
                "expected_value": "Approved Stamp + Authorized Signature",
                "actual_value": f"Status={status_lbl or 'N/A'}, Signature={sig_present}",
                "delta_value": vlm_data.get("audit_notes", "")[:80],
                "python_trace": f"nemotron-3.5-super-vl-120b-a12b -> type={art_type}, status={status_lbl}, sig={sig_present}",
                "policy_citation": "Enterprise Procurement Control Rule 4.2",
                "bbox_citations": [{
                    "page": art["page"],
                    "bbox_id": art["crop_id"],
                    "coords": art["coords"],
                    "label": f"{art_type} Region",
                }],
            })

        return findings