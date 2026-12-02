import logging
from typing import Any, Dict, Optional
import chromadb
from django.conf import settings

from .nim_client import NvidiaNimGateway

logger = logging.getLogger(__name__)

DEFAULT_COMPLIANCE_POLICIES = [
    {
        "id": "POL-GST-9983",
        "hsn_prefix": "9983",
        "tax_rate": "18.0",
        "text": "HSN/SAC 9983 (IT Design, Cloud Infrastructure, Software Development & Technical Consulting Services): Standard GST rate is 18.0% (9% CGST + 9% SGST intra-state or 18% IGST inter-state). Invoices exceeding INR 30,000 attract 10% TDS under Section 194J.",
    },
    {
        "id": "POL-GST-8471",
        "hsn_prefix": "8471",
        "tax_rate": "18.0",
        "text": "HSN 8471 (Automatic Data Processing Machines, Laptops, Servers, and Enterprise Hardware): Applicable GST rate is 18.0%. Capital asset purchases above INR 2,50,000 require dual Checker sign-off and valid vendor GSTIN.",
    },
    {
        "id": "POL-GST-9963",
        "hsn_prefix": "9963",
        "tax_rate": "5.0",
        "text": "HSN/SAC 9963 (Accommodation, Food & Restaurant Catering Services without Input Tax Credit): Applicable GST rate is 5.0%. Charging 18% GST on standard restaurant catering without luxury hotel tariff declaration is a compliance violation.",
    },
    {
        "id": "POL-PROC-STAMP",
        "hsn_prefix": "GENERAL",
        "tax_rate": "18.0",
        "text": "Enterprise Procurement Control Rule 4.2: Any vendor invoice bearing a 'PROVISIONAL', 'DRAFT', or 'CANCELLED' rubber stamp, or lacking an authorized signature on the final page, must be flagged for Senior Compliance Lead (Checker) manual hold.",
    },
]


class ComplianceVectorStore:
    """
    Persistent ChromaDB store powered by nvidia/nemotron-3.5-embed-1b
    and nvidia/nemotron-3.5-rerank-1b.
    """

    def __init__(self, nim_gateway: NvidiaNimGateway):
        self.nim = nim_gateway
        self.client = chromadb.PersistentClient(path=settings.CHROMA_PERSIST_DIR)
        self.collection = self.client.get_or_create_collection(
            name="compliance_policies_v1",
            metadata={"hnsw:space": "cosine"},
        )

    def ensure_seeded(self) -> None:
        if self.collection.count() > 0:
            return
        logger.info("Seeding ChromaDB compliance_policies_v1 with baseline tax & procurement policies...")
        texts = [p["text"] for p in DEFAULT_COMPLIANCE_POLICIES]
        embeddings = self.nim.embed_texts(texts, input_type="passage")
        self.collection.add(
            ids=[p["id"] for p in DEFAULT_COMPLIANCE_POLICIES],
            embeddings=embeddings,
            documents=texts,
            metadatas=[{"hsn_prefix": p["hsn_prefix"], "tax_rate": p["tax_rate"]} for p in DEFAULT_COMPLIANCE_POLICIES],
        )

    def ingest_policy_document(self, policy_id: str, text: str, hsn_prefix: str = "GENERAL", tax_rate: str = "18.0") -> None:
        emb = self.nim.embed_texts([text], input_type="passage")[0]
        self.collection.upsert(
            ids=[policy_id],
            embeddings=[emb],
            documents=[text],
            metadatas=[{"hsn_prefix": hsn_prefix, "tax_rate": tax_rate}],
        )

    def retrieve_applicable_policy(self, hsn_code: Optional[str], description: str) -> Dict[str, Any]:
        self.ensure_seeded()
        query = f"HSN/SAC {hsn_code or 'UNKNOWN'} tax rate and compliance rule for: {description}"
        query_emb = self.nim.embed_texts([query], input_type="query")[0]

        raw_results = self.collection.query(
            query_embeddings=[query_emb],
            n_results=min(4, self.collection.count()),
            include=["documents", "metadatas"],
        )

        docs = raw_results["documents"][0] if raw_results["documents"] else []
        metas = raw_results["metadatas"][0] if raw_results["metadatas"] else []
        if not docs:
            return {"expected_tax_rate": "18.0", "citation": "Default fallback 18% GST rule."}

        reranked = self.nim.rerank_passages(query_text=query, passages=docs, top_n=1)
        best = reranked[0]
        best_meta = metas[best["index"]]

        return {
            "expected_tax_rate": best_meta.get("tax_rate", "18.0"),
            "hsn_prefix": best_meta.get("hsn_prefix", "GENERAL"),
            "citation": best["text"],
            "rerank_logit": best["logit"],
        }