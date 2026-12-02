import base64
import json
import logging
import time
from typing import Any, Dict, List, Optional
import requests
from django.conf import settings
from openai import OpenAI, RateLimitError

from .rate_limiter import nim_rate_limiter

logger = logging.getLogger(__name__)


class NvidiaNimGateway:
    """
    Unified gateway for all 5 NVIDIA NIM endpoints with 40 RPM rate-limit protection
    and exponential backoff on HTTP 429.
    """

    def __init__(self):
        self.api_key = settings.NVIDIA_API_KEY
        self.base_url = settings.NIM_BASE_URL
        self.rerank_url = settings.NIM_RERANK_URL
        self.client = OpenAI(base_url=self.base_url, api_key=self.api_key)
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        })

    def _execute_with_backoff(self, endpoint_name: str, fn):
        backoff = 2.0
        for _attempt in range(4):
            nim_rate_limiter.acquire(endpoint_name=endpoint_name)
            try:
                return fn()
            except RateLimitError:
                logger.warning(f"HTTP 429 from {endpoint_name}. Backing off {backoff}s...")
                time.sleep(backoff)
                backoff *= 2
            except requests.HTTPError as exc:
                if exc.response is not None and exc.response.status_code == 429:
                    retry_after = float(exc.response.headers.get("Retry-After", backoff))
                    logger.warning(f"HTTP 429 from {endpoint_name}. Sleeping {retry_after}s...")
                    time.sleep(retry_after)
                    backoff *= 2
                else:
                    raise
        raise RuntimeError(f"Exceeded retry budget for NVIDIA NIM endpoint: {endpoint_name}")

    # 1. Fastino GLiNER2-PII Span Extractor (fastino/gliner2-pii)
    def detect_pii_spans(
        self,
        text: str,
        labels: Optional[List[str]] = None,
        threshold: float = 0.35,
    ) -> List[Dict[str, Any]]:
        if not text.strip():
            return []

        target_labels = list(dict.fromkeys(labels or [
            "person",
            "email",
            "phone_number",
            "ssn",
            "credit_card_number",
            "bank_account_number",
            "iban",
            "passport_number",
            "driver_license",
            "ip_address",
            "street_address",
        ]))

        truncated_text = text[:16000]

        def _call():
            completion = self.client.chat.completions.create(
                model="fastino/gliner2-pii",
                messages=[{"role": "user", "content": truncated_text}],
                extra_body={
                    "labels": target_labels,
                    "threshold": threshold,
                    "chunk_length": 384,
                    "overlap": 128,
                    "flat_ner": True,
                    "batch_size": 8,
                },
                stream=False,
            )
            raw_content = completion.choices[0].message.content
            parsed = json.loads(raw_content) if isinstance(raw_content, str) else raw_content
            if isinstance(parsed, dict) and "entities" in parsed:
                return parsed["entities"]
            if isinstance(parsed, list):
                return parsed
            return []

        return self._execute_with_backoff("fastino/gliner2-pii", _call)

    # 2. Nemotron-3.5-Embed-1B (nvidia/nemotron-3.5-embed-1b)
    def embed_texts(self, texts: List[str], input_type: str = "passage") -> List[List[float]]:
        if not texts:
            return []

        def _call():
            payload = {
                "input": texts,
                "model": "nvidia/nemotron-3.5-embed-1b",
                "modality": "text",
                "input_type": input_type,
                "encoding_format": "float",
                "truncate": "END",
            }
            resp = self.session.post(f"{self.base_url}/embeddings", json=payload, timeout=45)
            resp.raise_for_status()
            data = resp.json()
            sorted_items = sorted(data["data"], key=lambda x: x["index"])
            return [item["embedding"] for item in sorted_items]

        return self._execute_with_backoff("nvidia/nemotron-3.5-embed-1b", _call)

    # 3. Nemotron-3.5-Rerank-1B (nvidia/nemotron-3.5-rerank-1b)
    def rerank_passages(self, query_text: str, passages: List[str], top_n: int = 3) -> List[Dict[str, Any]]:
        if not passages:
            return []

        def _call():
            payload = {
                "model": "nvidia/nemotron-3.5-rerank-1b",
                "query": {"text": query_text},
                "passages": [{"text": p} for p in passages],
            }
            resp = self.session.post(self.rerank_url, json=payload, timeout=45)
            resp.raise_for_status()
            body = resp.json()
            rankings = body.get("rankings", [])
            results = []
            for r in rankings[:top_n]:
                idx = r["index"]
                results.append({
                    "index": idx,
                    "logit": r.get("logit", 0.0),
                    "text": passages[idx],
                })
            return results

        return self._execute_with_backoff("nvidia/nemotron-3.5-rerank-1b", _call)

    # 4. Nemotron-3.5-Lightning-30B-A3B (nvidia/nemotron-3.5-lightning-30b-a3b)
    def extract_structured_invoice(self, system_prompt: str, ocr_payload_json: str) -> Dict[str, Any]:
        def _call():
            completion = self.client.chat.completions.create(
                model="nvidia/nemotron-3.5-lightning-30b-a3b",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": ocr_payload_json},
                ],
                temperature=0.1,
                top_p=0.95,
                max_tokens=8192,
                extra_body={
                    "chat_template_kwargs": {"enable_thinking": True},
                    "reasoning_budget": 4096,
                },
                stream=False,
            )
            raw = completion.choices[0].message.content.strip()
            return self._parse_json_safely(raw)

        return self._execute_with_backoff("nvidia/nemotron-3.5-lightning-30b-a3b", _call)

    # 5. Nemotron-3.5-Super-VL-120B-A12B (nvidia/nemotron-3.5-super-vl-120b-a12b)
    def analyze_visual_crop(
        self, system_prompt: str, image_bytes: bytes, mime_type: str = "image/png", context_hint: str = ""
    ) -> Dict[str, Any]:
        b64_img = base64.b64encode(image_bytes).decode("utf-8")

        def _call():
            completion = self.client.chat.completions.create(
                model="nvidia/nemotron-3.5-super-vl-120b-a12b",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "text",
                                "text": f"Analyze this cropped financial visual region ({context_hint}). Return strictly valid JSON.",
                            },
                            {
                                "type": "image_url",
                                "image_url": {"url": f"data:{mime_type};base64,{b64_img}"},
                            },
                        ],
                    },
                ],
                temperature=0.1,
                top_p=0.95,
                max_tokens=4096,
                seed=42,
                extra_body={"chat_template_kwargs": {"enable_thinking": True}},
                stream=False,
            )
            raw = completion.choices[0].message.content.strip()
            return self._parse_json_safely(raw)

        return self._execute_with_backoff("nvidia/nemotron-3.5-super-vl-120b-a12b", _call)

    @staticmethod
    def _parse_json_safely(raw_text: str) -> Dict[str, Any]:
        cleaned = raw_text.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].startswith("```"):
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()
        return json.loads(cleaned)