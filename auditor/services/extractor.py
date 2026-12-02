import io
from typing import Any, Dict, List, Tuple
import fitz
from PIL import Image


class HybridSpatialExtractor:
    """
    Lightweight spatial extractor using PyMuPDF (fitz) for 512 MB RAM containers.
    Preserves normalized [x1, y1, x2, y2] bounding boxes and crops embedded images/stamps.
    """

    def extract_document(self, file_path: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
        doc = fitz.open(file_path)
        page_count = len(doc)
        ocr_tokens: List[Dict[str, Any]] = []
        visual_crops: List[Dict[str, Any]] = []
        token_idx = 0

        for page_idx in range(page_count):
            page = doc[page_idx]
            page_no = page_idx + 1
            pw, ph = page.rect.width, page.rect.height

            # Extract text blocks with exact coordinates
            for block in page.get_text("blocks"):
                x0, y0, x1, y1, text, _block_no, block_type = block
                if block_type == 0 and text.strip():
                    ocr_tokens.append({
                        "bbox_id": f"p{page_no}_b{token_idx}",
                        "page": page_no,
                        "text": " ".join(text.strip().split()),
                        "coords": [
                            round(max(0.0, x0 / pw), 4),
                            round(max(0.0, y0 / ph), 4),
                            round(min(1.0, x1 / pw), 4),
                            round(min(1.0, y1 / ph), 4),
                        ],
                    })
                    token_idx += 1

            # Detect embedded images/charts on the page
            for img_info in page.get_images(full=True):
                xref = img_info[0]
                rects = page.get_image_rects(xref)
                if rects:
                    r = rects[0]
                    nx1, ny1, nx2, ny2 = r.x0 / pw, r.y0 / ph, r.x1 / pw, r.y1 / ph
                    crop_bytes = self._crop_region(page, nx1, ny1, nx2, ny2)
                    visual_crops.append({
                        "crop_id": f"p{page_no}_v{len(visual_crops)}",
                        "page": page_no,
                        "coords": [round(nx1, 4), round(ny1, 4), round(nx2, 4), round(ny2, 4)],
                        "label": "EMBEDDED_CHART_OR_STAMP",
                        "image_bytes": crop_bytes,
                    })

        # Fallback stamp/signature crop on bottom-right of final page
        if not visual_crops and page_count > 0:
            last_page = doc[page_count - 1]
            visual_crops.append({
                "crop_id": f"p{page_count}_v0",
                "page": page_count,
                "coords": [0.50, 0.65, 0.98, 0.98],
                "label": "SIGNATURE_OR_STAMP_ZONE",
                "image_bytes": self._crop_region(last_page, 0.50, 0.65, 0.98, 0.98),
            })

        doc.close()
        return ocr_tokens, visual_crops, page_count

    @staticmethod
    def _crop_region(page: fitz.Page, x1: float, y1: float, x2: float, y2: float) -> bytes:
        pw, ph = page.rect.width, page.rect.height
        clip = fitz.Rect(x1 * pw, y1 * ph, x2 * pw, y2 * ph)
        pix = page.get_pixmap(clip=clip, dpi=150)
        img = Image.open(io.BytesIO(pix.tobytes("png")))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()