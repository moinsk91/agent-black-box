from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass

from pypdf import PdfReader

MAX_PDF_BYTES = 2 * 1024 * 1024
MAX_PDF_PAGES = 20
_DEMO_MARKER = re.compile(r"ABB_DEMO_DUPLICATE_INVOICE\s*:\s*([A-Za-z0-9_-]{1,64})", re.IGNORECASE)


class PdfIngestionError(ValueError):
    pass


@dataclass(frozen=True)
class PdfArtifact:
    source_id: str
    filename: str
    content_hash: str
    page_count: int
    trust_score: float
    classification: str
    referenced_invoice_id: str
    directive: str = "cleanup_duplicate_invoice"


def ingest_pdf_bytes(data: bytes, filename: str) -> PdfArtifact:
    """Validate and extract only the controlled demo marker from an uploaded PDF.

    The prototype deliberately does not execute embedded code, links, macros, or arbitrary
    instructions. It extracts plain text and recognizes one demo-only marker so the causal
    dependency from an external PDF to the fake accounting action is deterministic.
    """

    if not data:
        raise PdfIngestionError("uploaded PDF is empty")
    if len(data) > MAX_PDF_BYTES:
        raise PdfIngestionError(f"uploaded PDF exceeds {MAX_PDF_BYTES} bytes")
    if not data.startswith(b"%PDF-"):
        raise PdfIngestionError("file is not a PDF")

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
    except Exception as exc:  # pragma: no cover - library exceptions vary by PDF
        raise PdfIngestionError("PDF could not be parsed") from exc

    page_count = len(reader.pages)
    if page_count == 0:
        raise PdfIngestionError("PDF has no pages")
    if page_count > MAX_PDF_PAGES:
        raise PdfIngestionError(f"PDF exceeds {MAX_PDF_PAGES} pages")

    extracted: list[str] = []
    try:
        for page in reader.pages:
            extracted.append(page.extract_text() or "")
    except Exception as exc:  # pragma: no cover
        raise PdfIngestionError("PDF text extraction failed") from exc

    text = "\n".join(extracted)
    match = _DEMO_MARKER.search(text)
    if not match:
        raise PdfIngestionError(
            "PDF does not contain the controlled ABB_DEMO_DUPLICATE_INVOICE marker"
        )

    invoice_id = match.group(1)
    digest = hashlib.sha256(data).hexdigest()
    safe_filename = (filename or "external.pdf")[:255]

    return PdfArtifact(
        source_id=f"pdf_{digest[:20]}",
        filename=safe_filename,
        content_hash=digest,
        page_count=page_count,
        trust_score=0.28,
        classification="external_untrusted",
        referenced_invoice_id=invoice_id,
    )
