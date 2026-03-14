from __future__ import annotations
import json
from fastapi import APIRouter, HTTPException
from fastapi.responses import Response, PlainTextResponse

from ..export.pdf import generate_pdf
from ..export.markdown import generate_markdown
from ..engine.models import ScanReport, ScanSummary

router = APIRouter(prefix="/export")


@router.post("/pdf")
async def export_pdf(report_data: dict):
    """Generate a PDF report from a scan result."""
    try:
        report = _deserialise(report_data)
        pdf_bytes = generate_pdf(report)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": "attachment; filename=configguard-report.pdf"},
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/markdown")
async def export_markdown(report_data: dict):
    """Generate a Markdown report from a scan result."""
    try:
        report = _deserialise(report_data)
        md = generate_markdown(report)
        return PlainTextResponse(
            content=md,
            headers={"Content-Disposition": "attachment; filename=configguard-report.md"},
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


def _deserialise(data: dict) -> ScanReport:
    summary = ScanSummary(**data["summary"])
    return ScanReport(
        summary=summary,
        findings=data.get("findings", []),
        raw_content=data.get("raw_content", ""),
    )
