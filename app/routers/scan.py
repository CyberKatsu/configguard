from __future__ import annotations
from fastapi import APIRouter, Request, Form
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pathlib import Path
from slowapi import Limiter
from slowapi.util import get_remote_address

from ..engine.models import ScanRequest, ConfigType
from ..engine.scanner import scan
from ..engine.detector import detect_config_type

router = APIRouter()
limiter = Limiter(key_func=get_remote_address)
templates = Jinja2Templates(directory=str(Path(__file__).parent.parent / "templates"))


@router.post("/scan", response_class=HTMLResponse)
@limiter.limit("20/minute")
async def scan_config(
    request: Request,
    content: str = Form(...),
    config_type: str = Form("auto"),
):
    """
    Accepts a raw config via HTML form, runs the scanner,
    and returns the dashboard partial (HTMX swap target).
    """
    # Validate
    if not content.strip():
        return templates.TemplateResponse(
            "partials/error.html",
            {"request": request, "message": "Please paste a configuration to scan."},
        )
    if len(content) > 500_000:
        return templates.TemplateResponse(
            "partials/error.html",
            {"request": request, "message": "Config too large (max 500KB)."},
        )

    resolved_type: ConfigType | None = None if config_type == "auto" else config_type  # type: ignore

    report = scan(content, resolved_type)

    return templates.TemplateResponse(
        "partials/dashboard.html",
        {
            "request": request,
            "report": report,
            "summary": report.summary,
            "findings": report.findings,
            "config_type_label": report.summary.config_type.replace("-", " ").title(),
        },
    )


@router.post("/api/scan")
async def scan_config_api(body: ScanRequest):
    """
    JSON API endpoint — useful for CI/CD pipeline integration.
    """
    report = scan(body.content, body.config_type)
    return {
        "summary": report.summary.model_dump(),
        "findings": report.findings,
    }


@router.post("/detect", response_class=HTMLResponse)
async def detect_type(
    request: Request,
    content: str = Form(""),
):
    """
    HTMX endpoint: returns the detected config type label
    as the user types (debounced from the frontend).
    """
    if len(content.strip()) < 10:
        return HTMLResponse('<span class="text-slate-400">Paste config to detect type</span>')
    detected = detect_config_type(content)
    labels = {
        "dockerfile": "Dockerfile",
        "docker-compose": "Docker Compose",
        "nginx": "Nginx",
        "generic": "Generic config",
    }
    label = labels.get(detected, "Unknown")
    colour = {
        "dockerfile": "text-blue-400",
        "docker-compose": "text-cyan-400",
        "nginx": "text-green-400",
        "generic": "text-slate-400",
    }.get(detected, "text-slate-400")
    return HTMLResponse(
        f'<span class="{colour} font-mono text-xs font-medium">'
        f'Detected: {label}</span>'
    )
