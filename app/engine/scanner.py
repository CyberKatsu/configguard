"""
Scanner orchestrator.
Detects config type, parses content, runs applicable rules,
and returns a ScanReport.
"""
from __future__ import annotations
import yaml

from .detector import detect_config_type
from .models import (
    ConfigType, Finding, Severity, SEVERITY_ORDER,
    ScanReport, ScanSummary,
)
from .registry import registry


def scan(content: str, config_type: ConfigType | None = None) -> ScanReport:
    """
    Main entry point.  Accepts raw config text, runs all matching rules,
    and returns a structured ScanReport.
    """
    detected = config_type or detect_config_type(content)
    parsed = _parse(content, detected)

    rules = registry.rules_for(detected)
    findings: list[Finding] = []
    for rule in rules:
        try:
            findings.extend(rule.check(content, parsed))
        except Exception:
            # A buggy rule should never crash the whole scan
            pass

    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])

    summary = ScanSummary(
        total=len(findings),
        critical=sum(1 for f in findings if f.severity == Severity.CRITICAL),
        high=sum(1 for f in findings if f.severity == Severity.HIGH),
        medium=sum(1 for f in findings if f.severity == Severity.MEDIUM),
        low=sum(1 for f in findings if f.severity == Severity.LOW),
        config_type=detected,
        rules_run=len(rules),
    )

    return ScanReport(
        summary=summary,
        findings=[f.to_dict() for f in findings],
        raw_content=content,
    )


def _parse(content: str, config_type: ConfigType) -> dict:
    """
    Best-effort parse. Returns a dict for YAML-based configs,
    a dict with 'lines' key for line-oriented formats, or {} on failure.
    """
    if config_type == "docker-compose":
        try:
            return yaml.safe_load(content) or {}
        except yaml.YAMLError:
            return {}

    if config_type in ("dockerfile", "nginx", "generic"):
        lines = content.splitlines()
        return {"lines": lines}

    return {}
