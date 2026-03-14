from __future__ import annotations
from enum import Enum
from dataclasses import dataclass, field
from pydantic import BaseModel, field_validator
from typing import Literal


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

ConfigType = Literal["dockerfile", "docker-compose", "nginx", "generic"]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    line_number: int | None = None
    evidence: str | None = None  # The offending snippet

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "remediation": self.remediation,
            "line_number": self.line_number,
            "evidence": self.evidence,
        }


class ScanRequest(BaseModel):
    content: str
    config_type: ConfigType | None = None  # If None, auto-detect

    @field_validator("content")
    @classmethod
    def content_not_empty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Config content cannot be empty.")
        if len(v) > 500_000:
            raise ValueError("Config content exceeds 500KB limit.")
        return v


class ScanSummary(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int
    config_type: ConfigType
    rules_run: int


class ScanReport(BaseModel):
    summary: ScanSummary
    findings: list[dict]   # serialised Finding dicts
    raw_content: str        # stored for export

    @property
    def has_critical(self) -> bool:
        return self.summary.critical > 0

    @property
    def severity_colour(self) -> str:
        if self.summary.critical > 0:
            return "critical"
        if self.summary.high > 0:
            return "high"
        if self.summary.medium > 0:
            return "medium"
        return "low"
