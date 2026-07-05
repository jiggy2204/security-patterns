"""
File: api/models/sast.py
Purpose: Pydantic models for SAST index entries
Scan type: SAST (Static Application Security Testing)
"""

from pydantic import BaseModel, HttpUrl
from typing import Literal, Optional
from enum import Enum


class SeverityEnum(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class LanguageEnum(str, Enum):
    python = "python"
    javascript = "javascript"
    typescript = "typescript"
    node = "node"


class SASTEntry(BaseModel):
    id: str
    name: str
    scan_type: Literal["sast"]
    severity: SeverityEnum
    languages: list[LanguageEnum]
    mitre_url: str
    owasp_category: Optional[str] = None
    checkmarx_advisories: list[str] = []
    fix_pattern_ref: str
    description: str
    last_verified: str

    model_config = {"str_strip_whitespace": True}