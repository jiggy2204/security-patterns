"""
File: api/models/api_security.py
Purpose: Pydantic models for API Security index entries
Scan type: API Security (OWASP API Top 10)
"""

from pydantic import BaseModel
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


class APISecurityEntry(BaseModel):
    id: str
    name: str
    scan_type: Literal["api_security"]
    severity: SeverityEnum
    owasp_api_category: Optional[str] = None
    owasp_api_url: Optional[str] = None
    mitre_url: Optional[str] = None
    checkmarx_advisories: list[str] = []
    languages: list[LanguageEnum]
    description: str
    remediation: str
    fix_pattern_ref: str
    last_verified: str

    model_config = {"str_strip_whitespace": True}