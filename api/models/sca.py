"""
File: api/models/sca.py
Purpose: Pydantic models for SCA index entries
Scan type: SCA (Software Composition Analysis)
"""

from pydantic import BaseModel
from typing import Literal, Optional
from enum import Enum


class SeverityEnum(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class EcosystemEnum(str, Enum):
    pypi = "pypi"
    npm = "npm"


class SCAEntry(BaseModel):
    id: str
    name: str
    scan_type: Literal["sca"]
    severity: SeverityEnum
    ecosystem: EcosystemEnum
    package: str
    affected_versions: str
    fixed_version: str
    nvd_url: Optional[str] = None
    osv_url: Optional[str] = None
    ghsa_url: Optional[str] = None
    description: str
    remediation: str
    last_verified: str

    model_config = {"str_strip_whitespace": True}