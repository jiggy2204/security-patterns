"""
File: api/models/container.py
Purpose: Pydantic models for Container Security index entries
Scan type: Container (Dockerfile, runtime, IaC)
"""

from pydantic import BaseModel
from typing import Literal, Optional
from enum import Enum


class SeverityEnum(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class ConfigTypeEnum(str, Enum):
    dockerfile = "dockerfile"
    image = "image"
    iac = "iac"
    runtime = "runtime"


class ContainerEntry(BaseModel):
    id: str
    name: str
    scan_type: Literal["container"]
    severity: SeverityEnum
    config_type: ConfigTypeEnum
    cwe_id: Optional[str] = None
    mitre_url: Optional[str] = None
    cis_benchmark_ref: Optional[str] = None
    owasp_category: Optional[str] = None
    description: str
    remediation: str
    fix_pattern_ref: str
    last_verified: str

    model_config = {"str_strip_whitespace": True}