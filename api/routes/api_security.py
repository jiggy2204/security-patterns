"""
File: api/routes/api_security.py
Purpose: API Security index query endpoints
Endpoints:
    GET /security/api          - Query API security entries by cwe_id and/or owasp_api and/or severity and/or lang
"""

from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from api.models.api_security import APISecurityEntry, SeverityEnum, LanguageEnum
from api.utils.index_loader import get_api_security

router = APIRouter(prefix="/security", tags=["API Security"])


@router.get(
    "/api",
    response_model=list[APISecurityEntry],
    summary="Query API Security index",
    description=(
        "Returns API security CWE entries filtered by CWE ID, OWASP API "
        "category, severity, or language. Returns all entries if no filters "
        "are provided. Agents should query this endpoint before any endpoint "
        "hardening, auth review, or API design task."
    ),
)
def query_api_security(
    cwe_id: Optional[str] = Query(
        default=None,
        description="Lookup a specific CWE by ID e.g. CWE-284"
    ),
    owasp_api: Optional[str] = Query(
        default=None,
        description="Filter by OWASP API Top 10 category e.g. API1:2023"
    ),
    severity: Optional[SeverityEnum] = Query(
        default=None,
        description="Filter by severity: critical | high | medium | low"
    ),
    lang: Optional[LanguageEnum] = Query(
        default=None,
        description="Filter by language: python | javascript | typescript | node"
    ),
) -> list[APISecurityEntry]:
    entries = get_api_security()
    results = []

    for entry in entries:
        if cwe_id and entry.get("id", "").upper() != cwe_id.upper():
            continue
        if severity and entry.get("severity") != severity.value:
            continue
        if owasp_api and entry.get("owasp_api_category", "").upper() != owasp_api.upper():
            continue
        if lang and lang.value not in entry.get("languages", []):
            continue
        try:
            results.append(APISecurityEntry(**entry))
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Index entry validation error for {entry.get('id')}: {str(e)}"
            )

    return results