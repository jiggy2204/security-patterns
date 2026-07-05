"""
File: api/routes/sast.py
Purpose: SAST index query endpoints
Endpoints:
    GET /security/sast         - Query SAST entries by language and/or severity and/or cwe_id and/or owasp
"""

from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from api.models.sast import SASTEntry, SeverityEnum, LanguageEnum
from api.utils.index_loader import get_sast

router = APIRouter(prefix="/security", tags=["SAST"])


@router.get(
    "/sast",
    response_model=list[SASTEntry],
    summary="Query SAST index",
    description=(
        "Returns SAST CWE entries filtered by language, severity, CWE ID, "
        "or OWASP category. Returns all entries if no filters are provided. "
        "Agents should query this endpoint before any code review or "
        "security hardening task on source code."
    ),
)
def query_sast(
    lang: Optional[LanguageEnum] = Query(
        default=None,
        description="Filter by language: python | javascript | typescript | node"
    ),
    severity: Optional[SeverityEnum] = Query(
        default=None,
        description="Filter by severity: critical | high | medium | low"
    ),
    cwe_id: Optional[str] = Query(
        default=None,
        description="Lookup a specific CWE by ID e.g. CWE-89"
    ),
    owasp: Optional[str] = Query(
        default=None,
        description="Filter by OWASP category e.g. A03:2021"
    ),
) -> list[SASTEntry]:
    entries = get_sast()
    results = []

    for entry in entries:
        if lang and lang.value not in entry.get("languages", []):
            continue
        if severity and entry.get("severity") != severity.value:
            continue
        if cwe_id and entry.get("id", "").upper() != cwe_id.upper():
            continue
        if owasp and entry.get("owasp_category", "").upper() != owasp.upper():
            continue
        try:
            results.append(SASTEntry(**entry))
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Index entry validation error for {entry.get('id')}: {str(e)}"
            )

    return results