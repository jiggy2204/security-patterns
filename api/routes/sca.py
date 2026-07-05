"""
File: api/routes/sca.py
Purpose: SCA index query endpoints
Endpoints:
    GET /security/sca          - Query SCA entries by ecosystem and/or package and/or severity
"""

from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from api.models.sca import SCAEntry, SeverityEnum, EcosystemEnum
from api.utils.index_loader import get_sca

router = APIRouter(prefix="/security", tags=["SCA"])


@router.get(
    "/sca",
    response_model=list[SCAEntry],
    summary="Query SCA index",
    description=(
        "Returns SCA CVE entries filtered by ecosystem, package name, or severity. "
        "Returns all entries if no filters are provided. "
        "Agents should query this endpoint before any dependency update task "
        "or when reviewing requirements.txt or package.json changes."
    ),
)
def query_sca(
    ecosystem: Optional[EcosystemEnum] = Query(
        default=None,
        description="Filter by ecosystem: pypi | npm"
    ),
    package: Optional[str] = Query(
        default=None,
        description="Filter by package name e.g. cryptography | django | next"
    ),
    severity: Optional[SeverityEnum] = Query(
        default=None,
        description="Filter by severity: critical | high | medium | low"
    ),
) -> list[SCAEntry]:
    entries = get_sca()
    results = []

    for entry in entries:
        if ecosystem and entry.get("ecosystem") != ecosystem.value:
            continue
        if severity and entry.get("severity") != severity.value:
            continue
        if package and package.lower() not in entry.get("package", "").lower():
            continue
        try:
            results.append(SCAEntry(**entry))
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Index entry validation error for {entry.get('id')}: {str(e)}"
            )

    return results