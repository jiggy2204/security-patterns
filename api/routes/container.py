"""
File: api/routes/container.py
Purpose: Container Security index query endpoints
Endpoints:
    GET /security/container    - Query container entries by config_type and/or severity and/or cwe_id
"""

from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from api.models.container import ContainerEntry, SeverityEnum, ConfigTypeEnum
from api.utils.index_loader import get_container

router = APIRouter(prefix="/security", tags=["Container"])


@router.get(
    "/container",
    response_model=list[ContainerEntry],
    summary="Query Container Security index",
    description=(
        "Returns container security entries filtered by config type, severity, "
        "or CWE ID. Returns all entries if no filters are provided. "
        "Agents should query this endpoint before any Dockerfile, "
        "docker-compose, or IaC review task."
    ),
)
def query_container(
    type: Optional[ConfigTypeEnum] = Query(
        default=None,
        description="Filter by config type: dockerfile | image | iac | runtime"
    ),
    severity: Optional[SeverityEnum] = Query(
        default=None,
        description="Filter by severity: critical | high | medium | low"
    ),
    cwe_id: Optional[str] = Query(
        default=None,
        description="Lookup a specific CWE by ID e.g. CWE-250"
    ),
) -> list[ContainerEntry]:
    entries = get_container()
    results = []

    for entry in entries:
        if type and entry.get("config_type") != type.value:
            continue
        if severity and entry.get("severity") != severity.value:
            continue
        if cwe_id and entry.get("cwe_id", "").upper() != cwe_id.upper():
            continue
        try:
            results.append(ContainerEntry(**entry))
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"Index entry validation error for {entry.get('id')}: {str(e)}"
            )

    return results