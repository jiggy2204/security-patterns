# SPEC-001 — Security Index API Technical Specification

**Project:** security-patterns  
**Status:** Draft  
**Date:** July 2026  
**Author:** Jennifer Ignacio  
**Depends on:** ADR-001  
**TOGAF ADM Phase:** E/F — Opportunities & Solutions, Migration Planning

---

## Overview

A FastAPI service that exposes four scan-type-aware security indexes as queryable REST endpoints. Designed to be consumed by AI agents before any security hardening task, providing cited CWE/CVE ground truth to reduce hallucination risk in model-generated security recommendations.

---

## Repo Structure

```
security-patterns/
├── api/
│   ├── app.py                  # FastAPI app entry point
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── sast.py             # GET /security/sast
│   │   ├── sca.py              # GET /security/sca
│   │   ├── container.py        # GET /security/container
│   │   └── api_security.py     # GET /security/api
│   ├── models/
│   │   ├── __init__.py
│   │   ├── sast.py             # Pydantic models for SAST entries
│   │   ├── sca.py              # Pydantic models for SCA entries
│   │   ├── container.py        # Pydantic models for Container entries
│   │   └── api_security.py     # Pydantic models for API Security entries
│   └── utils/
│       ├── __init__.py
│       └── index_loader.py     # Loads and caches JSON index files
├── indexes/
│   ├── sast.json               # SAST CWE index
│   ├── sca.json                # SCA CVE/package index
│   ├── container.json          # Container/IaC misconfiguration index
│   └── api_security.json       # API Security CWE index
├── CLAUDE.md                   # Agent instruction file
├── README.md
├── requirements.txt
├── Dockerfile
└── docker-compose.yml
```

---

## API Endpoints

### Health check
```
GET /health
→ { "status": "ok", "indexes_loaded": ["sast", "sca", "container", "api_security"] }
```

### SAST Index
```
GET /security/sast
  ?lang=python|javascript|typescript|node     # filter by language
  ?severity=critical|high|medium|low          # filter by severity
  ?cwe_id=CWE-89                              # lookup specific CWE
  ?owasp=A03:2021                             # filter by OWASP category

→ Array of SASTEntry
```

### SCA Index
```
GET /security/sca
  ?ecosystem=pypi|npm                         # filter by package ecosystem
  ?package=cryptography                       # lookup specific package
  ?severity=critical|high|medium|low

→ Array of SCAEntry
```

### Container Index
```
GET /security/container
  ?type=dockerfile|image|iac|runtime          # filter by config type
  ?severity=critical|high|medium|low

→ Array of ContainerEntry
```

### API Security Index
```
GET /security/api
  ?cwe_id=CWE-284                             # lookup specific CWE
  ?owasp_api=API1:2023                        # filter by OWASP API Top 10
  ?severity=critical|high|medium|low

→ Array of APISecurityEntry
```

### OpenAPI docs (auto-generated)
```
GET /docs      → Swagger UI
GET /redoc     → ReDoc UI
GET /openapi.json → Raw OpenAPI spec (agent-consumable)
```

---

## JSON Index Schemas

### SAST Entry (`indexes/sast.json`)
```json
{
  "id": "CWE-89",
  "name": "SQL Injection",
  "scan_type": "sast",
  "severity": "critical",
  "languages": ["python", "javascript", "typescript"],
  "mitre_url": "https://cwe.mitre.org/data/definitions/89.html",
  "owasp_category": "A03:2021",
  "checkmarx_advisories": [
    "https://advisory.checkmarx.net/advisory/CVE-2025-XXXX"
  ],
  "fix_pattern_ref": "sql-injection/django/safe_query.py",
  "description": "User-controlled input is used directly in a SQL query without parameterization.",
  "last_verified": "2026-07-01"
}
```

### SCA Entry (`indexes/sca.json`)
```json
{
  "id": "CVE-2024-XXXX",
  "name": "Cryptography package insecure deserialization",
  "scan_type": "sca",
  "severity": "high",
  "ecosystem": "pypi",
  "package": "cryptography",
  "affected_versions": "<49.0.0",
  "fixed_version": "49.0.0",
  "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-XXXX",
  "osv_url": "https://osv.dev/vulnerability/CVE-2024-XXXX",
  "ghsa_url": "https://github.com/advisories/GHSA-XXXX",
  "description": "Versions prior to 49.0.0 are vulnerable to insecure deserialization.",
  "remediation": "Upgrade to cryptography>=49.0.0",
  "last_verified": "2026-07-01"
}
```

### Container Entry (`indexes/container.json`)
```json
{
  "id": "CX-CONTAINER-001",
  "name": "Dockerfile running as root",
  "scan_type": "container",
  "severity": "high",
  "config_type": "dockerfile",
  "cwe_id": "CWE-250",
  "mitre_url": "https://cwe.mitre.org/data/definitions/250.html",
  "cis_benchmark_ref": "CIS Docker Benchmark v1.6 — 4.1",
  "description": "Container runs as root user, violating least privilege principle.",
  "fix_pattern_ref": "container/dockerfile/non-root-user.md",
  "last_verified": "2026-07-01"
}
```

### API Security Entry (`indexes/api_security.json`)
```json
{
  "id": "CWE-284",
  "name": "Broken Object Level Authorization (BOLA/IDOR)",
  "scan_type": "api_security",
  "severity": "critical",
  "owasp_api_category": "API1:2023",
  "owasp_api_url": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
  "mitre_url": "https://cwe.mitre.org/data/definitions/284.html",
  "checkmarx_advisories": [],
  "languages": ["python", "javascript", "typescript"],
  "fix_pattern_ref": "idor/django/object_permission_mixin.py",
  "description": "API endpoint accepts user-supplied object ID without verifying the requesting user owns or has access to that object.",
  "last_verified": "2026-07-01"
}
```

---

## Pydantic Response Models

All entries are validated through Pydantic models on load. The API returns typed responses — malformed index entries fail loudly on startup, not silently at query time.

Common base fields shared across all entry types:
- `id` — string, required
- `name` — string, required
- `scan_type` — enum: sast | sca | container | api_security
- `severity` — enum: critical | high | medium | low
- `description` — string, required
- `last_verified` — date string YYYY-MM-DD, required

---

## CLAUDE.md Agent Instructions

The `CLAUDE.md` file in the repo root tells any agent:

1. Before any security hardening task, query `/openapi.json` to self-discover available endpoints
2. Identify the scan type relevant to the current task (sast for code review, sca for dependency updates, container for Dockerfile work, api for endpoint hardening)
3. Query the relevant endpoint filtered by language and severity
4. Every security recommendation must cite at least one returned entry by `id` and include the `mitre_url` or `owasp_api_url`
5. Do not generate security recommendations without a citation from the index
6. If no index entry matches the finding, flag it as uncategorized and do not generate a remediation — escalate to human review

---

## Running Locally

```bash
# 🐍 VENV ACTIVE
cd security-patterns
pip install -r requirements.txt --break-system-packages
uvicorn api.app:app --reload --port 8000

# API available at http://localhost:8000
# Docs at http://localhost:8000/docs
```

---

## Requirements

```
fastapi>=0.115.0
uvicorn>=0.30.0
pydantic>=2.0.0
```

---

## Future Considerations (out of scope for v1)

- Live CVE feed integration (OSV.dev API, GitHub Advisory API) to auto-update SCA index
- Authentication layer if the API is ever deployed publicly beyond localhost
- Webhook trigger to rebuild indexes when new Checkmarx Zero advisories are published
- Expand fix_pattern_ref to support multiple files per entry
- Version pinning on index entries so agents can query "entries verified after date X"
