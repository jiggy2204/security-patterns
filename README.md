# security-patterns

A universal, queryable security reference index API for AI-assisted development.
Serves four scan-type-aware indexes (SAST, SCA, Container, API Security) as REST
endpoints designed to be consumed by AI agents before any security hardening task.

Built to eliminate hallucination risk in agent-generated security recommendations
by grounding every suggestion in cited CWE, CVE, and OWASP references.

---

## Why this exists

AI models generate security recommendations from training data. Training data is
stale, imprecise, and unverifiable. This API gives any agent a live, maintained
ground truth to query before making security suggestions — so recommendations
cite real advisories instead of guessing from memory.

---

## Indexes

| Scan type | Endpoint | Covers |
|---|---|---|
| SAST | `GET /security/sast` | Source code patterns — CWE-based |
| SCA | `GET /security/sca` | Dependency CVEs — package/version-based |
| Container | `GET /security/container` | Dockerfile, runtime, IaC misconfigs |
| API Security | `GET /security/api` | OWASP API Top 10, endpoint auth patterns |

---

## Quick start

### Requirements
- Python 3.12+
- pip

### Setup

```bash
cd security-patterns
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn api.app:app --reload --port 8000
```

### Endpoints

| URL | Description |
|---|---|
| http://localhost:8000/docs | Swagger UI — interactive docs |
| http://localhost:8000/redoc | ReDoc UI |
| http://localhost:8000/openapi.json | Raw OpenAPI spec — agent-consumable |
| http://localhost:8000/health | Health check — confirms indexes loaded |

---

## Query examples

```bash
# All critical SAST entries for Python
GET /security/sast?lang=python&severity=critical

# Lookup a specific CWE
GET /security/sast?cwe_id=CWE-89

# All critical/high SCA entries for PyPI
GET /security/sca?ecosystem=pypi&severity=critical

# All Dockerfile-specific container entries
GET /security/container?type=dockerfile

# BOLA/IDOR lookup by CWE
GET /security/api?cwe_id=CWE-284

# All critical API security entries
GET /security/api?severity=critical
```

---

## Agent usage

Any agent consuming this API must follow the protocol in [CLAUDE.md](./CLAUDE.md):

1. Identify the scan type for the current task
2. Query the relevant endpoint filtered by language and severity
3. Cite every returned entry in security recommendations by `id` and `mitre_url`
4. Flag uncategorized findings for human review — do not guess remediations

---

## Adding new entries

When a new vulnerability is confirmed by Checkmarx or another authoritative
source during real project work:

1. Add to the relevant `indexes/*.json` file following the existing schema
2. Source all URLs from MITRE, NVD, OSV, GHSA, or Checkmarx Zero
3. Set `last_verified` to today's date (YYYY-MM-DD)
4. Commit: `feat(index): add {CWE/CVE ID} to {scan_type} index`

---

## Reference sources

| Source | URL |
|---|---|
| MITRE CWE | https://cwe.mitre.org |
| OWASP Top 10 | https://owasp.org/Top10 |
| OWASP API Top 10 | https://owasp.org/API-Security |
| Checkmarx Zero | https://checkmarx.com/zero/vulnerabilities |
| Checkmarx Advisories | https://advisory.checkmarx.net |
| NVD | https://nvd.nist.gov |
| OSV | https://osv.dev |
| GitHub Advisory DB | https://github.com/advisories |

---

## License

MIT — see [LICENSE](./LICENSE)