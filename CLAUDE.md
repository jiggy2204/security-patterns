# Claude Code Instructions — security-patterns

Instructions for any AI agent or model consuming this API or working in this repo.

---

## Purpose

This is a universal security reference index API. It serves four scan-type-aware
indexes (SAST, SCA, Container, API Security) as queryable REST endpoints.

Every security recommendation made during a coding session must be grounded in
a cited entry from this index. This is not optional — it exists to eliminate
hallucination risk in agent-generated security guidance.

---

## Agent protocol — security hardening tasks

Before performing any security hardening, code review, dependency update,
Dockerfile review, or API design task, follow this sequence:

### Step 1 — Identify the scan type
| Task | Scan type | Endpoint |
|---|---|---|
| Code review, logic hardening | SAST | GET /security/sast |
| Dependency updates, requirements.txt, package.json | SCA | GET /security/sca |
| Dockerfile, docker-compose, IaC | Container | GET /security/container |
| Endpoint hardening, auth review, API design | API Security | GET /security/api |

### Step 2 — Query the index

GET http://localhost:8000/security/{scan_type}?lang={lang}&severity=critical

Filter by language and severity at minimum. Start with critical, then high.
Do not dump the entire index into context — query only what is relevant.

### Step 3 — Cite every finding
Every security recommendation must reference at least one returned entry:
- Include the `id` (e.g. CWE-89)
- Include the `mitre_url` or `owasp_api_url`
- Include the `fix_pattern_ref` if a fix pattern exists in this repo

### Step 4 — Uncategorized findings
If a finding does not match any index entry:
- Flag it explicitly as **UNCATEGORIZED**
- Do not generate a remediation
- Escalate to human review
- Do not guess or infer a fix without a citation

---

## Agent protocol — adding new index entries

When a new vulnerability is encountered in real project work and confirmed
by Checkmarx or another authoritative source, add it to the relevant index:

1. Identify the correct index file: `indexes/sast.json`, `indexes/sca.json`,
   `indexes/container.json`, or `indexes/api_security.json`
2. Follow the existing schema exactly — all required fields must be present
3. Set `last_verified` to today's date in YYYY-MM-DD format
4. Source all URLs from MITRE, NVD, OSV, GHSA, or Checkmarx Zero — no guesses
5. Commit with message: `feat(index): add {CWE/CVE ID} to {scan_type} index`

---

## What this repo is NOT

- Not a replacement for Checkmarx SAST — Checkmarx is deterministic, this is
  a reference layer. Both are required.
- Not a live CVE feed — entries are manually curated and may lag behind
  newly disclosed vulnerabilities.
- Not project-specific — no TEKsystems, Allegis, or EOS-specific data
  belongs in this repo. All entries must be generic and universally applicable.

---

## Running the API locally

```bash
# 🐍 VENV ACTIVE
cd /path/to/security-patterns
uvicorn api.app:app --reload --port 8000
```

API: http://localhost:8000
Docs: http://localhost:8000/docs
OpenAPI spec: http://localhost:8000/openapi.json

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