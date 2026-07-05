# ADR-001 — Security Index API Architecture

**Project:** security-patterns  
**Status:** Accepted  
**Date:** July 2026  
**Author:** Jennifer Ignacio  
**TOGAF ADM Phase:** B/C/D — Business, Information Systems, Technology Architecture

---

## Context

Security hardening sessions across personal projects (EOS, future work) rely on agent/model recommendations that are drawn from training data. Training data is stale, imprecise, and unverifiable — it cannot be cited, and it may not reflect the current CVE/CWE landscape. This produces security remediation outputs that carry hallucination risk and have no traceable source of truth.

A queryable, agent-facing security reference API solves this by giving any model a ground truth to pull from before making security recommendations. The agent queries the index, gets back cited CWE/CVE entries, and produces remediations grounded in real advisories rather than memory.

The API is designed to be universal — not scoped to any single project — and is published publicly on GitHub both as a portfolio artifact and as a community resource.

---

## Decision

Build a FastAPI-based security index API that:

- Serves four scan-type-aware indexes (SAST, SCA, Container, API Security)
- Is queryable by language, severity, CWE ID, and scan type
- Auto-generates an OpenAPI `/docs` endpoint so agents can self-discover query parameters
- Reads from flat JSON index files versioned in Git — no database
- Runs locally on the Debian dev machine; Docker-ready for future containerization
- Is hosted publicly at `github.com/jiggy2204/security-patterns`

---

## TOGAF Four Domain Analysis

### Business Architecture
- **Purpose:** Reduce hallucination risk in agent-assisted security hardening across all personal projects
- **Users:** Local agents (Ollama/qwen2.5-coder), Claude via Claude Code, GitHub Copilot sessions
- **Public benefit:** Community-usable security reference; portfolio artifact demonstrating SA-level security governance
- **Governance:** Manually curated and updated; index entries added when new CVEs are encountered in real project work or disclosed by Checkmarx Zero

### Information Systems Architecture
- **Data:** Four JSON index files — `sast.json`, `sca.json`, `container.json`, `api_security.json`
- **Schema:** Per-entry fields cover CWE ID, name, scan type, severity, affected languages, MITRE URL, Checkmarx advisory URLs, OWASP category, fix pattern pointer, and last verified date. SCA entries additionally carry package ecosystem and affected version ranges.
- **Versioning:** Git — index files are committed on every update, providing a full audit trail of when entries were added or modified
- **No PII, no project-specific data** — all entries are generic CWE/CVE references only

### Technology Architecture
- **Runtime:** Python 3.12+, FastAPI, Pydantic v2, Uvicorn
- **Index storage:** Flat JSON files in `indexes/` folder — no database required at this scope
- **API surface:** Four route modules (`/security/sast`, `/security/sca`, `/security/container`, `/security/api`) plus `/docs` (OpenAPI) and `/health`
- **Local only initially:** `localhost:8000` — no auth required at local scope
- **Docker-ready:** `Dockerfile` and `docker-compose.yml` included for future Coolify or standalone deployment
- **No external dependencies at runtime** — indexes are bundled in the repo, no live CVE feed required to operate

### Application Architecture
- Stateless — every request reads from JSON on disk, no in-memory state
- Query parameters filtered via Pydantic models — malformed queries return clean 422s
- OpenAPI spec auto-generated from route definitions — always in sync with actual API behavior
- `CLAUDE.md` instruction file tells any agent: load the relevant scan-type index before making security recommendations, cite every finding against a returned entry

---

## Consequences

**Positive:**
- Agents cite real CWE/CVE references instead of generating from memory
- Single maintained source of truth across all personal projects
- Public repo provides portfolio value and community contribution
- OpenAPI spec means any agent that can read a spec can self-onboard

**Negative / accepted tradeoffs:**
- Index must be manually maintained — stale entries are worse than no entries, so curation discipline is required
- Local-only runtime means the API is unavailable when the Debian dev machine is off — acceptable at personal project scope
- No live CVE feed integration at v1 — entries are added manually when encountered in real work

---

## Alternatives Considered

| Option | Reason rejected |
|---|---|
| Static JSON file read directly by agent | No query filtering; agent gets entire index dumped into context |
| PostgreSQL-backed API | Overkill for flat reference data; adds infra dependency |
| CLAUDE.md only (no API) | No programmatic querying; not reusable across different agent harnesses |
| Flask instead of FastAPI | No auto-generated OpenAPI docs; agent cannot self-discover query parameters |

---

## References

- MITRE CWE Top 25: `https://cwe.mitre.org/top25/`
- OWASP API Security Top 10: `https://owasp.org/API-Security/`
- Checkmarx Zero Advisories: `https://checkmarx.com/zero/vulnerabilities/`
- Checkmarx Advisory Database: `https://advisory.checkmarx.net`
- OSV.dev (SCA): `https://osv.dev`
- GitHub Advisory Database: `https://github.com/advisories`
