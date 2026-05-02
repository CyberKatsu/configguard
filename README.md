# ConfigGuard

**Container & server configuration security scanner.**

ConfigGuard analyses Dockerfiles, docker-compose files, and nginx configurations for security vulnerabilities. It produces severity-rated findings with actionable remediation steps, and exports reports as PDF or Markdown.

**Live demo:** [configguard.onrender.com](https://configguard.onrender.com) *(free tier — may take 30s to wake)*

![Main screen](image-1.png)

---

## Problem statement

Misconfigured containers are one of the most common causes of cloud security incidents. Running as root, exposed Docker sockets, hardcoded credentials, and missing security headers are all trivially detectable — but they slip through code review because reviewers focus on application logic, not infrastructure configuration.

ConfigGuard provides a fast, zero-dependency scan that catches these issues before they reach production. It is designed to integrate into a CI/CD pipeline via its JSON API, or be used interactively via the web UI.

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                    Browser / CI                      │
│          Jinja2 + HTMX frontend  │  JSON API         │
└──────────────────┬───────────────┴──────────────────┘
                   │ POST /scan
┌──────────────────▼──────────────────────────────────┐
│                  FastAPI (main.py)                   │
│   /scan router        │        /export router        │
│   Rate-limited        │        PDF · Markdown        │
└──────────────────┬────┴─────────────────────────────┘
                   │
┌──────────────────▼──────────────────────────────────┐
│               Scanner orchestrator                   │
│   Config detector  ──►  Rule registry (auto-load)    │
│                         ↓  ↓  ↓  ↓                   │
│              Dockerfile  Compose  Nginx  Generic     │
│              9 rules     8 rules  8 rules  4 rules   │
└─────────────────────────────────────────────────────┘
                   │
┌──────────────────▼──────────────────────────────────┐
│                  ScanReport (Pydantic)               │
│   Summary counts · Finding list · Raw content       │
└─────────────────────────────────────────────────────┘
```

### Key design decisions

**Extensible rule engine.** Every check inherits from `BaseRule` (an abstract base class). The rule registry auto-discovers all subclasses at startup using `pkgutil` — adding a new rule requires writing one class and nothing else.

**Separation of concerns.** Detection, parsing, rule execution, and reporting are separate modules. The scanner orchestrator coordinates them; it does not contain any rule logic itself.

**Fail-safe scanning.** Each rule runs inside a try/except in the orchestrator. A bug in one rule cannot crash a scan or suppress other findings.

**Python-only stack.** No Node.js, no build step. The frontend uses Jinja2 templates and HTMX for dynamic behaviour. TailwindCSS loads from CDN. This keeps the deployment footprint minimal.

---

## Security checks implemented

### Dockerfile (9 rules)

| Rule ID | Name | Severity |
|---------|------|----------|
| DF001 | Container running as root | Critical / High |
| DF002 | Unpinned base image tag (`:latest` or no tag) | Medium |
| DF003 | Potential secret in `ENV` or `ARG` instruction | Critical |
| DF004 | `ADD` used instead of `COPY` | Low |
| DF005 | No `HEALTHCHECK` instruction | Low |
| DF006 | Container exposes privileged port (< 1024) | Low |
| DF007 | Hardcoded credentials in `RUN` instruction | Critical |
| DF008 | `curl \| bash` pattern detected | High |
| DF009 | No read-only filesystem indication | Low |

### Docker Compose (8 rules)

| Rule ID | Name | Severity |
|---------|------|----------|
| DC001 | Service running in privileged mode | Critical |
| DC002 | Service binding to all interfaces (0.0.0.0) | High |
| DC003 | Service using host network mode | High |
| DC004 | No resource limits defined | Medium |
| DC005 | Potential secret in environment variables | Critical |
| DC006 | `cap_add: ALL` — all Linux capabilities granted | Critical |
| DC007 | Sensitive host path mounted (Docker socket, `/etc`, `/proc`) | Critical / High |
| DC008 | Container filesystem not set to read-only | Low |

### Nginx (8 rules)

| Rule ID | Name | Severity |
|---------|------|----------|
| NX001 | Missing HTTP security headers (X-Frame-Options, HSTS, CSP, etc.) | Medium |
| NX002 | `server_tokens` enabled — nginx version disclosure | Low |
| NX003 | Weak TLS protocol versions (TLS 1.0 / 1.1) | High |
| NX004 | Directory listing enabled (`autoindex on`) | Medium |
| NX005 | Weak or missing SSL cipher configuration | Medium / High |
| NX006 | HTTP traffic not redirected to HTTPS | Medium |
| NX007 | Default error pages expose server information | Low |
| NX008 | Proxy headers not hardened | Low |

### Generic (4 rules — apply to all config types)

| Rule ID | Name | Severity |
|---------|------|----------|
| GN001 | Hardcoded secret or credential detected | Critical |
| GN002 | Default credentials in use | Critical |
| GN003 | Unencrypted HTTP URL in configuration | Medium |
| GN004 | World-readable secrets file permissions | High |

---

## Quickstart

### Run locally (Python)

```bash
# Clone
git clone https://github.com/thomasreddit/configguard.git
cd configguard

# Install dependencies (Python 3.12+)
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Start the dev server
uvicorn main:app --reload

# Open http://localhost:8000
```

### Run with Docker Compose

```bash
# Clone and navigate
git clone https://github.com/thomasreddit/configguard.git
cd configguard

# Start the app (port 7531)
docker compose up --build

# Open http://localhost:7531
```

### Run tests

```bash
pytest tests/ -v
```

### Use the JSON API (for CI/CD integration)

```bash
curl -s -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "content": "FROM ubuntu:latest\nENV DB_PASSWORD=secret\nCMD [\"/bin/sh\"]",
    "config_type": "dockerfile"
  }' | python -m json.tool
```

Example response:

```json
{
  "summary": {
    "total": 3,
    "critical": 1,
    "high": 0,
    "medium": 1,
    "low": 1,
    "config_type": "dockerfile",
    "rules_run": 13
  },
  "findings": [
    {
      "rule_id": "DF003",
      "title": "Potential secret in ENV or ARG instruction",
      "severity": "critical",
      "description": "...",
      "remediation": "...",
      "line_number": 2,
      "evidence": "ENV DB_PASSWORD=secret"
    }
  ]
}
```

---

## How to add a new rule

ConfigGuard's rule engine is designed so that adding a check requires writing exactly one class and nothing else.

**Step 1.** Choose the right file under `app/engine/rules/`:
- `dockerfile.py` — Dockerfile-specific checks
- `docker_compose.py` — docker-compose.yml checks
- `nginx.py` — nginx.conf checks
- `generic.py` — checks that apply across all config types

**Step 2.** Write a class inheriting `BaseRule`:

```python
from ..rules.base import BaseRule
from ..models import Finding, Severity

class NoSudoInRun(BaseRule):
    id = "DF010"                        # unique ID — check existing rules first
    name = "sudo used in RUN instruction"
    config_types = ["dockerfile"]       # list of applicable types

    def check(self, content: str, parsed: dict) -> list[Finding]:
        findings = []
        for i, line in enumerate(content.splitlines(), start=1):
            if line.strip().startswith("RUN") and "sudo" in line:
                findings.append(Finding(
                    rule_id=self.id,
                    title=self.name,
                    severity=Severity.MEDIUM,
                    description=(
                        "Using sudo inside a container suggests the process runs as a "
                        "non-root user but needs root for some commands — a sign of "
                        "poor privilege separation."
                    ),
                    remediation=(
                        "Restructure the Dockerfile so privileged operations run before "
                        "switching to a non-root USER, or use a multi-stage build."
                    ),
                    line_number=i,
                    evidence=line.strip(),
                ))
        return findings
```

**Step 3.** Add a test in `tests/test_rules.py`:

```python
def test_detects_sudo_in_run(self):
    content = "FROM ubuntu\nRUN sudo apt-get install -y vim"
    report = scan(content, "dockerfile")
    assert "DF010" in rule_ids(report)
```

**Step 4.** Restart the server (or run tests). The registry auto-discovers your class — no registration step needed.

---

## Project structure

```
configguard/
├── app/
│   ├── main.py                    # FastAPI app entry point
│   ├── routers/
│   │   ├── scan.py                # POST /scan, POST /api/scan, POST /detect
│   │   └── export.py              # POST /export/pdf, POST /export/markdown
│   ├── engine/
│   │   ├── detector.py            # Config type auto-detection heuristics
│   │   ├── scanner.py             # Orchestrates detection, parsing, rule execution
│   │   ├── registry.py            # Auto-discovers BaseRule subclasses
│   │   ├── models.py              # Pydantic: ScanRequest, Finding, ScanReport
│   │   └── rules/
│   │       ├── base.py            # BaseRule ABC — extend this to add checks
│   │       ├── dockerfile.py      # DF001–DF009
│   │       ├── docker_compose.py  # DC001–DC008
│   │       ├── nginx.py           # NX001–NX008
│   │       └── generic.py         # GN001–GN004
│   ├── export/
│   │   ├── pdf.py                 # fpdf2 report generator
│   │   └── markdown.py            # Markdown report generator
│   └── templates/
│       ├── base.html              # Nav, fonts, Tailwind, HTMX
│       ├── index.html             # Paste form + sample configs
│       └── partials/
│           ├── dashboard.html     # HTMX swap target — findings + export
│           └── error.html         # Error state partial
├── tests/
│   ├── fixtures/                  # Sample configs for testing
│   │   ├── dockerfile_bad.txt
│   │   ├── dockerfile_good.txt
│   │   ├── compose_bad.yml
│   │   └── nginx_bad.conf
│   └── test_rules.py              # 48 tests across all rule families
├── main.py                        # Uvicorn entry point
├── requirements.txt
├── render.yaml                    # One-click Render deployment
├── pytest.ini
└── .github/workflows/ci.yml       # pytest on every push
```

---

## Security considerations

**What ConfigGuard scans:** raw configuration files provided by users (Dockerfile, docker-compose.yml, nginx.conf, etc.).

**What ConfigGuard does NOT do:**
- Store, log, or transmit your configurations anywhere
- Access your Docker daemon or container registry
- Execute any code in the scanned configs
- Require authentication or API keys

**Data handling:** All scans are stateless. Configuration content is held in memory during the scan and discarded immediately after. The API and UI do not persist user data.

---

## Deployment (Render.com — free tier)

1. Fork or push this repo to GitHub
2. Go to [render.com](https://render.com) → New → Web Service
3. Connect your GitHub repo
4. Render auto-detects `render.yaml` — click **Deploy**
5. Your app is live at `https://your-app-name.onrender.com`

The free tier sleeps after 15 minutes of inactivity (cold start ~30s). For always-on hosting, upgrade to the Starter plan ($7/month) or use [UptimeRobot](https://uptimerobot.com) to ping the `/health` endpoint every 5 minutes.

---

## Tech stack

| Component | Technology | Version |
|-----------|-----------|---------|
| Backend framework | FastAPI | 0.115.12 |
| ASGI server | Uvicorn | 0.34.0 |
| Frontend | Jinja2 + HTMX | 3.1.6 / 1.9.12 |
| Styling | Tailwind CSS | CDN |
| YAML parsing | PyYAML | 6.0.2 |
| PDF export | fpdf2 | 2.8.3 |
| Rate limiting | slowapi | 0.1.9 |
| Testing | pytest | 8.3.5 |
| Deployment | Render.com | — |

---

## Background

Built by **Thomas** as a portfolio project demonstrating applied security engineering knowledge. The rule set draws on hands-on experience implementing security hardening measures including 2FA, rootless container configurations, ACLs, and automated log management in a production telecoms infrastructure environment.

MSc Computer Science (Wrexham University, Merit) · Modules: Security and Risk Management in a Digital Environment, Secure Software Development. Dissertation: Risk and mitigation in AI-powered software development.

---

## Licence

GNU General Public License v3. See [LICENSE](LICENSE).
