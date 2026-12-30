# BlindSpot | Security Detection Health Monitor

A deployment-ready, stateless defensive detection-engineering lab that answers a different question from a SIEM: **can our detections actually see the events they depend on?**

BlindSpot combines telemetry freshness, rule dependencies, labelled regression tests and ATT&CK mapping in one explainable readiness report. It does not claim to identify compromised hosts.

## Quick start

Requirements: Python 3.11+ and pip. No cloud, AI provider, or SIEM account required.

```bash
git clone https://github.com/shivamim/BlindSpot-Security-Detection-Health-Monitor.git
cd BlindSpot-Security-Detection-Health-Monitor
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Visit http://127.0.0.1:8000. Operational status: http://127.0.0.1:8000/api/health.

### Try three scenarios

| Demo | Expected readiness | Explanation |
|---|---:|---|
| Healthy | 15/15 (100%) | Fresh required event types and observed fields |
| Degraded | 13/15 (86.7%) | DNS source missing and registry target field missing |
| Offline | 0/15 (0%) | Expected endpoint has no recent telemetry |

All demo events are synthetic, generated at runtime relative to current UTC time. They are not evidence of actual threats or enterprise effectiveness.

## Deploy on Vercel (V2)

1. Open Vercel and import this GitHub repository.
2. Select the FastAPI framework preset (auto-detection should recognize the root app.py). Root Directory is the repository root; keep the default install/build/output settings.
3. No environment variables are required for the public portfolio demo. On Vercel, imported logs are **disabled by default**.
4. Deploy and open the URL. Check /api/health, then run each demo and verify the three expected readiness scores.
5. If you need private uploads, generate a 32+ character cryptographically random token locally (python -c "import secrets; print(secrets.token_urlsafe(48))"). Set BLINDSPOT_AUDIT_TOKEN in Vercel environment variables, redeploy, and enter that token in the private import form. Do not put it in source, URLs, screenshots, frontend env variables or logs.
6. For non-Vercel hosting, set BLINDSPOT_ENV=production and use HTTPS. Review Vercel firewall/rate-limit controls before enabling public traffic or imports; a shared bearer token is not organization-level identity, RBAC or tenant isolation.

The app uses native Vercel FastAPI auto-detection with Python 3.12 and vercel.json function packaging. Request size is capped at 3 MB, below Vercel's standard 4.5 MB. An import may contain at most 10,000 normalized events, from 25 hosts, and must use JSON. No database, background worker, paid AI or cloud storage is required. Audit summaries are request-scoped and not retained by the app. Infrastructure logging/retention is controlled separately by your hosting provider. Use sanitized logs on hosted deployments and run sensitive enterprise telemetry locally.

### API

| Method / route | Purpose |
|---|---|
| GET /api/health | Service and rule catalog status |
| GET /api/config | Import policy and limits (never returns token) |
| GET /api/demo/{profile} | Healthy, degraded or offline synthetic lab |
| GET /api/rules | Read-only experimental rule catalog |
| GET /api/regression | Compare fixture results with checked-in baseline |
| POST /api/audit | Bounded JSON containing jsonl and optional hosts; authenticated when hosted |

Security controls include no-store, CSP, anti-framing, MIME-sniff protection, HSTS for hosted responses, cross-site upload rejection, constant-time token checks, input bounds, and redacted errors. No uploaded raw events are returned. Reports contain host labels and field names. No external traffic is required by the dashboard.

**V2 improvements:** priority gap queue with actionable follow-ups, source freshness thresholds and timestamps, complete-event dependency validation, detection details, search/status filters, ATT&CK links, JSON/CSV exports, previous-audit comparison, baseline checks, and deployment safeguards.

This is a production-oriented **public portfolio demo / single-operator audit tool**, not a production-certified SOC platform. Persistent monitoring, tenant isolation, granular authentication, distributed rate limiting, real telemetry validation and independent security review are not implemented. Live Vercel deployment must be verified in your account.

## Architecture

```mermaid
flowchart TD
  A[Authorized Windows export / Synthetic records] --> B[JSONL normalization]
  B --> C[Host-source freshness]
  B --> D[Required event and fields]
  E[15 Sigma-shaped YAML rules] --> D
  E --> F[Fixture replay]
  G[30 labelled test records] --> F
  F --> H[Regression gate]
  C --> I[Detection readiness]
  D --> I
  F --> I
  I --> J[FastAPI dashboard / JSON report]
```

The readiness score is the number of ready host-rule instances divided by configured host-rule instances, including invalid rule files. A rule is ready only when its source is fresh, at least one relevant event contains all required fields together, and its fixture tests pass. Missing/stale sources, missing fields and untested rules are surfaced explicitly. It is an observability proxy, not a probability of security.

ATT&CK mapping reports readiness among the included rule instances associated with each technique; it is **not** percentage coverage of the full MITRE ATT&CK knowledge base.

## CLI & testing

```bash
python -m cli audit --profile degraded --output report.json
python -m cli audit --profile offline
python -m cli gate --baseline data/baseline.json
python -m unittest discover -s tests -v
```

CI checks fixture precision/recall outcomes, orphaned labels, invalid rules and regression against the checked-in baseline. Failed gates exit nonzero. Update the baseline only after reviewing changes and labels:
```bash
python -m cli gate --write-baseline data/baseline.json
```

## Import authorized Windows logs

On a Windows lab endpoint with appropriate permissions, install/configure Sysmon and enable the logging sources relevant to your experiment. Export with PowerShell:

```powershell
.\scripts\export-windows.ps1 -Minutes 30 -Output local-events.jsonl
```

The exporter reads Security, Sysmon Operational, PowerShell Operational and classic Windows PowerShell logs; Sysmon DNS events are routed to the DNS source. Logs remain local. Import the JSONL file in the dashboard or run:
```bash
python -m cli audit --events local-events.jsonl --host YOUR-HOSTNAME --output report.json
```

Use the exact hostname recorded in the exported events. The exporter has not been executed on Windows in this development environment. Channel availability and field names vary by provider, OS and logging configuration. The script warns when access or a channel is unavailable. No service is installed, no attack is executed and no remediation is automated.

### Normalized event contract

One JSON object per line, e.g. (illustrative timestamp; use current timestamps for freshness checks):

```json
{"timestamp":"2025-01-01T00:00:00Z","host":"LAB-01","source":"security","event_id":4625,"logon_type":2}
```

Required: timestamp (timezone-aware ISO 8601), host, source (security/sysmon/powershell/dns), numeric event_id. Other rule fields are normalized separately. Sources use fixed freshness thresholds of 15 or 30 minutes in this prototype. An absent event type may be entirely normal on a quiet system; the resulting gap means insufficient observed evidence, not a confirmed sensor failure. For production use, replace freshness inference with collector heartbeat and schema checks.

## Detection rules

15 original lab rules cover authentication, account changes, administrative activity, process/network observations, registry operations, and telemetry signals. Rules are intentionally simple, experimental and interpretable. Most are low-context indicators, not reliable standalone threat detections.

This repository uses a **restricted Sigma-shaped subset**: Windows product, four normalized services, a single selection mapping, AND across fields, OR within lists, exact/contains/startswith/endswith matching. Unsupported expressions, wildcards and modifiers are rejected. These rules use normalized field names and need mappings before conversion to other SIEMs. This is not a general-purpose Sigma interpreter. For full Sigma support, integrate pySigma and target-specific field mappings.

Fixtures are fixed, labelled inputs; do not generate labels from the matcher itself. Case-level failures, true/false positives and true/false negatives are recorded by rule. Actual production false-positive rates require diverse representative labelled telemetry.

## Docker

```bash
docker build -t blindspot .
docker run --rm -p 127.0.0.1:8000:8000 blindspot
```

Local use only. The local version is intended for one operator. Hosted private imports require a configured bearer token; public hosted deployments default to synthetic demos only. This is not multi-tenant enterprise software. Docker build was not run in development.

## Repository layout

- `engine.py` — validation, rule matching, fixture metrics and dependency analysis
- `cli.py` — audits and reproducible regression gate
- `app.py`, `static/` — local FastAPI dashboard and API
- `rules/` — 15 experimental detection rules
- `data/` — labelled fixtures and baseline
- `scripts/` — authorized Windows log exporter
- `tests/` — engine and API tests
- `.github/workflows/` — CI validation

## Interview demo

1. Run the healthy scenario and explain why rules are ready.
2. Switch to degraded: trace the failed DNS and registry dependencies.
3. Run the offline scenario to show missing source coverage.
4. Run the test gate, then explain how a rule change can introduce regressions.
5. Import authorized lab logs and discuss why observed telemetry is not proof of complete coverage.

## References

- [Sigma rule format](https://sigmahq.io/docs/basics/rules.html)
- [Microsoft Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)
- [MITRE ATT&CK](https://attack.mitre.org/)

Built as an entry-level detection engineering portfolio project; defensive, local-lab use only.
