# BlindSpot | Security Detection Health Monitor

A portfolio-ready, local defensive detection-engineering lab that answers a different question from a SIEM: **can our detections actually see the events they depend on?**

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

Visit http://127.0.0.1:8000. API docs: http://127.0.0.1:8000/docs.

### Try three scenarios

| Demo | Expected readiness | Explanation |
|---|---:|---|
| Healthy | 15/15 (100%) | Fresh required event types and observed fields |
| Degraded | 13/15 (86.7%) | DNS source missing and registry target field missing |
| Offline | 0/15 (0%) | Expected endpoint has no recent telemetry |

All demo events are synthetic, generated at runtime relative to current UTC time. They are not evidence of actual threats or enterprise effectiveness.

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

The readiness score is the number of ready host-rule instances divided by configured host-rule instances, including invalid rule files. A rule is ready only when its source is fresh, its event type and required fields are observed, and its fixture tests pass. Missing/stale sources, missing fields and untested rules are surfaced explicitly. It is an observability proxy, not a probability of security.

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

Local use only. The prototype has no user authentication or persistence. Do not expose it directly to the internet; real logs may include sensitive data. Docker build was not run in development.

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
