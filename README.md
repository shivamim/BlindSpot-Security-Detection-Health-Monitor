<div align="center">

<img src="assets/blindspot-signal.gif" width="100%" alt="Animated illustration of BlindSpot's synthetic lab: detection readiness moves from healthy 100% to degraded 86.7% and offline 0% as telemetry becomes unavailable.">

# BlindSpot

**Security detection health, validated by evidence.**

A defensive detection-engineering workbench that discovers missing telemetry, blocked detection rules, and regression failures before an unnoticed monitoring gap becomes a false sense of security.

[![Detection validation](https://github.com/shivamim/BlindSpot-Security-Detection-Health-Monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/shivamim/BlindSpot-Security-Detection-Health-Monitor/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-2.0-53e2b0?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?style=flat-square&logo=fastapi&logoColor=white)
![MITRE ATT%26CK](https://img.shields.io/badge/MITRE-ATT%26CK-fa8494?style=flat-square)
![Vercel](https://img.shields.io/badge/Vercel-deployable-101722?style=flat-square&logo=vercel&logoColor=white)

[Explore the engine](#the-engine) · [Run it locally](#quick-start) · [Deploy](#deploy-to-vercel) · [Technical reference](docs/technical-reference.md)

</div>

---

## The problem: silence is not security

Imagine a SOC with a functioning SIEM and 100 detection rules. The dashboard looks quiet. But DNS telemetry stopped arriving, some rules no longer receive their required fields, and an endpoint hasn't communicated for hours.

**No alerts does not mean no threats.** Some detections may simply be unable to see what they are designed to detect.

BlindSpot asks a different question from a traditional SIEM:

> **Do we have the evidence needed for our detection rules to work?**

It evaluates the dependencies behind each host-rule instance, surfaces gaps with actionable context, and verifies rules against labelled test cases.

<table>
<tr>
<td width="25%" align="center"><h3>15</h3>Experimental rules</td>
<td width="25%" align="center"><h3>30</h3>Labelled fixtures</td>
<td width="25%" align="center"><h3>30</h3>Automated tests</td>
<td width="25%" align="center"><h3>3</h3>Replay scenarios</td>
</tr>
</table>

## The experience

| Workspace | What you can investigate |
|:---|:---|
| **Detection health overview** | Ready and blocked rule instances, monitored hosts and fixture outcomes |
| **Telemetry health** | Source freshness, last observed event, configured time windows and event counts |
| **Priority blind spots** | Severity-ranked gaps with reasons and recommended investigation steps |
| **Detection inventory** | Searchable rule catalog, required fields, complete events and signal matches |
| **ATT&CK mapping** | Readiness among the rules mapped to each technique |
| **Regression validation** | True/false positives, true/false negatives, precision, recall and baseline gate |
| **Audit and export** | Inspect authorized JSONL telemetry; export JSON and spreadsheet-safe gap CSVs |

The animated banner is an original illustration of the three synthetic replay states, **not a claim of live monitoring or an actual dashboard screenshot**.

## The engine

```mermaid
flowchart TD
    A["Windows Security / Sysmon / PowerShell / DNS"] --> B["Normalized JSONL events"]
    B --> C["Host-source freshness"]
    B --> D["Required event types and fields"]
    E["Versioned YAML rule catalog"] --> D
    E --> F["Detection fixture replay"]
    G["Labelled positive and negative cases"] --> F
    F --> H["Regression baseline gate"]
    C --> I["Readiness and dependency engine"]
    D --> I
    F --> I
    I --> J["Priority gaps and ATT&CK mapping"]
    J --> K["FastAPI dashboard • JSON • CSV"]
    classDef input fill:#142738,stroke:#527c98,color:#ecf8ff
    classDef compute fill:#17352e,stroke:#53c9a2,color:#eafff7
    classDef result fill:#372b20,stroke:#d7a05f,color:#fff4df
    class A,B,E,G input
    class C,D,F,H,I compute
    class J,K result
```

### Detection readiness is explainable

A host-rule instance is considered ready only when:

- Its required source is fresh within its configured observation window.
- A recent event of the required type has **all required fields together**.
- Positive and negative synthetic fixture tests pass.

```text
Readiness = ready host-rule instances / configured host-rule instances × 100
```

Invalid rule files also count against the denominator. Readiness is a proxy for observability, **not a measured probability of detecting an attack**. Quiet endpoints may legitimately produce no recent matching event types.

### Example: a missing dependency

```text
HOST         SOURCE      STATE       DEPENDENCY
LAB-01       security    FRESH       Observed
LAB-01       sysmon      FRESH       Registry field missing
LAB-01       powershell  FRESH       Observed
LAB-01       dns         MISSING     DNS rule blocked

RESULT       13 / 15 ready  |  86.7%
NEXT STEP    Verify DNS event delivery and registry log schema.
```

## Replay the lab

The dashboard includes three repeatable synthetic states. No endpoint agent, cloud account, or live attack simulation is required.

| Scenario | Readiness | Expected outcome |
|:---|:---:|:---|
| Healthy | **100%** · 15/15 | All required sources, event types and fields are observed |
| Degraded | **86.7%** · 13/15 | DNS is missing and a Sysmon registry dependency is absent |
| Offline | **0%** · 0/15 | Expected host is not producing observable telemetry |

All three results were verified locally. These are synthetic demo results, not enterprise detection rates.

## Detection-as-code

The detection catalog uses a restricted and explicit Sigma-style format. Rules are versioned alongside labelled fixtures and an expected regression baseline.

```yaml
title: Failed interactive sign-in
logsource:
  product: windows
  service: security
detection:
  selection:
    event_id: 4625
    logon_type: 2
  condition: selection
level: medium
tags:
  - attack.t1110
```

*Illustrative excerpt from the actual lab rule catalog. A failed login is a signal, not proof of malicious activity.*

```mermaid
flowchart LR
    A["Rule change"] --> B["Syntax validation"]
    B --> C["Replay labelled fixtures"]
    C --> D["Calculate TP / FP / FN / TN"]
    D --> E{"Baseline gate"}
    E -->|Pass| F["Validation succeeds"]
    E -->|Fail| G["Review regression"]
    classDef green fill:#17352e,stroke:#53c9a2,color:#eafff7
    classDef red fill:#3c2530,stroke:#eb8794,color:#fff4f5
    class F green
    class G red
```

The CI workflow tests rule validation, dependency evidence, synthetic accuracy and regression behavior. It also exercises hosted upload authentication, input limits, error redaction and security response headers.

## Quick start

**Requirements:** Python 3.12 and pip.

```bash
git clone https://github.com/shivamim/BlindSpot-Security-Detection-Health-Monitor.git
cd BlindSpot-Security-Detection-Health-Monitor
python -m venv .venv
```

Activate the environment:

| Platform | Command |
|:---|:---|
| Windows PowerShell | `.venv\Scripts\Activate.ps1` |
| Linux / macOS | `source .venv/bin/activate` |

```bash
python -m pip install -r requirements-dev.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Open **[localhost:8000](http://localhost:8000)** and run an audit.

<details>
<summary><strong>Run without the dashboard</strong></summary>

```bash
python -m cli audit --profile degraded --output report.json
python -m cli gate --baseline data/baseline.json
python -m unittest discover -s tests -v
```

The regression command exits nonzero when rules are invalid, fixtures fail or the checked-in baseline regresses.

</details>

<details>
<summary><strong>Run in Docker</strong></summary>

```bash
docker build -t blindspot .
docker run --rm -p 127.0.0.1:8000:8000 blindspot
```

Docker packaging is included; the image build has not been verified in the development environment.

</details>

<details>
<summary><strong>Import authorized Windows telemetry</strong></summary>

On an authorized Windows lab endpoint, configure logging and run the exporter with appropriate permissions:

```powershell
.\scripts\export-windows.ps1 -Minutes 30 -Output local-events.jsonl
```

Then import the normalized JSONL through the local dashboard or CLI:

```bash
python -m cli audit --events local-events.jsonl --host LAB-01 --output report.json
```

Use the actual normalized hostname and sanitize sensitive data. Windows exporter execution still requires validation on a Windows lab machine.

</details>

## Deploy to Vercel

<div align="center">

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fshivamim%2FBlindSpot-Security-Detection-Health-Monitor)

</div>

| Setting | Value |
|:---|:---|
| Framework | FastAPI (native Python) |
| Root directory | Repository root |
| Python version | 3.12 |
| Build settings | Default |
| Database / paid APIs | Not required |
| Public synthetic demo environment variables | None |

The public hosted app is **demo-only by default**. If private authorized uploads are necessary, configure a securely generated server-side `BLINDSPOT_AUDIT_TOKEN` (32+ characters) and redeploy. Never publish the token or put it in client-side configuration.

After deploying, check `/api/health` and verify the three expected replay results. Enable suitable platform-level request limits and protections before enabling uploads.

> A live Vercel build has not yet been verified. The repository includes deployment configuration and locally tested hosted-mode safeguards.

## API surface

| Method | Endpoint | Purpose |
|:---|:---|:---|
| GET | `/api/health` | Service status and rule count |
| GET | `/api/config` | Import policy and safe limits |
| GET | `/api/demo/{profile}` | Synthetic scenario replay |
| GET | `/api/rules` | Read-only detection catalog |
| GET | `/api/regression` | Baseline validation |
| POST | `/api/audit` | Authorized normalized telemetry audit |

Imports are bounded to 3 MB, 10,000 events and 25 hosts. Hosted private imports require a bearer token; uploaded event bodies are not stored or returned by the app.

## Engineering stack

<table>
<tr><td><strong>Telemetry</strong></td><td>Windows Event Logs · Sysmon · PowerShell · normalized DNS events</td></tr>
<tr><td><strong>Core</strong></td><td>Python · restricted Sigma-style YAML · dependency evaluation</td></tr>
<tr><td><strong>Framework</strong></td><td>MITRE ATT&amp;CK technique mappings</td></tr>
<tr><td><strong>API + UI</strong></td><td>FastAPI · native HTML/CSS/JS · responsive investigation dashboard</td></tr>
<tr><td><strong>Quality</strong></td><td>Unittest · labelled fixtures · regression baseline · GitHub Actions</td></tr>
<tr><td><strong>Deployment</strong></td><td>Vercel · Docker · stateless request-scoped processing</td></tr>
</table>

```text
BlindSpot/
├── app.py                      # Web API + hosted safeguards
├── engine.py                   # Telemetry, matching, readiness
├── cli.py                      # Audits and regression gate
├── rules/                      # Experimental YAML detections
├── data/                       # Fixtures and regression baseline
├── static/                     # Investigation dashboard
├── scripts/                    # Authorized log exporter
├── tests/                      # Unit and API tests
├── docs/                       # Technical reference
├── assets/                     # Original README animation
├── .github/workflows/ci.yml     # Automated validation
├── vercel.json
└── Dockerfile
```

## Security and scope

BlindSpot is a **production-oriented portfolio demo and single-operator audit tool**, not a certified enterprise SOC platform.

- Public hosted demos use synthetic data. Private imports are disabled unless explicitly configured.
- No raw uploaded logs are persisted by the application. Reports can contain host labels and field names.
- The parser intentionally supports a restricted Sigma-style rule subset.
- Freshness and schema evidence are not guarantees of complete telemetry or threat coverage.
- Enterprise identity, persistent monitoring, multi-tenant isolation, and independent security review are outside V2 scope.

See [security policy](SECURITY.md) and the [complete technical reference](docs/technical-reference.md) for all safeguards, caveats, definitions and references.

---

<div align="center">

**BlindSpot** · Built by [Shivam Shukla](https://github.com/shivamim)

*Detect the gaps in your detections.*

</div>
