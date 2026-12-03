# appsec-findings-triage

Normalize, de-duplicate and risk-rank findings from **SAST, DAST and SCA** tools into one prioritized remediation queue with SLAs.

> **Portfolio project.** Independently written with synthetic data; it contains no employer or client code, data, or configuration. Developed with AI-assisted coding.

## Business problem

AppSec teams running several scanners (Semgrep/CodeQL, OWASP ZAP/Burp, Snyk/pip-audit) end up with three dashboards, duplicate alerts and raw CVSS scores that ignore business context. Developers get a long, noisy list and no clear "fix this first".

This tool turns those outputs into one ranked list where risk reflects **the asset**, not just the finding:

```
risk = CVSS base x asset-criticality weight (+0.5 internet-facing) (+0.5 sensitive data), capped at 10
```

| Priority | Risk score | Remediation SLA |
|---|---|---|
| P1 | 9.0 - 10 | 7 days |
| P2 | 7.0 - 8.9 | 30 days |
| P3 | 4.0 - 6.9 | 90 days |
| P4 | 0.1 - 3.9 | 180 days |

## Architecture

```mermaid
flowchart LR
  A[SARIF<br/>Semgrep / CodeQL] --> P[Parsers]
  B[ZAP JSON] --> P
  C[pip-audit JSON] --> P
  P --> N[Normalized Finding model]
  N --> D[De-duplicate by fingerprint]
  D --> S[Risk scoring + SLA]
  X[assets.json<br/>criticality, exposure] --> S
  S --> R1[Markdown report]
  S --> R2[CSV for Jira / ServiceNow import]
  S --> G[CI gate --fail-on P1]
```

## Tech stack

Python 3.10+ (standard library only at runtime) · pytest · ruff · GitHub Actions

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q

findings-triage --assets samples/assets.json \
  --input sarif:samples/semgrep.sarif:payments-api \
  --input zap:samples/zap.json:payments-api \
  --input pip-audit:samples/pip-audit.json:payments-api \
  --markdown report.md --csv report.csv
```

Use `--fail-on P1` in a pipeline to break the build when a P1 finding exists (exit code 1). Exit code 2 means an input file could not be parsed.

## Sample output

See [`samples/example-report.md`](samples/example-report.md). Excerpt:

| Priority | Risk | Source | Tool | Title | Location | CWE |
|---|---|---|---|---|---|---|
| P1 | 10.0 | SAST | Semgrep | Raw SQL query built with string formatting | `app/orders.py:42` | CWE-89 |
| P2 | 7.6 | DAST | OWASP ZAP | Content Security Policy (CSP) Header Not Set | `GET /` | CWE-693 |

## Configuration

`assets.json` describes each application:

```json
{"assets": [{"name": "payments-api", "criticality": "tier1", "internet_facing": true, "handles_sensitive_data": true}]}
```

## Security considerations

- Reads local files only; makes no network calls.
- Report output may contain file paths and URLs from scan results. Treat reports as internal.
- Inputs are parsed with `json` (no `eval`/`pickle`); malformed files fail with a clear error.

## Limitations and next steps

- Parsers cover SARIF 2.1.0, ZAP JSON and pip-audit JSON. Burp XML, Trivy and Snyk JSON are next.
- Scoring weights are a starting point; tune them to your organization's risk appetite.
- Possible additions: EPSS / CISA KEV enrichment, Jira API export, trend tracking across runs.

## License

MIT
