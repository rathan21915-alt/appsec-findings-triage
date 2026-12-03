# AppSec Findings Triage Report

| Priority | Count | Remediation SLA |
|---|---|---|
| P1 | 2 | 7 days |
| P2 | 2 | 30 days |
| P3 | 1 | 90 days |

## Findings

| Priority | Risk | Source | Tool | Asset | Title | Location | CWE |
|---|---|---|---|---|---|---|---|
| P1 | 10.0 | SCA | pip-audit | payments-api | Vulnerable dependency requests 2.19.0 | `requests@2.19.0` | - |
| P1 | 10.0 | SAST | Semgrep | payments-api | Raw SQL query built with string formatting | `app/orders.py:42` | CWE-89 |
| P2 | 7.6 | DAST | OWASP ZAP | payments-api | Content Security Policy (CSP) Header Not Set | `GET https://payments.example.test/` | CWE-693 |
| P2 | 7.4 | SAST | Semgrep | payments-api | Flask debug mode enabled | `app/main.py:88` | CWE-489 |
| P3 | 4.6 | DAST | OWASP ZAP | payments-api | Cookie No HttpOnly Flag | `POST https://payments.example.test/login` | CWE-1004 |
