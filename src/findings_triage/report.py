from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

from .models import Finding


def to_markdown(findings: list[Finding]) -> str:
    counts = Counter(f.priority for f in findings)
    lines = ["# AppSec Findings Triage Report", "",
             "| Priority | Count | Remediation SLA |", "|---|---|---|"]
    sla = {"P1": "7 days", "P2": "30 days", "P3": "90 days", "P4": "180 days", "P5": "backlog"}
    for p in ["P1", "P2", "P3", "P4", "P5"]:
        if counts.get(p):
            lines.append(f"| {p} | {counts[p]} | {sla[p]} |")
    lines += ["", "## Findings", "",
              "| Priority | Risk | Source | Tool | Asset | Title | Location | CWE |",
              "|---|---|---|---|---|---|---|---|"]
    for f in findings:
        title = f.title.replace("|", "/")
        lines.append(f"| {f.priority} | {f.risk_score} | {f.source.upper()} | {f.tool} | {f.asset} | "
                     f"{title} | `{f.location}` | {f.cwe or '-'} |")
    return "\n".join(lines) + "\n"


def to_csv(findings: list[Finding], path: Path) -> None:
    fields = ["priority", "risk_score", "sla_days", "source", "tool", "asset", "rule_id",
              "title", "location", "cwe", "cvss", "duplicates", "fingerprint"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for f in findings:
            w.writerow(f.to_dict())
