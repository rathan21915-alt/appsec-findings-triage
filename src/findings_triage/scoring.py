"""Risk scoring: CVSS base adjusted for asset criticality, internet exposure and data sensitivity."""
from __future__ import annotations

from dataclasses import dataclass

from .models import Finding

CRITICALITY_WEIGHT = {"tier1": 1.2, "tier2": 1.0, "tier3": 0.8}
PRIORITY_BANDS = [(9.0, "P1", 7), (7.0, "P2", 30), (4.0, "P3", 90), (0.1, "P4", 180)]


@dataclass
class AssetContext:
    name: str
    criticality: str = "tier2"
    internet_facing: bool = False
    handles_sensitive_data: bool = False


def score(f: Finding, ctx: AssetContext) -> Finding:
    s = f.base_score * CRITICALITY_WEIGHT.get(ctx.criticality, 1.0)
    if ctx.internet_facing:
        s += 0.5
    if ctx.handles_sensitive_data:
        s += 0.5
    f.risk_score = round(min(s, 10.0), 1)
    for floor, label, sla in PRIORITY_BANDS:
        if f.risk_score >= floor:
            f.priority, f.sla_days = label, sla
            break
    else:
        f.priority, f.sla_days = "P5", None
    return f


def dedupe(findings: list[Finding]) -> list[Finding]:
    unique: dict[str, Finding] = {}
    for f in findings:
        if f.fingerprint in unique:
            unique[f.fingerprint].duplicates += 1
        else:
            unique[f.fingerprint] = f
    return list(unique.values())


def prioritize(findings: list[Finding], assets: dict[str, AssetContext]) -> list[Finding]:
    out = []
    for f in dedupe(findings):
        out.append(score(f, assets.get(f.asset, AssetContext(f.asset))))
    return sorted(out, key=lambda f: (-f.risk_score, f.asset, f.rule_id))
