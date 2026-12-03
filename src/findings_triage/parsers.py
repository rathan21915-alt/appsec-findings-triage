"""Parsers for common AppSec tool outputs: SARIF 2.1.0, OWASP ZAP JSON, pip-audit JSON."""
from __future__ import annotations

import json
import logging
from pathlib import Path

from .models import Finding

log = logging.getLogger(__name__)

SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


class ParseError(ValueError):
    pass


def _load(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ParseError(f"Cannot read {path}: {exc}") from exc


def parse_sarif(path: Path, asset: str) -> list[Finding]:
    data = _load(path)
    if "runs" not in data:
        raise ParseError(f"{path} is not a SARIF file (missing 'runs')")
    findings: list[Finding] = []
    for run in data["runs"]:
        tool = run.get("tool", {}).get("driver", {}).get("name", "sarif")
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rule_id = res.get("ruleId", "unknown")
            rule = rules.get(rule_id, {})
            props = rule.get("properties", {})
            cvss = props.get("security-severity")
            loc = "unknown"
            locs = res.get("locations") or []
            if locs:
                phys = locs[0].get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", "unknown")
                line = phys.get("region", {}).get("startLine")
                loc = f"{uri}:{line}" if line else uri
            cwe = next((t for t in props.get("tags", []) if str(t).upper().startswith("CWE")), None)
            findings.append(Finding(
                source="sast", tool=tool, rule_id=rule_id,
                title=rule.get("shortDescription", {}).get("text") or res.get("message", {}).get("text", rule_id),
                severity=SARIF_LEVEL.get(res.get("level", "warning"), "medium"),
                location=loc, asset=asset,
                cvss=float(cvss) if cvss is not None else None,
                cwe=cwe, description=res.get("message", {}).get("text", ""),
            ))
    log.info("Parsed %d SARIF findings from %s", len(findings), path)
    return findings


def parse_zap(path: Path, asset: str) -> list[Finding]:
    data = _load(path)
    if "site" not in data:
        raise ParseError(f"{path} is not a ZAP JSON report (missing 'site')")
    findings: list[Finding] = []
    for site in data["site"]:
        for alert in site.get("alerts", []):
            instances = alert.get("instances") or [{"uri": site.get("@name", "")}]
            for inst in instances:
                findings.append(Finding(
                    source="dast", tool="OWASP ZAP", rule_id=f"ZAP-{alert.get('pluginid', '0')}",
                    title=alert.get("alert", "ZAP alert"),
                    severity=ZAP_RISK.get(str(alert.get("riskcode", "1")), "low"),
                    location=f"{inst.get('method', 'GET')} {inst.get('uri', '')}".strip(),
                    asset=asset,
                    cwe=f"CWE-{alert['cweid']}" if alert.get("cweid") not in (None, "", "-1") else None,
                    description=alert.get("desc", ""),
                ))
    log.info("Parsed %d ZAP findings from %s", len(findings), path)
    return findings


def parse_pip_audit(path: Path, asset: str) -> list[Finding]:
    data = _load(path)
    deps = data.get("dependencies") if isinstance(data, dict) else data
    if deps is None:
        raise ParseError(f"{path} is not pip-audit JSON (missing 'dependencies')")
    findings: list[Finding] = []
    for dep in deps:
        for vuln in dep.get("vulns", []):
            fix = ", ".join(vuln.get("fix_versions", [])) or "no fix available"
            findings.append(Finding(
                source="sca", tool="pip-audit", rule_id=vuln.get("id", "UNKNOWN"),
                title=f"Vulnerable dependency {dep['name']} {dep['version']}",
                severity=vuln.get("severity", "high").lower(),
                location=f"{dep['name']}@{dep['version']}", asset=asset,
                cvss=vuln.get("cvss"),
                description=f"{vuln.get('description', '')} Fix: {fix}".strip(),
            ))
    log.info("Parsed %d SCA findings from %s", len(findings), path)
    return findings


PARSERS = {"sarif": parse_sarif, "zap": parse_zap, "pip-audit": parse_pip_audit}
