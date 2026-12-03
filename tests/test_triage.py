import json
from pathlib import Path

import pytest

from findings_triage.cli import main
from findings_triage.models import Finding
from findings_triage.parsers import ParseError, parse_pip_audit, parse_sarif, parse_zap
from findings_triage.scoring import AssetContext, dedupe, prioritize, score

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def test_parse_sarif_extracts_location_cvss_and_cwe():
    f = parse_sarif(SAMPLES / "semgrep.sarif", "payments-api")
    assert len(f) == 3
    assert f[0].location == "app/orders.py:42"
    assert f[0].cvss == 8.6
    assert f[0].cwe == "CWE-89"


def test_parse_zap_maps_risk_codes():
    f = parse_zap(SAMPLES / "zap.json", "payments-api")
    assert {x.severity for x in f} == {"medium", "low"}
    assert f[0].cwe == "CWE-693"


def test_parse_pip_audit_only_vulnerable_packages():
    f = parse_pip_audit(SAMPLES / "pip-audit.json", "payments-api")
    assert len(f) == 1 and f[0].location == "requests@2.19.0"


def test_wrong_format_raises(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"hello": "world"}))
    with pytest.raises(ParseError):
        parse_sarif(bad, "x")


def test_dedupe_counts_duplicates():
    f = parse_sarif(SAMPLES / "semgrep.sarif", "payments-api")
    out = dedupe(f)
    assert len(out) == 2
    assert out[0].duplicates == 1


def test_score_tier1_internet_facing_is_p1():
    f = Finding("sast", "t", "r", "SQLi", "high", "a.py:1", "payments-api", cvss=8.6)
    score(f, AssetContext("payments-api", "tier1", True, True))
    assert f.risk_score == 10.0 and f.priority == "P1" and f.sla_days == 7


def test_score_tier3_internal_is_lower():
    f = Finding("sast", "t", "r", "SQLi", "high", "a.py:1", "internal", cvss=8.6)
    score(f, AssetContext("internal", "tier3"))
    assert f.priority == "P3"


def test_prioritize_sorted_desc():
    findings = parse_sarif(SAMPLES / "semgrep.sarif", "payments-api") + parse_zap(SAMPLES / "zap.json", "payments-api")
    ranked = prioritize(findings, {"payments-api": AssetContext("payments-api", "tier1", True, True)})
    scores = [f.risk_score for f in ranked]
    assert scores == sorted(scores, reverse=True)


def test_cli_end_to_end(tmp_path):
    md, csv_path = tmp_path / "r.md", tmp_path / "r.csv"
    rc = main(["--assets", str(SAMPLES / "assets.json"),
               "--input", f"sarif:{SAMPLES / 'semgrep.sarif'}:payments-api",
               "--input", f"zap:{SAMPLES / 'zap.json'}:payments-api",
               "--input", f"pip-audit:{SAMPLES / 'pip-audit.json'}:payments-api",
               "--markdown", str(md), "--csv", str(csv_path), "--fail-on", "P1"])
    assert rc == 1  # P1 SQL injection present -> pipeline should fail
    assert "P1" in md.read_text()
    assert csv_path.read_text().count("\n") == 6  # header + 5 unique findings


def test_cli_bad_input_spec_exits():
    with pytest.raises(SystemExit):
        main(["--input", "nonsense"])
