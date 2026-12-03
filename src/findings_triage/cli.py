"""Command-line entry point.

Example:
    findings-triage --assets samples/assets.yaml \
        --input sarif:samples/semgrep.sarif:payments-api \
        --input zap:samples/zap.json:payments-api \
        --input pip-audit:samples/pip-audit.json:payments-api \
        --markdown report.md --csv report.csv
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .parsers import PARSERS, ParseError
from .report import to_csv, to_markdown
from .scoring import AssetContext, prioritize

log = logging.getLogger("findings_triage")


def load_assets(path: Path | None) -> dict[str, AssetContext]:
    if not path:
        return {}
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return {a["name"]: AssetContext(**a) for a in raw.get("assets", [])}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Normalize and prioritize SAST/DAST/SCA findings.")
    p.add_argument("--input", action="append", required=True,
                   help="type:path:asset  (type = sarif | zap | pip-audit)")
    p.add_argument("--assets", type=Path, help="JSON file describing asset criticality/exposure")
    p.add_argument("--markdown", type=Path, help="write Markdown report here")
    p.add_argument("--csv", type=Path, help="write CSV report here")
    p.add_argument("--fail-on", choices=["P1", "P2", "P3"], help="exit 1 if any finding at or above this priority")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")

    findings = []
    for spec in args.input:
        try:
            kind, path, asset = spec.split(":", 2)
            findings.extend(PARSERS[kind](Path(path), asset))
        except KeyError:
            p.error(f"unknown input type in '{spec}'")
        except ValueError as exc:
            if isinstance(exc, ParseError):
                log.error("%s", exc)
                return 2
            p.error(f"--input must be type:path:asset, got '{spec}'")

    ranked = prioritize(findings, load_assets(args.assets))
    md = to_markdown(ranked)
    if args.markdown:
        args.markdown.write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    if args.csv:
        to_csv(ranked, args.csv)

    if args.fail_on:
        order = ["P1", "P2", "P3"]
        blocking = order[: order.index(args.fail_on) + 1]
        if any(f.priority in blocking for f in ranked):
            log.warning("Blocking findings present at or above %s", args.fail_on)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
