from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITY_TO_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}


@dataclass
class Finding:
    """A tool-agnostic security finding."""

    source: str            # sast | dast | sca
    tool: str
    rule_id: str
    title: str
    severity: str          # critical/high/medium/low/info
    location: str          # file:line, URL, or package@version
    asset: str
    cvss: float | None = None
    cwe: str | None = None
    description: str = ""
    risk_score: float = 0.0
    priority: str = ""
    sla_days: int | None = None
    duplicates: int = 0
    tags: list[str] = field(default_factory=list)

    @property
    def base_score(self) -> float:
        if self.cvss is not None:
            return float(self.cvss)
        return SEVERITY_TO_CVSS.get(self.severity, 0.0)

    @property
    def fingerprint(self) -> str:
        key = f"{self.asset}|{self.rule_id}|{self.location}".lower()
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d
