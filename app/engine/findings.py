"""Finding objects shared by all engine stages."""
from __future__ import annotations

from .rules import RULE_CATALOGUE


def finding(rule_id: str, explanation: str, evidence: list[str] | str | None = None) -> dict:
    name, stage, severity, _ = RULE_CATALOGUE[rule_id]
    if evidence is None:
        evidence = []
    elif isinstance(evidence, str):
        evidence = [evidence]
    return {"rule_id": rule_id, "name": name, "stage": stage, "severity": severity,
            "explanation": explanation, "evidence": [str(e)[:400] for e in evidence][:20]}


def merge(findings: list[dict]) -> list[dict]:
    """One entry per rule; evidence from repeated hits is combined (score counts the rule once)."""
    merged: dict[str, dict] = {}
    for f in findings:
        if f["rule_id"] in merged:
            m = merged[f["rule_id"]]
            for e in f["evidence"]:
                if e not in m["evidence"] and len(m["evidence"]) < 20:
                    m["evidence"].append(e)
            if f["explanation"] not in m["explanation"] and len(m["explanation"]) < 600:
                m["explanation"] += " " + f["explanation"]
        else:
            merged[f["rule_id"]] = {**f, "evidence": list(f["evidence"])}
    return list(merged.values())
