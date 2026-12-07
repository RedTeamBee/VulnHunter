"""Deterministic SARIF 2.1.0 emission from a scan manifest.

Converts the findings recorded in ``scan_manifest.json`` into a SARIF
log consumable by GitHub code scanning and other SARIF tooling. The
converter is pure data transformation — no model calls, no network —
so the same manifest always produces the same SARIF document.

The native severity tier stays the primary severity signal; each result
also carries the finding's CVSS v4 vector and score in its properties
when the scan recorded them.
"""

from __future__ import annotations

import re
from typing import Any

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_LEVEL_BY_SEVERITY = {
    "Critical": "error",
    "High+": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Informational": "note",
    "": "none",
}

_LINE_SUFFIX = re.compile(r":(\d+)(?::\d+)?$")


def _split_location(location: str) -> tuple[str, int | None]:
    match = _LINE_SUFFIX.search(location or "")
    if not match:
        return (location or ""), None
    return location[: match.start()], int(match.group(1))


def _rules(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_cwe: dict[str, dict[str, Any]] = {}
    for finding in findings:
        cwe = str(finding.get("cwe") or "")
        if not cwe or cwe in by_cwe:
            continue
        number = cwe.removeprefix("CWE-")
        name = str(finding.get("cwe_name") or cwe)
        rule: dict[str, Any] = {
            "id": cwe,
            "name": cwe,
            "shortDescription": {"text": name},
            "fullDescription": {"text": f"{cwe}: {name}"},
        }
        if number.isdigit():
            rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{number}.html"
        by_cwe[cwe] = rule
    return [by_cwe[cwe] for cwe in sorted(by_cwe)]


def _result(finding: dict[str, Any]) -> dict[str, Any]:
    severity = str(finding.get("severity") or "")
    title = str(finding.get("title") or "")
    root_cause = str(finding.get("root_cause") or "")
    message = f"{title}: {root_cause}" if root_cause else title
    result: dict[str, Any] = {
        "ruleId": str(finding.get("cwe") or ""),
        "level": _LEVEL_BY_SEVERITY.get(severity, "none"),
        "message": {"text": message},
    }
    path, line = _split_location(str(finding.get("location") or ""))
    if path:
        physical: dict[str, Any] = {"artifactLocation": {"uri": path}}
        if line is not None:
            physical["region"] = {"startLine": line}
        result["locations"] = [{"physicalLocation": physical}]
    properties: dict[str, Any] = {"severity": severity}
    for key in ("vulnfix_key", "verdict"):
        value = finding.get(key)
        if value:
            properties[key] = value
    if finding.get("cvss_vector"):
        properties["cvss_vector"] = finding["cvss_vector"]
    if finding.get("cvss_score") is not None:
        properties["cvss_score"] = finding["cvss_score"]
    if finding.get("id"):
        properties["finding_id"] = finding["id"]
    result["properties"] = properties
    return result


def build_sarif(body: dict[str, Any]) -> dict[str, Any]:
    """Build the SARIF log for a scan-manifest body."""
    findings = [f for f in body.get("findings", []) if isinstance(f, dict)]
    version = "unknown"
    for finding in findings:
        receipt = finding.get("receipt")
        if isinstance(receipt, dict) and receipt.get("harness_version"):
            version = str(receipt["harness_version"])
            break
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnHunter",
                        "version": version,
                        "informationUri": "https://github.com/capitalone/VulnHunter",
                        "rules": _rules(findings),
                    }
                },
                "results": [_result(f) for f in findings],
            }
        ],
    }
