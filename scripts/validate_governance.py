"""Validate educational governance catalogs without approving risk or changing gates."""

import argparse
from datetime import date
import json
from pathlib import Path
import re

import yaml

from scripts.evidence import write_json
from scripts.exception_manager import iso_date, load_register, validate_record
from scripts.security_policy import ReportError, require

ROOT = Path(__file__).resolve().parent.parent
EXECUTION_STATES = {"PASS", "FAIL", "ERROR", "SKIPPED", "INFORMATIONAL", "NOT_RUN", "MISSING_EVIDENCE"}
IMPLEMENTATION_STATES = {"implemented", "partial", "planned", "documented"}
ROLES = {"developer", "devsecops-engineer", "security-analyst", "application-owner", "risk-owner",
         "infrastructure-administrator", "incident-response-coordinator", "compliance-officer", "auditor"}


def load_yaml(path: Path) -> dict:
    class UniqueLoader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            require(not self.check_event(yaml.AliasEvent), "YAML aliases are forbidden")
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                require(isinstance(key, str) and key not in result, "Invalid or duplicate YAML key")
                result[key] = self.construct_object(value_node, deep=deep)
            return result
    try:
        require(path.stat().st_size <= 1_000_000, "Governance file too large")
        result = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        raise ReportError("Missing or malformed governance YAML") from error
    require(isinstance(result, dict) and type(result.get("schema_version")) is int
            and result["schema_version"] == 1, "Invalid governance schema")
    return result


def records(document: dict, key: str, prefix: str) -> dict:
    rows = document.get(key)
    require(isinstance(rows, list) and bool(rows), "Missing catalog records: " + key)
    result = {}
    for row in rows:
        require(isinstance(row, dict), "Record must be a mapping")
        identifier = row.get("id")
        require(isinstance(identifier, str) and bool(re.fullmatch(prefix + r"-\d{3}", identifier)), "Invalid identifier")
        require(identifier not in result, "Duplicate identifier: " + identifier)
        result[identifier] = row
    return result


def nonempty(row: dict, keys: tuple[str, ...]) -> None:
    for key in keys:
        require(isinstance(row.get(key), str) and bool(row[key].strip()), "Missing field: " + key)


def references(row: dict, key: str, available: set, *, empty: bool = False) -> None:
    values = row.get(key)
    require(isinstance(values, list) and (empty or bool(values)) and all(isinstance(v, str) for v in values),
            "Invalid references: " + key)
    require(len(values) == len(set(values)) and set(values) <= available, "Broken references: " + key)


def validate(root: Path, *, today: date | None = None) -> dict:
    today = today or date.today()
    catalog = load_yaml(root / "security/controls.yml")
    policies = records(catalog, "policies", "SEC")
    controls = records(catalog, "controls", "CTL")
    risks = records(load_yaml(root / "security/risk-register.yml"), "risks", "RISK")
    exception_rows = load_register(root / "security/exceptions.yml")["exceptions"]
    exception_ids = [r.get("id") for r in exception_rows if isinstance(r, dict)]
    require(len(exception_ids) == len(exception_rows) and len(set(exception_ids)) == len(exception_ids),
            "Duplicate or malformed exception IDs")
    warnings = []
    for row in exception_rows:
        require(not validate_record(row, today), "Invalid exception record")
        if iso_date(row["expires_on"]) <= today:
            warnings.append(row["id"] + ": expired exception; no automatic renewal or waiver")
    for policy in policies.values():
        nonempty(policy, ("name", "objective", "scope", "requirement", "enforcement", "behavior", "owner",
                          "evidence", "review_frequency", "exception_rules"))
        require(policy["owner"] in ROLES, "Unknown policy owner")
        require(policy["behavior"] in {"blocking", "informational", "mixed", "planned", "procedural"}, "Invalid behavior")
    for control in controls.values():
        nonempty(control, ("name", "description", "objective", "mechanism", "owner", "enforcement",
                           "validation", "review_requirements", "limitations", "iso_verification"))
        require(control["owner"] in ROLES, "Unknown control owner")
        require(control.get("implementation_status") in IMPLEMENTATION_STATES, "Invalid implementation status")
        references(control, "policy_ids", set(policies))
        references(control, "risk_ids", set(risks))
        require(isinstance(control.get("expected_evidence"), list) and bool(control["expected_evidence"]), "Missing evidence definitions")
        require(all(isinstance(e, str) and e for e in control["expected_evidence"]), "Invalid evidence definitions")
        source = control.get("source")
        require(source is None or (isinstance(source, dict) and source.get("job") in {
            "application", "secrets", "static", "container", "gate", "notifications", "release"}
            and isinstance(source.get("selectors"), list) and bool(source["selectors"])
            and all(isinstance(v, str) for v in source["selectors"])), "Invalid evidence source")
        if source and source.get("view") is not None:
            require(control["id"] == "CTL-003" and source["view"] == "unfixed-visibility"
                    and source["job"] == "container" and source["selectors"] == ["trivy"], "Invalid observation view")
    for risk in risks.values():
        nonempty(risk, ("asset", "description", "threat_scenario", "business_impact", "score_justification", "owner"))
        require(risk["owner"] in ROLES, "Missing or invalid risk ownership")
        for phase in ("inherent", "residual"):
            for axis in ("likelihood", "impact"):
                value = risk.get(phase + "_" + axis)
                require(type(value) is int and 1 <= value <= 5, "Risk scale outside 1..5")
            score = risk.get(phase + "_score")
            require(type(score) is int and score == risk[phase + "_likelihood"] * risk[phase + "_impact"], "Invalid risk score")
        require(risk.get("treatment") in {"mitigate", "avoid", "transfer-or-share", "accept"}, "Invalid treatment")
        require(risk.get("treatment_status") in {"open", "in-progress", "review-required", "proposed"}, "Invalid treatment status")
        references(risk, "policy_ids", set(policies))
        references(risk, "existing_controls", set(controls), empty=True)
        require(all(controls[c]["implementation_status"] in {"implemented", "partial"} for c in risk["existing_controls"]),
                "Planned controls cannot reduce existing risk")
        references(risk, "exception_ids", set(exception_ids), empty=True)
        require(isinstance(risk.get("evidence"), list) and bool(risk["evidence"]), "Missing risk evidence")
        if iso_date(risk.get("review_on")) <= today:
            warnings.append(risk["id"] + ": risk review due")
    for row in [*policies.values(), *controls.values(), *risks.values()]:
        require(isinstance(row.get("iso"), list) and bool(row["iso"]) and all(isinstance(v, str) and v for v in row["iso"]), "Missing ISO mapping")
        require(isinstance(row.get("dora"), list) and bool(row["dora"]) and all(isinstance(v, str) and v for v in row["dora"]), "Missing DORA mapping")
    return {"schema_version": 1, "status": "PASS", "evaluated_on": today.isoformat(),
            "counts": {"policies": len(policies), "controls": len(controls), "risks": len(risks)}, "warnings": warnings}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=Path("reports/governance/validation.json"))
    args = parser.parse_args()
    try:
        report = validate(args.root)
    except Exception as error:
        # Do not copy arbitrary YAML content into a public report.
        report = {"schema_version": 1, "status": "ERROR", "error": str(error) if isinstance(error, ReportError)
                  else "Governance configuration validation failed"}
    write_json(args.output, report)
    print(json.dumps(report))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
