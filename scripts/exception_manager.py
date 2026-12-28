"""Annotate existing vulnerability evidence with time-bounded risk records.

No scanner execution, finding suppression, approval mutation, or policy waiver.
"""

import argparse
from collections import Counter
from datetime import date, datetime, timezone
import hashlib
import html
import os
from pathlib import Path
import re
from typing import Any

from scripts.evidence import ROOT, write_json
from scripts.security_policy import ReportError, grype_policy, load_json, require, trivy_policy

REGISTER = ROOT / "security/exceptions.yml"
STATES = ("active", "pending", "expired", "invalid", "unmatched",
          "remediation-review-required", "rejected", "evaluation-error")
TEXT_FIELDS = ("id", "vulnerability_id", "package", "installed_version", "scanner",
               "severity", "owner", "approval_status", "justification", "remediation_plan",
               "created_on", "expires_on")
APPROVAL_FIELDS = ("approved_by", "approved_on", "approval_reference")


def utc_today() -> date:
    return datetime.now(timezone.utc).date()


def load_register(path: Path) -> dict[str, Any]:
    """Safe YAML with duplicate keys, aliases, custom tags and extra documents rejected."""
    import yaml

    class RegisterLoader(yaml.SafeLoader):
        def compose_node(self, parent: Any, index: Any) -> Any:
            if self.check_event(yaml.AliasEvent):
                raise ReportError("YAML aliases are not allowed")
            return super().compose_node(parent, index)

        def construct_mapping(self, node: Any, deep: bool = False) -> dict:
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                require(isinstance(key, str), "Register keys must be strings")
                require(key not in result, "Duplicate YAML key")
                result[key] = self.construct_object(value_node, deep=deep)
            return result

    try:
        payload = path.read_bytes()
        require(len(payload) <= 1_000_000, "Exception register is too large")
        document = yaml.load(payload.decode("utf-8"), Loader=RegisterLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        raise ReportError("Missing or malformed exception YAML") from error
    require(isinstance(document, dict) and set(document) == {"schema_version", "exceptions"},
            "Invalid register document fields")
    require(type(document["schema_version"]) is int and document["schema_version"] == 1,
            "Unsupported exception schema version")
    require(isinstance(document["exceptions"], list) and len(document["exceptions"]) <= 1000,
            "Exceptions must be a list with at most 1000 records")
    return document


def iso_date(value: Any) -> date:
    require(isinstance(value, str) and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)),
            "Dates must be quoted YYYY-MM-DD strings")
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise ReportError("Invalid calendar date") from error


def validate_record(record: Any, today: date) -> list[str]:
    if not isinstance(record, dict):
        return ["Record must be a mapping"]
    errors = []
    for field in TEXT_FIELDS:
        value = record.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > 4096:
            errors.append(f"Missing or invalid field: {field}")
    if set(record) - set(TEXT_FIELDS) - set(APPROVAL_FIELDS) - {"compensating_controls"}:
        errors.append("Unknown record field")
    controls = record.get("compensating_controls")
    if not isinstance(controls, list) or not controls or not all(
            isinstance(item, str) and item.strip() and len(item) <= 4096 for item in controls):
        errors.append("Missing or invalid compensating_controls")
    patterns = {
        "id": r"[A-Za-z0-9][A-Za-z0-9_-]*",
        "vulnerability_id": r"[A-Za-z0-9][A-Za-z0-9._:+/-]*",
        "package": r"[A-Za-z0-9@][A-Za-z0-9.+_:@/-]*",
        "installed_version": r"[A-Za-z0-9][A-Za-z0-9.+_:~\-]*",
    }
    for field, pattern in patterns.items():
        if isinstance(record.get(field), str) and not re.fullmatch(pattern, record[field]):
            errors.append(f"Invalid exact scope: {field}")
    if record.get("scanner") not in ("trivy", "grype"):
        errors.append("scanner must be trivy or grype")
    if record.get("severity") not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"):
        errors.append("Invalid severity")
    if record.get("approval_status") not in ("pending", "approved", "rejected"):
        errors.append("Invalid approval_status")
    for field in APPROVAL_FIELDS:
        if field in record and record[field] is not None and (
                not isinstance(record[field], str) or not record[field].strip() or len(record[field]) > 4096):
            errors.append(f"Invalid approval metadata: {field}")
    try:
        created, expires = iso_date(record.get("created_on")), iso_date(record.get("expires_on"))
        require(created <= today, "Creation date is in the future")
        require(expires > created, "Expiration must be after creation")
        if record.get("approved_on") is not None:
            require(created <= iso_date(record["approved_on"]) <= today, "Invalid approval date")
        if record.get("approval_status") == "approved":
            for field in APPROVAL_FIELDS:
                require(isinstance(record.get(field), str) and bool(record[field].strip()),
                        f"Approved records require {field}")
            require(isinstance(record.get("owner"), str) and record["owner"].strip().upper() not in ("UNASSIGNED", "TBD", "TODO"),
                    "Approved records require an assigned owner")
            require(record["approved_by"].strip().upper() not in ("UNASSIGNED", "TBD", "TODO"),
                    "Approved records require an identified approver")
    except ReportError as error:
        errors.append(str(error))
    return errors


def normalized_findings(scanner: str, report: dict, code: int, image_id: str) -> list[dict]:
    """Validate scanner success before examining exact package/version scopes."""
    if scanner == "trivy":
        require(isinstance(image_id, str) and bool(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)),
                "Missing expected image ID")
        trivy_policy(report, code, image_id)  # Its FAIL decision remains mandatory elsewhere.
        rows = [(row, f"Results[{i}].Vulnerabilities[{j}]")
                for i, target in enumerate(report["Results"])
                for j, row in enumerate(target.get("Vulnerabilities", []))]
    else:
        grype_policy(report, code)
        rows = [(row, f"matches[{i}]") for i, row in enumerate(report["matches"])]
    findings = []
    for row, location in rows:
        if scanner == "trivy":
            identifier, package, version = row["VulnerabilityID"], row["PkgName"], row.get("InstalledVersion")
            fixed = row.get("FixedVersion", "").strip()
            versions = [value.strip() for value in fixed.split(",") if value.strip()]
            state = "fixed" if versions else "not-reported"
            severity = row["Severity"]
        else:
            vulnerability, artifact = row["vulnerability"], row["artifact"]
            identifier, package, version = vulnerability["id"], artifact["name"], artifact.get("version")
            fix = vulnerability.get("fix", {})
            require(isinstance(fix, dict), "Invalid Grype fix object")
            versions, state = fix.get("versions", []), fix.get("state", "unknown")
            require(isinstance(versions, list) and all(isinstance(v, str) and v.strip() for v in versions),
                    "Invalid Grype fixed versions")
            require(state in ("fixed", "not-fixed", "wont-fix", "unknown"), "Invalid Grype fix state")
            severity = vulnerability["severity"].upper()
        require(all(isinstance(value, str) and value.strip() for value in (identifier, package, version)),
                "Finding lacks vulnerability, package or installed version")
        findings.append({"scanner": scanner, "vulnerability_id": identifier, "package": package,
                         "installed_version": version, "severity": severity, "fixed_versions": versions,
                         "fix_state": state, "fix_available": bool(versions) or state == "fixed",
                         "location": location, "exception_ids": []})
    return findings


def evaluate_exceptions(folder: Path, metadata: dict, *, register: Path | None = None,
                        today: date | None = None) -> dict:
    today = today or utc_today()
    register = register if register is not None else REGISTER
    image_id = metadata.get("controls", {}).get("build", {}).get("image_id")
    result = {"schema_version": 1, "evaluated_on": today.isoformat(), "context": metadata.get("context"),
              "image_id": image_id, "policy_effect": "none", "findings_suppressed": 0,
              "register_sha256": None, "inputs": {}, "exceptions": [], "findings": [], "errors": []}
    records = []
    try:
        result["register_sha256"] = hashlib.sha256(register.read_bytes()).hexdigest()
        records = load_register(register)["exceptions"]
    except Exception as error:
        result["errors"].append(str(error) if isinstance(error, ReportError) else type(error).__name__)
    for scanner in ("trivy", "grype"):
        entry = {"status": "ERROR", "sha256": None, "finding_count": None}
        try:
            path = folder / f"{scanner}.json"
            entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            code = metadata.get("process_exit_codes", {}).get(scanner)
            # Older saved evidence may hold successful exit codes in its controls.
            if code is None:
                code = metadata.get("controls", {}).get(scanner, {}).get("exit_code")
            entry["exit_code"] = code
            findings = normalized_findings(scanner, load_json(path), code, image_id)
            result["findings"].extend(findings)
            entry.update(status="PASS", finding_count=len(findings))
        except Exception as error:
            entry["error"] = str(error) if isinstance(error, ReportError) else type(error).__name__
        result["inputs"][scanner] = entry
    ids = Counter(row.get("id") for row in records if isinstance(row, dict) and isinstance(row.get("id"), str))
    for index, record in enumerate(records):
        errors = validate_record(record, today)
        identifier = record.get("id") if isinstance(record, dict) else None
        if isinstance(identifier, str) and ids[identifier] > 1:
            errors.append("Duplicate exception ID")
        row = {"index": index, "id": identifier if isinstance(identifier, str) else None,
               "state": "invalid", "errors": errors, "match_count": 0, "finding_indexes": [],
               "remediation_review_required": False}
        if errors:
            result["exceptions"].append(row)
            continue
        row["record"] = record
        matches = [i for i, finding in enumerate(result["findings"]) if all(
            finding[key] == record[key] for key in ("scanner", "vulnerability_id", "package", "installed_version", "severity"))]
        row.update(match_count=len(matches), finding_indexes=matches,
                   remediation_review_required=any(result["findings"][i]["fix_available"] for i in matches))
        for i in matches:
            result["findings"][i]["exception_ids"].append(record["id"])
        if today >= iso_date(record["expires_on"]):
            row["state"] = "expired"
        elif result["inputs"][record["scanner"]]["status"] != "PASS":
            row["state"] = "evaluation-error"
        elif not matches:
            row["state"] = "unmatched"
        elif record["approval_status"] == "pending":
            row["state"] = "pending"
        elif record["approval_status"] == "rejected":
            row["state"] = "rejected"
        elif row["remediation_review_required"]:
            row["state"] = "remediation-review-required"
        else:
            row["state"] = "active"
        result["exceptions"].append(row)
    result["lifecycle_counts"] = {state: sum(row["state"] == state for row in result["exceptions"]) for state in STATES}
    failed = result["errors"] or any(item["status"] == "ERROR" for item in result["inputs"].values()) or result["lifecycle_counts"]["invalid"]
    result["status"] = "ERROR" if failed else ("INFORMATIONAL" if records else "PASS")
    return result


def control_result(report: dict) -> dict:
    return {"status": report["status"], "report": "exceptions.json", "lifecycle_counts": report["lifecycle_counts"],
            "policy_effect": "none", "findings_suppressed": 0}


def exception_summary(report: dict) -> str:
    def cell(value: Any) -> str:
        return html.escape(str(value)).replace("|", "&#124;").replace("\n", " ").replace("\r", " ")
    lines = ["### Vulnerability exception assessment", "",
             f"Status: **{report['status']}**; UTC date: `{report['evaluated_on']}`; image: `{report['image_id']}`", "",
             "Exceptions annotate evidence only. Trivy blocking is unchanged; Grype findings remain informational.", "",
             "| Exception | Scope | Owner | Approval | Expires (UTC) | Matches | State | Fix review |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for row in report["exceptions"]:
        record = row.get("record", {})
        scope = " / ".join(str(record.get(key, "?")) for key in ("scanner", "vulnerability_id", "package", "installed_version"))
        values = [row["id"], scope, record.get("owner", "?"), record.get("approval_status", "?"),
                  record.get("expires_on", "?"), row["match_count"], row["state"], row["remediation_review_required"]]
        lines.append("| " + " | ".join(cell(value) for value in values) + " |")
    if not report["exceptions"]:
        lines.append("\nNo exception records evaluated.\n")
    for row in report["exceptions"]:
        if row["errors"]:
            lines.append("\nRecord validation (" + cell(row["id"]) + "): " + cell("; ".join(row["errors"])) + "\n")
    for scanner, entry in report["inputs"].items():
        lines.append(f"\n{scanner}: **{entry['status']}**, findings: {entry['finding_count']}; " + cell(entry.get("error", "")))
    for error in report["errors"]:
        lines.append("\nEvaluation error: " + cell(error))
    lines.extend(["", "Full scopes, justifications, controls, input hashes and matches: `exceptions.json`.", ""])
    return "\n".join(lines)


def collect_exception_evidence(folder: Path, metadata: dict, *, register: Path | None = None,
                               today: date | None = None) -> dict:
    report = evaluate_exceptions(folder, metadata, register=register, today=today)
    write_json(folder / "exceptions.json", report)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(exception_summary(report))
    return control_result(report)


def verify_exception_evidence(folder: Path, metadata: dict) -> dict:
    report = load_json(folder / "exceptions.json")
    expected = evaluate_exceptions(folder, metadata)
    require(report == expected, "Exception evidence differs from current register, reports or UTC assessment")
    return control_result(expected)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, default=Path("reports/container"))
    parser.add_argument("--register", type=Path, default=REGISTER)
    parser.add_argument("--today", type=iso_date, help="UTC assessment date for historical replay, YYYY-MM-DD")
    args = parser.parse_args()
    metadata = load_json(args.reports / "status.json")
    result = collect_exception_evidence(args.reports, metadata, register=args.register, today=args.today)
    print(f"Exception assessment: {result['status']}; {result['lifecycle_counts']}")
    return 1 if result["status"] == "ERROR" else 0


if __name__ == "__main__":
    raise SystemExit(main())
