"""Evidence-derived technical alignment report; never authorizes a release."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re

from scripts.evidence import context, verify_checksums, write_json, checksum_files
from scripts.reporting import collect_presentation, table, cell
from scripts.security_policy import load_json, require
from scripts.validate_governance import EXECUTION_STATES, ROOT, load_yaml, validate

ARTIFACTS = {"notifications": "security-notifications", "release": "release-verification"}
JOB_IDS = {"application": "application-tests", "secrets": "secret-scanning", "static": "static-analysis",
           "container": "container-security", "gate": "security-gate", "notifications": "security-notification", "release": "publish-sign"}
METRICS = {"total", "passed", "failed", "errors", "skipped", "secret_count", "finding_count", "component_count",
           "counts", "fixable_critical", "unfixed_critical", "uid", "binding", "process_exit_code"}
PRIORITY = ("ERROR", "FAIL", "MISSING_EVIDENCE", "NOT_RUN", "SKIPPED", "INFORMATIONAL", "PASS")


def aggregate(states: list[str]) -> str:
    require(bool(states) and set(states) <= EXECUTION_STATES, "Invalid execution state")
    return next(state for state in PRIORITY if state in states)


def safe_metrics(row: dict) -> dict:
    result = {}
    for key in METRICS:
        value = row.get(key)
        if type(value) is int and value >= 0:
            result[key] = value
        elif key == "counts" and isinstance(value, dict):
            result[key] = {k: v for k, v in value.items() if k in {
                "CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"} and type(v) is int and v >= 0}
        elif key == "binding" and value == "127.0.0.1:8001":
            result[key] = value
    return result


def evidence_folder(inputs: Path, job: str, attempt: str) -> Path:
    require(bool(re.fullmatch(r"[1-9][0-9]*", attempt)), "Invalid run attempt")
    return inputs / (ARTIFACTS.get(job, "evidence-" + job) + "-" + attempt)


def inspect_source(root: Path, inputs: Path, job: str, current: dict, outcomes: dict) -> dict:
    folder = evidence_folder(inputs, job, current["run_attempt"])
    if not folder.exists():
        outcome = outcomes.get(JOB_IDS[job], {}).get("result")
        state = "SKIPPED" if outcome == "skipped" else "MISSING_EVIDENCE"
        return {"state": state, "reason": "Job skipped" if state == "SKIPPED" else "Expected artifact unavailable"}
    try:
        # Revalidate bytes and producer identity before interpreting any result.
        verify_checksums(folder)
        data = load_json(folder / "status.json")
        require(data.get("schema_version") == 1 and data.get("job") == job
                and isinstance(data.get("controls"), dict)
                and data.get("decision") in {"PASS", "FAIL"}, "Invalid producer schema")
        require(data.get("tools") == load_json(root / "security/tools.json"), "Tool manifest mismatch")
        if data.get("context") != current:
            return {"state": "NOT_RUN", "reason": "Historical or foreign context; not current execution evidence",
                    "historical_context": {key: data.get("context", {}).get(key) for key in current}}
        model = collect_presentation(data, folder, inputs=inputs)
        if job == "release":
            publication = load_json(folder / "publication.json")
            from scripts.image_delivery import IDENTITY, ISSUER, REGISTRY
            require(publication.get("state") in {"SIGNED_AND_VERIFIED", "PUSHED_NOT_YET_VERIFIED"}
                    and publication.get("identity") == IDENTITY and publication.get("issuer") == ISSUER
                    and bool(re.fullmatch(r"sha256:[0-9a-f]{64}", publication.get("image_id", "")))
                    and bool(re.fullmatch(re.escape(REGISTRY) + r"@sha256:[0-9a-f]{64}", publication.get("digest_reference", ""))),
                    "Publication identity or digest mismatch")
            if data["controls"].get("publish-sign-verify", {}).get("status") == "PASS":
                require(publication["state"] == "SIGNED_AND_VERIFIED" and all(publication.get(k) == "PASS"
                        for k in ("publication_status", "signing_status", "verification_status")), "Incomplete release cannot pass")
            if publication.get("state") == "SIGNED_AND_VERIFIED":
                require(bool(load_json(folder / "cosign-verification.json")), "Missing signature verification evidence")
        return {"state": "AVAILABLE", "model": model, "data": data,
                "reference": folder.name + "/status.json", "source_sha256": hashlib.sha256((folder / "status.json").read_bytes()).hexdigest(),
                "timestamp": datetime.fromtimestamp((folder / "status.json").stat().st_mtime, timezone.utc).isoformat()}
    except Exception:
        return {"state": "ERROR", "reason": "Malformed, inconsistent or integrity-invalid evidence; inspect restricted source artifact"}


def generate(root: Path, inputs: Path, current: dict, *, outcomes: dict | None = None) -> dict:
    governance = validate(root)
    catalog = load_yaml(root / "security/controls.yml")
    sources = {job: inspect_source(root, inputs, job, current, outcomes or {}) for job in JOB_IDS}
    results = []
    for control in catalog["controls"]:
        result = {"control_id": control["id"], "name": control["name"], "iso": control["iso"], "dora": control["dora"],
                  "risk_ids": control["risk_ids"], "policy_ids": control["policy_ids"], "owner": control["owner"],
                  "implementation_status": control["implementation_status"], "execution_status": "NOT_RUN",
                  "context": current, "evidence_reference": None, "evidence_timestamp": None,
                  "timestamp_basis": "File modification observed at aggregation; not an authenticated producer timestamp",
                  "image_id": None, "registry_digest": None, "metrics": {}, "limitations": [control["limitations"]]}
        spec = control.get("source")
        if spec:
            source = sources[spec["job"]]
            if source["state"] != "AVAILABLE":
                result["execution_status"] = source["state"]
                result["limitations"].append(source["reason"])
                # Historical context is deliberately not promoted into current-run fields.
                if source.get("historical_context"):
                    result["historical_context"] = source["historical_context"]
            else:
                model = source["model"]
                selected = [row for row in model["controls"] if row["control_id"] in spec["selectors"]]
                states = ["ERROR" if row["execution_status"] == "ERROR" else row["policy_decision"] for row in selected]
                if len(selected) != len(spec["selectors"]):
                    states.append("MISSING_EVIDENCE")
                result["execution_status"] = aggregate(states)
                if spec.get("view") == "unfixed-visibility" and all(state in {"PASS", "FAIL", "INFORMATIONAL"} for state in states):
                    # A distinct visibility objective, not a waiver for CTL-002.
                    result["execution_status"] = "INFORMATIONAL"
                result.update(evidence_reference=source["reference"], evidence_timestamp=source["timestamp"],
                              source_sha256=source["source_sha256"], image_id=model.get("image_id"))
                result["source_job_result"] = (outcomes or {}).get(JOB_IDS[spec["job"]], {}).get("result", "not supplied")
                result["source_recorded_decision"] = source["data"]["decision"]
                if result["source_job_result"] in {"failure", "cancelled"}:
                    result["limitations"].append("Producer job failed or was cancelled; selected evidence results do not imply whole-job success")
                result["metrics"] = {row["control_id"]: safe_metrics(row) for row in selected}
                result["observed_controls"] = [{"control": row["control_id"], "execution_status": row["execution_status"],
                                                "policy_decision": row["policy_decision"]} for row in selected]
                # A build/context failure invalidates image-linked scanner interpretation.
                if spec["job"] == "container" and any(row["control_id"] == "build-evidence" for row in model["controls"]):
                    result["execution_status"] = "ERROR"
                if spec["job"] in {"notifications", "release"} and model["reporting_status"] == "ERROR":
                    result["execution_status"] = "ERROR"
                if spec["job"] == "container" and "trivy" in spec["selectors"]:
                    result["blocking_findings"] = [safe_finding(row) for row in model["blocking_findings"]]
                if spec["job"] == "container" and "exceptions" in spec["selectors"] and model.get("exceptions"):
                    result["metrics"]["lifecycle_counts"] = model["exceptions"]["lifecycle_counts"]
                if spec["job"] == "release":
                    result["registry_digest"] = model.get("release", {}).get("digest_reference")
                if spec["job"] == "gate":
                    result["execution_status"] = aggregate([r["policy_decision"] for r in model["controls"]])
                    if model["reporting_status"] == "ERROR":
                        result["execution_status"] = "ERROR"
        results.append(result)
    risks = load_yaml(root / "security/risk-register.yml")["risks"]
    return {"schema_version": 1, "report_type": "technical-alignment", "context": current,
            "generated_at": datetime.now(timezone.utc).isoformat(), "governance_validation": governance,
            "catalog_sha256": hashlib.sha256((root / "security/controls.yml").read_bytes()).hexdigest(),
            "risk_register_sha256": hashlib.sha256((root / "security/risk-register.yml").read_bytes()).hexdigest(),
            "controls": results, "execution_counts": dict(Counter(r["execution_status"] for r in results)),
            "evidence_completeness": {"referenced_controls": sum(bool(r["evidence_reference"]) for r in results),
                                      "total_controls": len(results)},
            "outstanding_risks": [{"risk_id": r["id"], "owner": r["owner"], "status": r["treatment_status"],
                                   "modeled_residual_score": r["residual_score"], "review_on": r["review_on"]} for r in risks],
            "limitations": ["Technical alignment only; no certification, regulatory compliance score or management approval.",
                            "Reporting never changes the security gate or publication eligibility.",
                            "Checksums verify transferred bytes, not independent authenticity or current database accuracy.",
                            "Missing deployment/runtime/IaC/archive integrations remain NOT_RUN."]}


def safe_finding(row: dict) -> dict:
    # Do not copy descriptions, URLs, snippets or secret metadata.
    result = {}
    for key in ("control_id", "vulnerability_id", "package", "installed_version", "fixed_version", "severity"):
        value = row.get(key)
        result[key] = value if isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9.+_:~@, /-]{1,240}", value)) else "withheld"
    return result


def render(report: dict) -> str:
    if report.get("error"):
        return "## SecureQuote — Technical alignment report\n\nGovernance/report generation: **ERROR**. Inspect validation evidence.\n"
    lines = ["## SecureQuote — Technical alignment report", "",
             "Educational technical alignment only; no ISO certification or DORA compliance percentage.", "",
             f"Commit: {cell(report['context']['commit'])}; run: {cell(report['context']['run_id'])}; attempt: {cell(report['context']['run_attempt'])}.", "",
             table(["Execution state", "Controls"], [[state, report["execution_counts"].get(state, 0)] for state in sorted(EXECUTION_STATES)]), "",
             table(["Control", "Implementation", "Execution", "Evidence"], [[r["control_id"] + " " + r["name"],
                 r["implementation_status"], r["execution_status"], r["evidence_reference"]] for r in report["controls"]]), "",
             f"Evidence references: {report['evidence_completeness']['referenced_controls']} of {report['evidence_completeness']['total_controls']} catalog controls. Missing is not zero findings.", "",
             "### Outstanding modeled risks", "", table(["Risk", "Role", "Treatment", "Residual score (educational)", "Review"], [
                 [r["risk_id"], r["owner"], r["status"], r["modeled_residual_score"], r["review_on"]] for r in report["outstanding_risks"]]), "",
             "Grype findings remain informational. Exceptions cannot override mandatory Trivy blocking rules.", "",
             "Full mappings, metrics, provenance and limitations: compliance-report.json. The mandatory gate decision is unchanged."]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--inputs", type=Path, default=Path("gate-input"))
    parser.add_argument("--output", type=Path, default=Path("reports/compliance"))
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--outcomes", default="{}", help="GitHub needs JSON; used only to identify genuinely skipped jobs")
    args = parser.parse_args()
    try:
        import json
        report = generate(args.root, args.inputs, context(), outcomes=json.loads(args.outcomes))
    except Exception:
        report = {"schema_version": 1, "error": "Governance or compliance report generation failed", "context": context()}
    write_json(args.output / "compliance-report.json", report)
    summary = render(report)
    (args.output / "compliance-summary.md").write_text(summary, encoding="utf-8")
    checksum_files(args.output)
    if args.summary:
        args.summary.write_text(summary, encoding="utf-8")
    # Failed controls remain report data; malformed governance fails this dedicated job.
    return 1 if report.get("error") else 0


if __name__ == "__main__":
    raise SystemExit(main())
