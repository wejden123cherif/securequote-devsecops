"""Revalidate downloaded evidence and actual upstream job results before release."""

import json
import os
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable

from scripts.evidence import Evidence, context, eligible_release, output, verify_checksums
from scripts.exception_manager import verify_exception_evidence
from scripts.security_policy import (
    ReportError, gitleaks_policy, grype_policy, load_json, require, sbom_policy,
    static_policy, trivy_policy,
)

JOBS = {
    "application-tests": "application", "secret-scanning": "secrets",
    "static-analysis": "static", "container-security": "container",
}


def evaluate_job(folder: Path, job: str) -> dict:
    verify_checksums(folder)
    data = load_json(folder / "status.json")
    require(data.get("job") == job and data.get("schema_version") == 1, "Evidence job/schema mismatch")
    expected = context()
    for key in ("commit", "run_id", "run_attempt"):
        require(data.get("context", {}).get(key) == expected[key], "Evidence belongs to another run/commit")
    require(data.get("tools") == load_json(Path("security/tools.json")), "Tool pin evidence mismatch")
    controls = data.get("controls")
    require(isinstance(controls, dict) and bool(controls), "Missing controls")
    evaluated = {}
    def check(name: str, function: Callable[[], dict]) -> None:
        try:
            evaluated[name] = function()
        except Exception as error:
            evaluated[name] = {"status": "ERROR", "error": str(error) if isinstance(error, ReportError) else type(error).__name__}

    if job == "application":
        row = controls["tests"]
        root = ET.parse(folder / "junit.xml").getroot()
        suites = list(root.iter("testsuite"))
        count = sum(int(s.get("tests", "0")) for s in suites)
        require(count > 0, "JUnit evidence has no tests")
        clean = row["pytest_exit"] == row["pip_check_exit"] == 0 and all(
            int(s.get("failures", "0")) == int(s.get("errors", "0")) == 0 for s in suites)
        status = "PASS" if clean else ("ERROR" if row["pytest_exit"] not in (0, 1) or row["pip_check_exit"] != 0 else "FAIL")
        evaluated["tests"] = {"status": status, "test_count": count}
    elif job == "secrets":
        for mode in ("git", "dir"):
            name = "gitleaks-" + mode
            check(name, lambda name=name: gitleaks_policy(load_json(folder / f"{name}.json"), controls[name]["exit_code"]))
    elif job == "static":
        for name in ("semgrep", "hadolint"):
            check(name, lambda name=name: static_policy(name, load_json(folder / f"{name}.json"), controls[name]["exit_code"]))
    else:
        built = load_json(folder / "build.json")
        image_id = built.get("image_id", "")
        require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)), "Invalid local image ID")
        require(built.get("context") == data["context"], "Build context mismatch")
        require(built.get("tag") == "securequote:sha-" + expected["commit"], "Commit tag mismatch")
        if eligible_release():
            preflight = load_json(folder / "export-source-check.json")
            require(preflight.get("context") == expected and preflight.get("status") == "PASS"
                    and preflight.get("exit_code") == 0 and preflight.get("secret_count") == 0,
                    "Missing or unsuccessful pre-export source-secret check")
        require(controls["build"]["image_id"] == image_id, "Build image association mismatch")
        if controls["runtime"]["status"] == "PASS":
            require(controls["runtime"]["image_id"] == image_id, "Runtime image association mismatch")
            require(controls["runtime"]["uid"] == 10001 and controls["runtime"]["binding"] == "127.0.0.1:8001", "Runtime evidence mismatch")
        if controls["sbom"]["status"] == "PASS":
            require(controls["sbom"]["image_id"] == image_id, "SBOM image association mismatch")
        evaluated["build"] = controls["build"]
        evaluated["runtime"] = controls["runtime"]
        check("trivy", lambda: trivy_policy(load_json(folder / "trivy.json"), controls["trivy"]["exit_code"], image_id))
        check("sbom", lambda: sbom_policy(load_json(folder / "sbom.cdx.json"), controls["sbom"]["exit_code"]))
        check("grype", lambda: grype_policy(load_json(folder / "grype.json"), controls["grype"]["exit_code"]))
        check("exceptions", lambda: verify_exception_evidence(folder, data))
        output("image-id", image_id)
    require(set(evaluated) == set(controls), "Unexpected/missing controls")
    statuses = {row["status"] for row in evaluated.values()}
    require(statuses <= {"PASS", "INFORMATIONAL", "FAIL", "ERROR", "SKIPPED"}, "Unknown control status")
    decision = "ERROR" if statuses & {"ERROR", "SKIPPED"} else ("FAIL" if "FAIL" in statuses else "PASS")
    return {"status": decision, "evaluated": evaluated}


def main() -> int:
    evidence = Evidence("gate")
    needs = json.loads(os.environ.get("NEEDS_JSON", "{}"))
    root = Path("gate-input")
    for job_id, report_job in JOBS.items():
        def check(job_id: str = job_id, report_job: str = report_job) -> dict:
            folder = root / f"evidence-{report_job}-{context()['run_attempt']}"
            result = evaluate_job(folder, report_job)
            actual = needs.get(job_id, {}).get("result")
            result["job_result"] = actual
            if actual != "success" and result["status"] == "PASS":
                result.update(status="ERROR", error="Mandatory job did not succeed despite clean reports")
            return result
        evidence.control(job_id, check)
    return evidence.finish()


if __name__ == "__main__":
    sys.exit(main())
