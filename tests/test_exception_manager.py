"""Synthetic findings exercise governance; test IDs are not real advisories."""

from copy import deepcopy
from datetime import date
from pathlib import Path
import sys

import pytest
import yaml

from scripts import ci_checks, evidence, exception_manager as manager
from scripts.evidence import write_json
from scripts.security_policy import ReportError, load_json, trivy_policy, grype_policy
from tests.test_security_policy import IMAGE, finding, report

TODAY = date(2026, 12, 28)


def approved_record(scanner: str = "grype") -> dict:
    return {
        "id": "SQ-TEST-001", "vulnerability_id": "CVE-TEST", "package": "example",
        "installed_version": "1.0", "scanner": scanner, "severity": "CRITICAL",
        "owner": "test-owner", "approval_status": "approved", "justification": "Synthetic risk review",
        "compensating_controls": ["Synthetic control"], "remediation_plan": "Upgrade after review",
        "created_on": "2026-12-26", "expires_on": "2027-01-10", "approved_by": "test-reviewer",
        "approved_on": "2026-12-27", "approval_reference": "https://example.invalid/reviews/1",
    }


@pytest.fixture
def inputs(tmp_path: Path) -> tuple[Path, Path, dict]:
    folder = tmp_path / "reports"
    register = tmp_path / "exceptions.yml"
    write_json(folder / "trivy.json", report([finding("CRITICAL")]))
    write_json(folder / "grype.json", {
        "descriptor": {"name": "grype"}, "source": {"type": "image"},
        "matches": [{"artifact": {"name": "example", "version": "1.0"}, "vulnerability": {
            "id": "CVE-TEST", "severity": "Critical", "fix": {"state": "not-fixed", "versions": []}}}],
    })
    metadata = {"context": {"commit": "c" * 40, "run_id": "synthetic", "run_attempt": "1"},
                "controls": {"build": {"image_id": IMAGE}}, "process_exit_codes": {"trivy": 0, "grype": 0}}
    return folder, register, metadata


def assess(inputs: tuple, records: list) -> dict:
    folder, register, metadata = inputs
    register.write_text(yaml.safe_dump({"schema_version": 1, "exceptions": records}), encoding="utf-8")
    return manager.evaluate_exceptions(folder, metadata, register=register, today=TODAY)


def test_approved_exact_match_is_active_without_suppression(inputs: tuple) -> None:
    folder, _, _ = inputs
    original = (folder / "grype.json").read_bytes()
    result = assess(inputs, [approved_record()])
    assert result["status"] == "INFORMATIONAL"
    assert result["exceptions"][0]["state"] == "active"
    assert result["exceptions"][0]["match_count"] == 1
    assert result["findings_suppressed"] == 0 and result["policy_effect"] == "none"
    assert len(result["findings"]) == 2
    assert (folder / "grype.json").read_bytes() == original


@pytest.mark.parametrize("field", [*manager.TEXT_FIELDS, "compensating_controls"])
def test_required_fields(inputs: tuple, field: str) -> None:
    record = approved_record()
    del record[field]
    result = assess(inputs, [record])
    assert result["status"] == "ERROR"
    assert result["exceptions"][0]["state"] == "invalid"


def test_all_duplicate_ids_are_invalid(inputs: tuple) -> None:
    result = assess(inputs, [approved_record(), approved_record()])
    assert result["lifecycle_counts"]["invalid"] == 2
    assert all("Duplicate exception ID" in row["errors"] for row in result["exceptions"])


@pytest.mark.parametrize("record", [None, [], "not-a-record", {"id": "broken", "unknown": True}])
def test_invalid_records_still_produce_evidence(inputs: tuple, record: object) -> None:
    result = assess(inputs, [record])
    assert result["status"] == "ERROR"
    assert result["exceptions"][0]["state"] == "invalid"


def test_empty_register_is_valid_and_keeps_all_findings(inputs: tuple) -> None:
    result = assess(inputs, [])
    assert result["status"] == "PASS"
    assert len(result["findings"]) == 2
    assert result["findings_suppressed"] == 0


@pytest.mark.parametrize(("field", "value"), [
    ("created_on", "2026-12-29"), ("created_on", "2026-02-30"),
    ("expires_on", "2026-12-25"), ("expires_on", "2026-12-26"),
    ("expires_on", "2027-1-10"), ("expires_on", date(2027, 1, 10)),
    ("approval_status", "automatically-approved"), ("approved_on", "2026-12-25"),
    ("approved_on", "2026-12-29"), ("approved_by", "UNASSIGNED"),
    ("approval_reference", ""), ("owner", "UNASSIGNED"), ("owner", None),
    ("installed_version", "*"), ("installed_version", ">=1.0"), ("package", "exam*"),
    ("scanner", "all"), ("severity", "critical"), ("compensating_controls", []),
])
def test_invalid_scope_approval_and_dates(inputs: tuple, field: str, value: object) -> None:
    record = approved_record()
    record[field] = value
    assert assess(inputs, [record])["exceptions"][0]["state"] == "invalid"


@pytest.mark.parametrize("expires", ["2026-12-27", "2026-12-28"])
def test_expiration_including_today(inputs: tuple, expires: str) -> None:
    record = approved_record()
    record["expires_on"] = expires
    result = assess(inputs, [record])
    assert result["exceptions"][0]["state"] == "expired"
    assert result["lifecycle_counts"]["active"] == 0


@pytest.mark.parametrize(("field", "value"), [
    ("installed_version", "1.0-2"), ("package", "other"),
    ("vulnerability_id", "CVE-OTHER"), ("severity", "HIGH"),
])
def test_exact_scope_mismatch_is_unmatched(inputs: tuple, field: str, value: str) -> None:
    record = approved_record()
    record[field] = value
    result = assess(inputs, [record])
    assert result["exceptions"][0]["state"] == "unmatched"
    assert result["exceptions"][0]["match_count"] == 0


def test_grype_exception_cannot_match_trivy_only_finding(inputs: tuple) -> None:
    folder, _, _ = inputs
    data = load_json(folder / "grype.json")
    data["matches"] = []
    write_json(folder / "grype.json", data)
    assert assess(inputs, [approved_record()])["exceptions"][0]["state"] == "unmatched"


@pytest.mark.parametrize("approval", ["pending", "rejected"])
def test_approval_is_not_automatically_granted(inputs: tuple, approval: str) -> None:
    record = approved_record()
    record["approval_status"] = approval
    for field in manager.APPROVAL_FIELDS:
        del record[field]
    record["owner"] = "UNASSIGNED"
    result = assess(inputs, [record])
    assert result["exceptions"][0]["state"] == approval
    assert result["exceptions"][0]["record"]["approval_status"] == approval


def test_pending_invalid_approval_date_is_rejected(inputs: tuple) -> None:
    record = approved_record()
    record["approval_status"] = "pending"
    record["approved_on"] = "2026-02-30"
    assert assess(inputs, [record])["exceptions"][0]["state"] == "invalid"


@pytest.mark.parametrize("scanner", ["trivy", "grype"])
def test_new_fix_requires_review_and_does_not_change_scanner_policy(inputs: tuple, scanner: str) -> None:
    folder, _, _ = inputs
    record = approved_record(scanner)
    assert assess(inputs, [record])["exceptions"][0]["state"] == "active"
    path = folder / f"{scanner}.json"
    data = load_json(path)
    if scanner == "trivy":
        data["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = "2.0"
        assert trivy_policy(data, 0, IMAGE)["status"] == "FAIL"
    else:
        data["matches"][0]["vulnerability"]["fix"] = {"state": "fixed", "versions": ["2.0"]}
        assert grype_policy(data, 0)["status"] == "INFORMATIONAL"
    write_json(path, data)
    result = assess(inputs, [record])
    assert result["exceptions"][0]["state"] == "remediation-review-required"
    assert result["exceptions"][0]["remediation_review_required"]
    assert result["findings_suppressed"] == 0


def test_unknown_fix_information_is_not_invented(inputs: tuple) -> None:
    folder, _, _ = inputs
    data = load_json(folder / "grype.json")
    del data["matches"][0]["vulnerability"]["fix"]
    write_json(folder / "grype.json", data)
    result = assess(inputs, [approved_record()])
    grype = next(f for f in result["findings"] if f["scanner"] == "grype")
    assert grype["fix_state"] == "unknown" and grype["fixed_versions"] == []


def test_pending_fix_is_flagged_without_granting_approval(inputs: tuple) -> None:
    folder, _, _ = inputs
    data = load_json(folder / "grype.json")
    data["matches"][0]["vulnerability"]["fix"] = {"state": "fixed", "versions": ["2.0"]}
    write_json(folder / "grype.json", data)
    record = approved_record()
    record["approval_status"] = "pending"
    result = assess(inputs, [record])
    assert result["exceptions"][0]["state"] == "pending"
    assert result["exceptions"][0]["remediation_review_required"]


@pytest.mark.parametrize("problem", ["missing", "malformed", "execution", "missing_version", "bad_fix"])
def test_scan_errors_are_not_unmatched_or_clean(inputs: tuple, problem: str) -> None:
    folder, _, metadata = inputs
    if problem == "missing":
        (folder / "grype.json").unlink()
    elif problem == "malformed":
        (folder / "grype.json").write_text("{", encoding="utf-8")
    elif problem == "execution":
        metadata["process_exit_codes"]["grype"] = 124
    else:
        data = load_json(folder / "grype.json")
        if problem == "missing_version":
            del data["matches"][0]["artifact"]["version"]
        else:
            data["matches"][0]["vulnerability"]["fix"]["versions"] = "2.0"
        write_json(folder / "grype.json", data)
    result = assess(inputs, [approved_record()])
    assert result["status"] == "ERROR"
    assert result["inputs"]["grype"]["finding_count"] is None
    assert result["exceptions"][0]["state"] == "evaluation-error"


@pytest.mark.parametrize("payload", [
    "schema_version: 1\nschema_version: 1\nexceptions: []\n",
    "schema_version: 1\nexceptions: &a [*a]\n",
    "!!python/object/apply:os.system ['unused']",
    "schema_version: 1\nexceptions: []\n---\nexceptions: []\n",
    "schema_version: true\nexceptions: []\n",
    "schema_version: 1\nexceptions: {}\n",
])
def test_unsafe_or_ambiguous_yaml_is_rejected(tmp_path: Path, payload: str) -> None:
    path = tmp_path / "exceptions.yml"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(ReportError):
        manager.load_register(path)


def test_invalid_register_still_produces_json_and_safe_summary(inputs: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    folder, register, metadata = inputs
    register.write_text("schema_version: 1\nexceptions: broken", encoding="utf-8")
    summary = folder / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    result = manager.collect_exception_evidence(folder, metadata, register=register, today=TODAY)
    assert result["status"] == "ERROR"
    assert load_json(folder / "exceptions.json")["errors"]
    assert not summary.exists()  # Collection cannot write an ambient CI summary.
    assert "Evaluation errors" in manager.exception_summary(load_json(folder / "exceptions.json"))


def test_summary_escapes_user_text(inputs: tuple) -> None:
    record = approved_record()
    record["owner"] = "<script> | owner\nnext"
    text = manager.exception_summary(assess(inputs, [record]))
    assert "<script>" not in text
    assert "&lt;script&gt;" in text and "&#124;" in text


def test_container_failure_still_preserves_exception_evidence(
    inputs: tuple, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, register, metadata = inputs
    assess(inputs, [approved_record()])
    root = folder.parent
    monkeypatch.setattr(evidence, "ROOT", root)
    monkeypatch.setattr(manager, "REGISTER", register)
    monkeypatch.setenv("GITHUB_SHA", "c" * 40)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    write_json(root / "security/tools.json", load_json(Path("security/tools.json")))
    def failed_controls(job: evidence.Evidence) -> None:
        for name in ("trivy.json", "grype.json"):
            (job.folder / name).write_bytes((folder / name).read_bytes())
        job.data["controls"] = deepcopy(metadata["controls"])
        job.data["controls"]["runtime"] = {"status": "ERROR"}
        job.data["controls"]["build"]["status"] = "PASS"
        job.data["process_exit_codes"] = metadata["process_exit_codes"]
    monkeypatch.setattr(ci_checks, "container", failed_controls)
    monkeypatch.setattr(sys, "argv", ["ci_checks", "container"])
    assert ci_checks.main() == 1
    output = root / "reports/container"
    assert load_json(output / "exceptions.json")["exceptions"][0]["state"] == "active"
    assert "exceptions.json" in load_json(output / "checksums.json")
    assert load_json(output / "status.json")["decision"] == "FAIL"
