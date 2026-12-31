"""Catalog consistency and evidence-derived reporting; no scans, APIs or publication."""

from copy import deepcopy
from datetime import date
import json
from pathlib import Path
import shutil

import pytest
import yaml

from scripts import compliance_report as compliance
from scripts.evidence import checksum_files, context, write_json
from scripts.governance_docs import synchronize
from scripts.security_policy import ReportError, load_json
from scripts.validate_governance import ROOT, EXECUTION_STATES, load_yaml, validate
from tests.test_security_gate import valid_container_evidence, refresh_exception_evidence
from tests.test_security_policy import finding, report


@pytest.fixture
def governance_root(tmp_path: Path) -> Path:
    root = tmp_path / "catalog"
    (root / "security").mkdir(parents=True)
    for name in ("controls.yml", "risk-register.yml", "exceptions.yml", "tools.json"):
        shutil.copyfile(ROOT / "security" / name, root / "security" / name)
    return root


def edit(root: Path, name: str, mutate) -> None:
    path = root / "security" / name
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    mutate(data)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def test_valid_catalog(governance_root: Path) -> None:
    result = validate(governance_root, today=date(2026, 12, 29))
    assert result["counts"] == {"policies": 18, "controls": 22, "risks": 16}
    assert result["warnings"] == []


@pytest.mark.parametrize(("name", "mutate"), [
    ("controls.yml", lambda d: d["controls"].append(deepcopy(d["controls"][0]))),
    ("controls.yml", lambda d: d["policies"].append(deepcopy(d["policies"][0]))),
    ("risk-register.yml", lambda d: d["risks"].append(deepcopy(d["risks"][0]))),
    ("risk-register.yml", lambda d: d["risks"][0].update(inherent_score=99)),
    ("risk-register.yml", lambda d: d["risks"][0].update(residual_score=0)),
    ("risk-register.yml", lambda d: d["risks"][0].update(inherent_likelihood=True)),
    ("risk-register.yml", lambda d: d["risks"][0].pop("owner")),
    ("risk-register.yml", lambda d: d["risks"][0].update(policy_ids=["SEC-999"])),
    ("risk-register.yml", lambda d: d["risks"][0].update(exception_ids=["SQ-EX-MISSING"])),
    ("risk-register.yml", lambda d: d["risks"][0].update(existing_controls=["CTL-015"])),
    ("risk-register.yml", lambda d: d["risks"][0].update(treatment_status="accepted")),
    ("risk-register.yml", lambda d: d["risks"][0].update(review_on="2027-02-30")),
    ("controls.yml", lambda d: d["controls"][0].update(risk_ids=["RISK-999"])),
    ("controls.yml", lambda d: d["controls"][0].update(expected_evidence=[])),
    ("controls.yml", lambda d: d["controls"][0].update(iso=[])),
    ("controls.yml", lambda d: d["controls"][0].update(dora=[])),
    ("controls.yml", lambda d: d["controls"][0].update(implementation_status="operationally-certified")),
    ("exceptions.yml", lambda d: d["exceptions"].append(deepcopy(d["exceptions"][0]))),
])
def test_invalid_catalog_rejected(governance_root: Path, name, mutate) -> None:
    edit(governance_root, name, mutate)
    with pytest.raises(ReportError):
        validate(governance_root, today=date(2026, 12, 29))


def test_expired_exceptions_and_due_reviews_remain_visible(governance_root: Path) -> None:
    result = validate(governance_root, today=date(2027, 1, 12))
    assert result["status"] == "PASS"
    assert len(result["warnings"]) == 18
    assert sum("expired exception" in w for w in result["warnings"]) == 2


@pytest.mark.parametrize("text", ["schema_version: 1\nschema_version: 1\n", "schema_version: 1\nx: &a [1]\ny: *a\n", "!!python/object:object {}", "schema_version: true\n"])
def test_unsafe_or_ambiguous_yaml(tmp_path: Path, text) -> None:
    path = tmp_path / "input.yml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ReportError):
        load_yaml(path)


def test_documented_tables_are_current() -> None:
    synchronize(ROOT, check=True)


def test_missing_never_passes(governance_root: Path, tmp_path: Path) -> None:
    result = compliance.generate(governance_root, tmp_path / "missing", context())
    observed = {r["control_id"]: r for r in result["controls"]}
    assert observed["CTL-002"]["execution_status"] == "MISSING_EVIDENCE"
    assert observed["CTL-013"]["execution_status"] == "NOT_RUN"
    assert all(r["execution_status"] != "PASS" for r in result["controls"])
    assert observed["CTL-002"]["metrics"] == {}


def test_actual_skipped_outcome_only(governance_root: Path, tmp_path: Path) -> None:
    result = compliance.generate(governance_root, tmp_path / "missing", context(), outcomes={"publish-sign": {"result": "skipped"}})
    row = next(r for r in result["controls"] if r["control_id"] == "CTL-010")
    assert row["execution_status"] == "SKIPPED"


def inputs_for(folder: Path, tmp_path: Path) -> tuple[Path, Path]:
    inputs = tmp_path / "inputs"
    target = inputs / "evidence-container-1"
    target.mkdir(parents=True)
    for name in [*load_json(folder / "checksums.json"), "checksums.json"]:
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(folder / name, destination)
    return inputs, target


def by_id(result: dict, identifier: str) -> dict:
    return next(r for r in result["controls"] if r["control_id"] == identifier)


@pytest.mark.parametrize("has_findings", [False, True])
def test_successful_reports_and_informational_grype(valid_container_evidence: Path, governance_root: Path, tmp_path: Path, has_findings: bool) -> None:
    if has_findings:
        raw = load_json(valid_container_evidence / "grype.json")
        raw["matches"] = [{"artifact": {"name": "example", "version": "1.0"}, "vulnerability": {
            "id": "CVE-TEST", "severity": "Critical", "fix": {"state": "not-fixed", "versions": []}}}]
        write_json(valid_container_evidence / "grype.json", raw)
        refresh_exception_evidence(valid_container_evidence)
    inputs, folder = inputs_for(valid_container_evidence, tmp_path)
    before = {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}
    result = compliance.generate(governance_root, inputs, context())
    assert by_id(result, "CTL-002")["execution_status"] == "PASS"
    assert by_id(result, "CTL-004")["execution_status"] == "PASS"
    assert by_id(result, "CTL-005")["execution_status"] == ("INFORMATIONAL" if has_findings else "PASS")
    assert by_id(result, "CTL-002")["image_id"].startswith("sha256:")
    assert before == {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def test_blocking_finding_remains_fail(valid_container_evidence: Path, governance_root: Path, tmp_path: Path) -> None:
    write_json(valid_container_evidence / "trivy.json", report([finding("CRITICAL", "2.0")]))
    refresh_exception_evidence(valid_container_evidence)
    inputs, _ = inputs_for(valid_container_evidence, tmp_path)
    result = compliance.generate(governance_root, inputs, context())
    row = by_id(result, "CTL-002")
    assert row["execution_status"] == "FAIL"
    assert row["observed_controls"][0]["execution_status"] == "PASS"
    assert row["blocking_findings"][0]["fixed_version"] == "2.0"
    assert by_id(result, "CTL-003")["execution_status"] == "INFORMATIONAL"
    assert by_id(result, "CTL-011")["metrics"]["lifecycle_counts"]["pending"] >= 0


@pytest.mark.parametrize("kind", ["tampered", "malformed", "historical", "wrong-attempt", "bad-image", "malformed-version"])
def test_untrusted_reports_never_clean(valid_container_evidence: Path, governance_root: Path, tmp_path: Path, kind: str) -> None:
    inputs, folder = inputs_for(valid_container_evidence, tmp_path)
    if kind in {"tampered", "malformed"}:
        (folder / "trivy.json").write_text("{not json", encoding="utf-8")
    elif kind in {"historical", "wrong-attempt"}:
        data = load_json(folder / "status.json")
        data["context"]["commit" if kind == "historical" else "run_attempt"] = "other-context"
        write_json(folder / "status.json", data)
    elif kind == "bad-image":
        data = load_json(folder / "build.json")
        data["image_id"] = "invalid"
        write_json(folder / "build.json", data)
    else:
        data = report([finding("CRITICAL", "2.0")])
        data["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = {"unexpected": "value"}
        write_json(folder / "trivy.json", data)
    if kind != "tampered":
        checksum_files(folder)
    result = compliance.generate(governance_root, inputs, context())
    expected = "NOT_RUN" if kind in {"historical", "wrong-attempt"} else "ERROR"
    assert by_id(result, "CTL-002")["execution_status"] == expected


def test_public_output_does_not_copy_arbitrary_scanner_fields(valid_container_evidence: Path, governance_root: Path, tmp_path: Path) -> None:
    data = report([finding("CRITICAL", "2.0")])
    data["Results"][0]["Vulnerabilities"][0].update(Description="PRIVATE-SCANNER-TEXT", Secret="PRIVATE-SECRET-VALUE")
    write_json(valid_container_evidence / "trivy.json", data)
    refresh_exception_evidence(valid_container_evidence)
    inputs, _ = inputs_for(valid_container_evidence, tmp_path)
    result = compliance.generate(governance_root, inputs, context())
    rendered = json.dumps(result) + compliance.render(result)
    assert "PRIVATE-SCANNER-TEXT" not in rendered and "PRIVATE-SECRET-VALUE" not in rendered
    assert "CVE-TEST" in rendered
    assert compliance.safe_metrics({"uid": "PRIVATE-RUNTIME-OUTPUT", "binding": "PRIVATE-BINDING"}) == {}


def test_unknown_execution_state_rejected() -> None:
    with pytest.raises(ReportError):
        compliance.aggregate(["VULNERABILITY_FREE"])
    assert compliance.aggregate(["PASS", "INFORMATIONAL"]) == "INFORMATIONAL"


def test_cli_missing_evidence_outputs_report(governance_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    output = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", ["compliance_report", "--root", str(governance_root), "--inputs", str(tmp_path / "missing"), "--output", str(output)])
    assert compliance.main() == 0
    assert load_json(output / "compliance-report.json")["execution_counts"]["MISSING_EVIDENCE"] > 0
    assert (output / "compliance-summary.md").is_file()
    from scripts.evidence import verify_checksums
    verify_checksums(output)


def test_cli_invalid_governance_is_visible(governance_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    edit(governance_root, "controls.yml", lambda d: d["controls"][0].update(owner=""))
    output = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", ["compliance_report", "--root", str(governance_root), "--output", str(output)])
    assert compliance.main() == 1
    assert "ERROR" in (output / "compliance-summary.md").read_text(encoding="utf-8")


def test_workflow_permissions_and_dependency_direction() -> None:
    # BaseLoader preserves GitHub's YAML `on` key as a string.
    workflow = yaml.load((ROOT / ".github/workflows/devsecops.yml").read_text(), Loader=yaml.BaseLoader)
    jobs = workflow["jobs"]
    report_job = jobs["governance-compliance"]
    assert report_job["permissions"] == {"contents": "read"}
    assert "publish-sign" in report_job["needs"]
    assert "governance-compliance" not in jobs["publish-sign"]["needs"]
    assert "always()" in report_job["if"]
    assert jobs["security-notification"]["permissions"]["issues"] == "write"


@pytest.mark.parametrize("release_verification_present", [True, False])
def test_all_existing_producer_adapters(valid_container_evidence: Path, governance_root: Path, tmp_path: Path,
                                      release_verification_present: bool) -> None:
    from scripts.image_delivery import IDENTITY, ISSUER, REGISTRY
    inputs, _ = inputs_for(valid_container_evidence, tmp_path)
    current = context()
    pins = load_json(governance_root / "security/tools.json")
    for job, controls, extras in [
        ("application", {"tests": {"status": "PASS", "pytest_exit": 0, "pip_check_exit": 0}}, {}),
        ("secrets", {"gitleaks-dir": {"status": "PASS", "exit_code": 0}, "gitleaks-git": {"status": "PASS", "exit_code": 0}},
         {"gitleaks-dir.json": [], "gitleaks-git.json": []}),
        ("static", {"semgrep": {"status": "PASS", "exit_code": 0}, "hadolint": {"status": "PASS", "exit_code": 0}},
         {"semgrep.json": {"errors": [], "results": []}, "hadolint.json": []}),
        ("gate", {name: {"status": "PASS"} for name in ("application-tests", "secret-scanning", "static-analysis", "container-security")}, {}),
        ("notifications", {"github-issues": {"status": "PASS"}},
         {"notifications.json": {"context": current, "actions": [], "snapshot": {"findings": {}}}}),
        ("release", {"publish-sign-verify": {"status": "PASS"}}, {"publication.json": {
            "context": current, "state": "SIGNED_AND_VERIFIED", "image_id": "sha256:" + "d" * 64,
            "digest_reference": REGISTRY + "@sha256:" + "e" * 64, "identity": IDENTITY, "issuer": ISSUER,
            "publication_status": "PASS", "signing_status": "PASS", "verification_status": "PASS"}}),
    ]:
        folder = compliance.evidence_folder(inputs, job, "1")
        write_json(folder / "status.json", {"schema_version": 1, "job": job, "context": current,
                                            "tools": pins, "controls": controls, "decision": "PASS"})
        for filename, data in extras.items():
            write_json(folder / filename, data)
        if job == "application":
            (folder / "junit.xml").write_text('<testsuites><testsuite tests="2" failures="0" errors="0" skipped="0"/></testsuites>')
        if job == "release" and release_verification_present:
            write_json(folder / "cosign-verification.json", [{"synthetic": "verification-output"}])
        checksum_files(folder)
    result = compliance.generate(governance_root, inputs, current)
    for identifier in ("CTL-001", "CTL-006", "CTL-012", "CTL-019", "CTL-020"):
        assert by_id(result, identifier)["execution_status"] == "PASS"
    assert by_id(result, "CTL-010")["execution_status"] == ("PASS" if release_verification_present else "ERROR")


def test_nonexistent_runtime_adapters_cannot_inherit_ci_pass(governance_root: Path, tmp_path: Path) -> None:
    write_json(tmp_path / "inputs/falco.json", {"status": "PASS", "alert_count": 0})
    result = compliance.generate(governance_root, tmp_path / "inputs", context())
    for identifier in ("CTL-013", "CTL-014", "CTL-015", "CTL-021"):
        assert by_id(result, identifier)["execution_status"] == "NOT_RUN"
