"""Policy decisions are independent of scanner availability and real CVE data."""

from copy import deepcopy
import json
from pathlib import Path

import pytest

from scripts.evidence import checksum_files, eligible_release, verify_checksums
from scripts.security_policy import ReportError, gitleaks_policy, grype_policy, load_json, sbom_policy, static_policy, trivy_policy

IMAGE = "sha256:" + "a" * 64


def report(findings: list[dict]) -> dict:
    return {"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": {"ImageID": IMAGE},
            "Results": [{"Target": "example", "Type": "debian", "Vulnerabilities": findings}]}


def finding(severity: str, fixed: str = "") -> dict:
    return {"VulnerabilityID": "CVE-TEST", "PkgName": "example", "InstalledVersion": "1.0", "Severity": severity, "FixedVersion": fixed}


@pytest.mark.parametrize(("findings", "status", "fixed", "unfixed"), [
    ([], "PASS", 0, 0),
    ([finding("HIGH", "2.0")], "PASS", 0, 0),
    ([finding("CRITICAL", "2.0")], "FAIL", 1, 0),
    ([finding("CRITICAL")], "PASS", 0, 1),
    ([finding("CRITICAL", "  ")], "PASS", 0, 1),
    ([finding("CRITICAL", "2.0"), finding("CRITICAL"), finding("LOW"), finding("UNKNOWN")], "FAIL", 1, 1),
])
def test_trivy_decisions(findings: list[dict], status: str, fixed: int, unfixed: int) -> None:
    result = trivy_policy(report(findings), 0, IMAGE)
    assert result["status"] == status
    assert result["fixable_critical"] == fixed
    assert result["unfixed_critical"] == unfixed
    assert sum(result["counts"].values()) == len(findings)


@pytest.mark.parametrize("code", [1, 2, 124, 127, -9])
def test_scanner_execution_failure_is_not_clean(code: int) -> None:
    with pytest.raises(ReportError):
        trivy_policy(report([]), code, IMAGE)


@pytest.mark.parametrize("bad", [{}, [], None, {"SchemaVersion": 2}, report([{"Severity": "CRITICAL"}]), report([finding("BOGUS")])])
def test_incomplete_reports_fail(bad: object) -> None:
    with pytest.raises(ReportError):
        trivy_policy(bad, 0, IMAGE)


def test_wrong_image_fails() -> None:
    with pytest.raises(ReportError):
        trivy_policy(report([]), 0, "sha256:" + "b" * 64)


@pytest.mark.parametrize("payload", [None, "{", "", "not-json", '{"bad":NaN}', '{"duplicate":1,"duplicate":2}'])
def test_missing_or_malformed_report(tmp_path: Path, payload: str | None) -> None:
    path = tmp_path / "report.json"
    if payload is not None:
        path.write_text(payload, encoding="utf-8")
    with pytest.raises(ReportError):
        load_json(path)


def test_secret_findings_block_and_are_redacted() -> None:
    data = [{"RuleID": "test-rule", "Secret": "REDACTED", "Match": "REDACTED"}]
    assert gitleaks_policy(data, 10)["status"] == "FAIL"
    assert gitleaks_policy([], 0)["status"] == "PASS"
    with pytest.raises(ReportError):
        gitleaks_policy([], 1)
    with pytest.raises(ReportError):
        gitleaks_policy([{"RuleID": "test-rule", "Secret": "not-redacted"}], 10)


def test_grype_findings_remain_informational() -> None:
    data = {"descriptor": {"name": "grype"}, "source": {"type": "cyclonedx-json"},
            "matches": [{"vulnerability": {"id": "CVE-TEST", "severity": "Critical"}, "artifact": {"name": "example"}}]}
    assert grype_policy(data, 0)["status"] == "INFORMATIONAL"
    with pytest.raises(ReportError):
        grype_policy(data, 1)


def test_static_findings_and_errors_are_distinct() -> None:
    assert static_policy("semgrep", {"results": [{"check_id": "local-rule", "path": "app/main.py"}], "errors": []}, 1)["status"] == "INFORMATIONAL"
    assert static_policy("hadolint", [{"code": "DL3006", "level": "warning"}], 1)["status"] == "INFORMATIONAL"
    with pytest.raises(ReportError):
        static_policy("semgrep", {"results": [], "errors": [{}]}, 0)
    with pytest.raises(ReportError):
        static_policy("hadolint", [], 2)


def test_sbom_requires_os_and_application_inventory() -> None:
    components = [{"name": name, "type": "library", "bom-ref": name, "purl": f"pkg:pypi/{name}@1"}
                  for name in ("fastapi", "uvicorn", "pydantic")]
    data = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}
    with pytest.raises(ReportError):
        sbom_policy(data, 0)
    data["components"].append({"name": "libc6", "type": "library", "bom-ref": "libc6", "purl": "pkg:deb/debian/libc6@1"})
    assert sbom_policy(data, 0)["component_count"] == 4
    broken = deepcopy(data)
    broken["components"].append(broken["components"][0])
    with pytest.raises(ReportError):
        sbom_policy(broken, 0)


def test_checksum_rejects_modified_or_missing_evidence(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report([])), encoding="utf-8")
    checksum_files(tmp_path)
    verify_checksums(tmp_path)
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(ReportError):
        verify_checksums(tmp_path)
    path.unlink()
    with pytest.raises(ReportError):
        verify_checksums(tmp_path)


@pytest.mark.parametrize("change", ["metadata", "severity", "fixed"])
def test_invalid_field_types_are_errors(change: str) -> None:
    data = report([finding("CRITICAL")])
    if change == "metadata":
        data["Metadata"] = None
    elif change == "severity":
        data["Results"][0]["Vulnerabilities"][0]["Severity"] = []
    else:
        data["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = None
    with pytest.raises(ReportError):
        trivy_policy(data, 0, IMAGE)


@pytest.mark.parametrize(("event", "ref", "repository", "expected"), [
    ("push", "refs/heads/main", "wejden123cherif/securequote-devsecops", True),
    ("pull_request", "refs/heads/main", "wejden123cherif/securequote-devsecops", False),
    ("workflow_dispatch", "refs/heads/main", "wejden123cherif/securequote-devsecops", False),
    ("push", "refs/heads/feature", "wejden123cherif/securequote-devsecops", False),
    ("push", "refs/heads/main", "someone/securequote-devsecops", False),
])
def test_release_trust_conditions(monkeypatch: pytest.MonkeyPatch, event: str, ref: str, repository: str, expected: bool) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("GITHUB_REF", ref)
    monkeypatch.setenv("GITHUB_REPOSITORY", repository)
    assert eligible_release() is expected
