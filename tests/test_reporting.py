"""Synthetic presentation fixtures; these are never real workflow evidence."""

from copy import deepcopy
import os
from pathlib import Path
import subprocess
import socket
import xml.etree.ElementTree as ET

import pytest

from scripts import ci_checks, evidence, exception_manager, reporting, security_notifications
from scripts.evidence import Evidence, checksum_files, write_json
from scripts.security_policy import ReportError, load_json
from tests.test_security_gate import valid_container_evidence, refresh_exception_evidence
from tests.test_security_policy import IMAGE, finding, report


def application(folder: Path) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "junit.xml").write_text('<testsuites><testsuite tests="3" failures="0" errors="0" skipped="1"/></testsuites>', encoding="utf-8")
    job = Evidence("application", folder=folder)
    job.control("tests", lambda: {"status": "PASS", "pytest_exit": 0, "pip_check_exit": 0})
    job.finish()
    return job.data


def blocking_container(folder: Path) -> dict:
    write_json(folder / "trivy.json", report([finding("CRITICAL", "2.0"), finding("CRITICAL")]))
    grype = load_json(folder / "grype.json")
    grype["matches"] = [{"artifact": {"name": "example", "version": "1.0"}, "vulnerability": {
        "id": "CVE-TEST", "severity": "Critical", "fix": {"state": "not-fixed", "versions": []}}}]
    write_json(folder / "grype.json", grype)
    data = load_json(folder / "status.json")
    data["controls"]["trivy"].update(status="FAIL")
    data["controls"]["grype"].update(status="INFORMATIONAL")
    data["decision"] = "FAIL"
    write_json(folder / "status.json", data)
    refresh_exception_evidence(folder)
    return load_json(folder / "status.json")


def test_default_isolation_strips_command_files_tokens_and_redirects_reports(tmp_path: Path) -> None:
    assert all(key not in os.environ for key in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_TOKEN", "GHCR_TOKEN"))
    job = Evidence("notifications")
    assert job.folder.is_relative_to(tmp_path)
    job.control("synthetic", lambda: {"status": "ERROR"})
    assert job.finish() == 1


def test_environment_filter_preserves_python_runtime_only() -> None:
    source = {"GITHUB_STEP_SUMMARY": "real-summary", "GITHUB_OUTPUT": "real-output", "GITHUB_ENV": "real-env",
              "GITHUB_TOKEN": "private", "GHCR_TOKEN": "private", "ACTIONS_RUNTIME_TOKEN": "private",
              "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "private", "CUSTOM_PASSWORD": "private", "AWS_ACCESS_KEY_ID": "private",
              "PATH": "python", "SystemRoot": "windows", "TMP": "temp"}
    assert evidence.test_environment(source) == {"PATH": "python", "SystemRoot": "windows", "TMP": "temp"}


def test_application_child_does_not_receive_real_ci_destinations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sentinels = {name: tmp_path / name for name in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT", "GITHUB_ENV")}
    for name, path in sentinels.items():
        path.write_text("real-job-sentinel", encoding="utf-8")
        monkeypatch.setenv(name, str(path))
    monkeypatch.setenv("GITHUB_TOKEN", "private")
    job = Evidence("application")
    calls = []
    def execute(command, output=None, timeout=900, *, env=None):
        calls.append((command, env))
        if "pytest" in command:
            assert not any(name in env for name in (*sentinels, "GITHUB_TOKEN"))
            assert any(arg.startswith("--basetemp=") for arg in command)
            (job.folder / "junit.xml").write_text('<testsuites><testsuite tests="1"/></testsuites>', encoding="utf-8")
        return 0
    monkeypatch.setattr(ci_checks, "execute", execute)
    ci_checks.application(job)
    assert len(calls) == 2 and job.data["controls"]["tests"]["passed"] == 1
    assert all(path.read_text(encoding="utf-8") == "real-job-sentinel" for path in sentinels.values())


def test_exception_collection_never_publishes_ambient_summary(valid_container_evidence: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = valid_container_evidence / "real-summary.md"
    path.write_text("actual application", encoding="utf-8")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(path))
    data = load_json(valid_container_evidence / "status.json")
    for _ in range(3):
        exception_manager.collect_exception_evidence(valid_container_evidence, data)
    assert path.read_text(encoding="utf-8") == "actual application"


@pytest.mark.parametrize("method", ["GET", "POST", "PATCH"])
def test_unmocked_github_api_cannot_read_create_update_or_close(method: str) -> None:
    api = security_notifications.GitHub("synthetic-token")
    with pytest.raises(AssertionError, match="must be mocked"):
        api.request(method, "issues/42", {"state": "closed"} if method == "PATCH" else None)


@pytest.mark.parametrize("command", [["docker", "push", "image"], ["cosign", "sign", "image"],
                                     ["git", "push", "origin", "main"], ["python", "-c", "print(1)"]])
def test_external_processes_cannot_publish_or_interact(command: list[str]) -> None:
    with pytest.raises(AssertionError):
        subprocess.run(command, check=True)


def test_unit_writes_cannot_overwrite_checkout_reports() -> None:
    with pytest.raises(AssertionError, match="outside its temporary"):
        Path("reports/application/should-never-exist.json").write_text("synthetic", encoding="utf-8")


def test_direct_socket_connections_are_blocked() -> None:
    with socket.socket() as client, pytest.raises(AssertionError, match="must be mocked"):
        client.connect(("192.0.2.1", 443))


def test_application_ignores_synthetic_notification_and_exception_files(tmp_path: Path) -> None:
    data = application(tmp_path)
    write_json(tmp_path / "exceptions.json", {"id": "SQ-TEST-001", "owner": "test-owner", "image_id": IMAGE})
    write_json(tmp_path / "notifications.json", {"actions": [{"issue_number": 42}], "error": "GitHub API HTTP 403"})
    text = reporting.render_summary(reporting.collect_presentation(data, tmp_path))
    assert "2 passed; 0 failed; 0 errors; 1 skipped" in text and "junit.xml" in text
    for forbidden in ("SQ-TEST-001", "test-owner", "Issue #42", "HTTP 403", "CVE-TEST", "exception assessment", IMAGE):
        assert forbidden not in text
    assert "Job decision: PASS" in text


def test_scan_execution_pass_policy_fail_and_no_exception_waiver(valid_container_evidence: Path) -> None:
    data = blocking_container(valid_container_evidence)
    raw = (valid_container_evidence / "trivy.json").read_bytes()
    view = reporting.collect_presentation(data, valid_container_evidence)
    row = next(row for row in view["controls"] if row["control_id"] == "trivy")
    assert (row["execution_status"], row["policy_decision"]) == ("PASS", "FAIL")
    assert row["fixable_critical"] == row["unfixed_critical"] == 1
    result = load_json(valid_container_evidence / "exceptions.json")
    assert result["inputs"]["trivy"]["execution_status"] == "PASS" and result["inputs"]["trivy"]["policy_decision"] == "FAIL"
    assert result["inputs"]["grype"]["policy_decision"] == "INFORMATIONAL"
    assert result["findings_suppressed"] == 0 and (valid_container_evidence / "trivy.json").read_bytes() == raw
    text = reporting.render_summary(view)
    assert "| trivy | PASS | FAIL |" in text and "### Blocking findings" in text
    assert "| grype | PASS | INFORMATIONAL |" in text
    assert text.count("### Vulnerability exception assessment") == 1
    assert "CVE-TEST" in text and "| example | 1.0 | 2.0 |" in text
    assert "True" not in text and '"counts"' not in text


@pytest.mark.parametrize(("filename", "content"), [("trivy.json", "{}"), ("trivy.json", None), ("sbom.cdx.json", "{"), ("grype.json", "{}")])
def test_bad_scanner_evidence_is_never_clean(valid_container_evidence: Path, filename: str, content: str | None) -> None:
    path = valid_container_evidence / filename
    path.unlink() if content is None else path.write_text(content, encoding="utf-8")
    view = reporting.collect_presentation(load_json(valid_container_evidence / "status.json"), valid_container_evidence)
    assert view["reporting_status"] == "ERROR"
    text = reporting.render_summary(view)
    assert "Reporting: ERROR" in text and "Job decision: PASS" not in text


def test_idempotent_finalization_preserves_decision_and_artifact_integrity(tmp_path: Path) -> None:
    data = application(tmp_path / "application")
    destination = tmp_path / "real-job-summary.md"
    evidence.finalize("application", folder=tmp_path / "application", summary_path=destination)
    first = destination.read_bytes()
    evidence.finalize("application", folder=tmp_path / "application", summary_path=destination)
    assert destination.read_bytes() == first and first.count(b"## SecureQuote") == 1
    assert (tmp_path / "application/summary.md").read_bytes() == first
    assert load_json(tmp_path / "application/status.json") == data
    evidence.verify_checksums(tmp_path / "application")


def test_finalize_has_no_implicit_summary_destination(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    application(tmp_path / "application")
    destination = tmp_path / "ambient.md"
    destination.write_text("actual job", encoding="utf-8")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(destination))
    evidence.finalize("application", folder=tmp_path / "application")
    assert destination.read_text(encoding="utf-8") == "actual job"


def test_notification_errors_and_actions_stay_in_correct_context(tmp_path: Path) -> None:
    job = Evidence("notifications", folder=tmp_path)
    job.control("github-issues", lambda: {"status": "ERROR", "error": "GitHub API HTTP 403; private-response"})
    job.finish()
    write_json(tmp_path / "notifications.json", {"context": job.data["context"], "snapshot": None,
        "actions": [{"action": "created", "issue_number": 42, "control_id": "trivy", "vulnerability_id": "CVE-TEST", "package": "example"}]})
    text = reporting.render_summary(reporting.collect_presentation(job.data, tmp_path))
    assert "GitHub API HTTP 403" in text and "private-response" not in text
    assert "https://github.com/" + reporting.REPOSITORY + "/issues/42" in text
    assert "Job decision: FAIL" in text and text.count("## SecureQuote") == 1
    foreign = deepcopy(job.data)
    foreign["context"]["commit"] = "d" * 40
    assert "issues/42" not in reporting.render_summary(reporting.collect_presentation(foreign, tmp_path))


def test_gate_preserves_decision_and_shows_validated_blocker(valid_container_evidence: Path) -> None:
    from scripts.security_gate import evaluate_job
    producer = blocking_container(valid_container_evidence)
    result = evaluate_job(valid_container_evidence, "container")
    inputs = valid_container_evidence / "gate-input"
    source = inputs / "evidence-container-1"
    source.mkdir(parents=True)
    for path in valid_container_evidence.iterdir():
        if path.is_file():
            (source / path.name).write_bytes(path.read_bytes())
    checksum_files(source)
    gate = {**producer, "job": "gate", "controls": {"application-tests": {"status": "PASS"},
            "secret-scanning": {"status": "PASS"}, "static-analysis": {"status": "PASS"}, "container-security": result}}
    text = reporting.render_summary(reporting.collect_presentation(gate, valid_container_evidence, inputs=inputs))
    assert "Final security gate decision: FAIL" in text and "CVE-TEST" in text
    assert "Policy / validation violation" in text and "exception assessment" not in text
    assert gate["decision"] == "FAIL" and evaluate_job(source, "container")["status"] == "FAIL"


def test_malformed_source_is_retained_and_summary_is_error(tmp_path: Path) -> None:
    (tmp_path / "status.json").write_text("{malformed", encoding="utf-8")
    assert evidence.finalize("application", folder=tmp_path, summary_path=tmp_path / "published.md") == 1
    assert (tmp_path / "status.json").read_text(encoding="utf-8") == "{malformed"
    assert "ERROR" in (tmp_path / "published.md").read_text(encoding="utf-8")


def test_missing_source_creates_explicit_failure_evidence(tmp_path: Path) -> None:
    assert evidence.finalize("container", folder=tmp_path) == 1
    assert load_json(tmp_path / "status.json")["decision"] == "FAIL"
    assert "Final security gate decision: PASS" not in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_markdown_escape_and_readable_booleans() -> None:
    text = reporting.cell('<script>|[click](https://invalid) `code` @everyone\nnext')
    assert "<script>" not in text and "&lt;script&gt;" in text
    assert "|" not in text and "&#124;" in text and "@everyone" not in text and "[click]" not in text
    assert reporting.cell(True) == "Yes" and reporting.cell(False) == "No"


@pytest.mark.parametrize("xml", ['<testsuites/>', '<testsuite tests="1" failures="2"/>', '<testsuite tests="-1"/>'])
def test_invalid_junit_cannot_produce_clean_counts(xml: str) -> None:
    with pytest.raises(ReportError):
        reporting.junit_counts(ET.fromstring(xml))


def test_nested_junit_is_not_double_counted() -> None:
    root = ET.fromstring('<testsuite tests="2"><testsuite tests="2" skipped="1"/></testsuite>')
    assert reporting.junit_counts(root) == {"total": 2, "passed": 1, "failed": 0, "errors": 0, "skipped": 1}


def test_release_presentation_retains_partial_results(tmp_path: Path) -> None:
    job = Evidence("release", folder=tmp_path)
    job.control("publish-sign-verify", lambda: {"status": "ERROR"})
    job.finish()
    write_json(tmp_path / "publication.json", {"context": job.data["context"], "image_id": IMAGE,
        "state": "PUSHED_NOT_YET_VERIFIED", "publication_status": "PASS", "signing_status": "PASS",
        "verification_status": "ERROR", "tag": "registry.invalid/example:sha-test", "digest_reference": "registry.invalid/example@" + IMAGE,
        "identity": "https://example.invalid/workflow", "issuer": "https://example.invalid/issuer"})
    text = reporting.render_summary(reporting.collect_presentation(job.data, tmp_path))
    assert "| Publication | PASS |" in text and "| Signature verification | ERROR |" in text
    assert "Release decision: FAIL" in text
