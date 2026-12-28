"""Reject stale, substituted, incomplete, and falsely clean gate evidence."""

from pathlib import Path
import subprocess

import pytest
import yaml

from scripts.evidence import checksum_files, context, write_json
from scripts.security_gate import evaluate_job
from scripts.security_policy import ReportError, load_json
from scripts import ci_checks, image_delivery
from scripts.exception_manager import collect_exception_evidence
from tests.test_security_policy import IMAGE, finding, report


def test_source_snapshot_excludes_generated_untracked_files_without_gitignore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ci_checks, "ROOT", tmp_path)
    subprocess.run(["git", "init", "--quiet"], check=True)
    generated = ("reports", ".ci-tools", "gate-input", "publication-image",
                 "downloaded-evidence", ".docker-auth", ".semgrep")
    for folder in generated:
        write_json(tmp_path / folder / "generated.json", {"generated": True})
    # Tracked files must still be scanned even under an excluded directory.
    tracked = tmp_path / "reports/tracked-source.txt"
    tracked.write_text("tracked source", encoding="utf-8")
    subprocess.run(["git", "add", "reports/tracked-source.txt"], check=True)
    (tmp_path / "local-source.py").write_text("untracked source", encoding="utf-8")
    # A previous temporary source must not get copied into the next snapshot.
    write_json(tmp_path / ".ci-tools/temporary/old/source/file.json", {})
    destination = tmp_path / ".ci-tools/temporary/new/source"
    destination.parent.mkdir(parents=True)
    ci_checks.snapshot_sources(destination)
    assert {p.relative_to(destination).as_posix() for p in destination.rglob("*") if p.is_file()} == {
        "reports/tracked-source.txt", "local-source.py",
    }


def test_main_export_scans_source_then_saves_original_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ci_checks, "ROOT", tmp_path)
    monkeypatch.setattr(image_delivery, "ROOT", tmp_path)
    for key, value in {"GITHUB_SHA": "c" * 40, "GITHUB_EVENT_NAME": "push",
                       "GITHUB_REF": "refs/heads/main",
                       "GITHUB_REPOSITORY": "wejden123cherif/securequote-devsecops"}.items():
        monkeypatch.setenv(key, value)
    subprocess.run(["git", "init", "--quiet"], check=True)
    (tmp_path / "source.py").write_text("# checked source\n", encoding="utf-8")
    subprocess.run(["git", "add", "source.py"], check=True)
    built = {"context": context(), "image_id": IMAGE, "tag": "securequote:sha-" + "c" * 40}
    write_json(tmp_path / "reports/container/status.json", {"decision": "PASS"})
    write_json(tmp_path / "reports/container/build.json", built)

    def scan(command: list[str]) -> int:
        source = Path(command[2])
        assert {p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()} == {"source.py"}
        write_json(Path(command[command.index("--report-path") + 1]), [])
        return 0

    def docker_save(command: list[str], *, timeout: int) -> str:
        assert command == ["docker", "save", "--output", str(Path("publication-image/image.tar")), IMAGE]
        Path(command[3]).write_bytes(b"test image archive")
        return ""

    monkeypatch.setattr(image_delivery, "execute", scan)
    monkeypatch.setattr(image_delivery, "capture", docker_save)
    image_delivery.export_image()
    metadata = load_json(tmp_path / "publication-image/archive.json")
    assert metadata["image_id"] == IMAGE
    assert metadata["context"] == context()
    assert metadata["archive_sha256"] == image_delivery.digest_file(tmp_path / "publication-image/image.tar")


@pytest.fixture
def valid_container_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("GITHUB_SHA", "c" * 40)
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "local")
    monkeypatch.setenv("GITHUB_REF", "local")
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    metadata = context()
    controls = {
        "build": {"status": "PASS", "image_id": IMAGE},
        "runtime": {"status": "PASS", "image_id": IMAGE, "uid": 10001, "binding": "127.0.0.1:8001"},
        "trivy": {"status": "PASS", "exit_code": 0},
        "sbom": {"status": "PASS", "exit_code": 0, "image_id": IMAGE},
        "grype": {"status": "PASS", "exit_code": 0},
    }
    write_json(tmp_path / "status.json", {
        "schema_version": 1, "job": "container", "context": metadata, "controls": controls,
        "tools": load_json(Path("security/tools.json")), "decision": "PASS",
    })
    write_json(tmp_path / "build.json", {"context": metadata, "image_id": IMAGE, "tag": "securequote:sha-" + metadata["commit"]})
    write_json(tmp_path / "trivy.json", report([]))
    components = [{"name": name, "type": "library", "bom-ref": name, "purl": f"pkg:pypi/{name}@1"}
                  for name in ("fastapi", "uvicorn", "pydantic")]
    components.append({"name": "libc6", "type": "library", "bom-ref": "libc6", "purl": "pkg:deb/debian/libc6@1"})
    write_json(tmp_path / "sbom.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components})
    write_json(tmp_path / "grype.json", {"matches": [], "descriptor": {"name": "grype"}, "source": {"type": "cyclonedx-json"}})
    refresh_exception_evidence(tmp_path)
    return tmp_path


def refresh_exception_evidence(folder: Path) -> None:
    metadata = load_json(folder / "status.json")
    metadata["controls"]["exceptions"] = collect_exception_evidence(folder, metadata)
    write_json(folder / "status.json", metadata)
    checksum_files(folder)


def test_gate_accepts_complete_valid_evidence(valid_container_evidence: Path) -> None:
    assert evaluate_job(valid_container_evidence, "container")["status"] == "PASS"


def test_gate_recomputes_policy_instead_of_trusting_pass_label(valid_container_evidence: Path) -> None:
    write_json(valid_container_evidence / "trivy.json", report([finding("CRITICAL", "2.0")]))
    refresh_exception_evidence(valid_container_evidence)
    assert evaluate_job(valid_container_evidence, "container")["status"] == "FAIL"


def test_gate_accepts_unfixed_critical_and_grype_findings(valid_container_evidence: Path) -> None:
    write_json(valid_container_evidence / "trivy.json", report([finding("CRITICAL")]))
    grype = load_json(valid_container_evidence / "grype.json")
    grype["matches"] = [{"vulnerability": {"id": "CVE-TEST", "severity": "Critical"}, "artifact": {"name": "example", "version": "1.0"}}]
    write_json(valid_container_evidence / "grype.json", grype)
    refresh_exception_evidence(valid_container_evidence)
    assert evaluate_job(valid_container_evidence, "container")["status"] == "PASS"


def test_gate_rejects_altered_exception_evidence(valid_container_evidence: Path) -> None:
    exceptions = load_json(valid_container_evidence / "exceptions.json")
    exceptions["lifecycle_counts"]["active"] += 1
    write_json(valid_container_evidence / "exceptions.json", exceptions)
    checksum_files(valid_container_evidence)
    assert evaluate_job(valid_container_evidence, "container")["status"] == "ERROR"


def test_gate_rejects_missing_exception_evidence(valid_container_evidence: Path) -> None:
    (valid_container_evidence / "exceptions.json").unlink()
    checksum_files(valid_container_evidence)
    assert evaluate_job(valid_container_evidence, "container")["status"] == "ERROR"


@pytest.mark.parametrize(("scanner", "decision"), [("trivy", "FAIL"), ("grype", "PASS")])
def test_approved_exception_does_not_override_gate_policy(
    valid_container_evidence: Path, monkeypatch: pytest.MonkeyPatch, scanner: str, decision: str
) -> None:
    from scripts import exception_manager
    from tests.test_exception_manager import approved_record
    folder = valid_container_evidence
    register = folder / "synthetic-register.yml"
    register.write_text(yaml.safe_dump({"schema_version": 1, "exceptions": [approved_record(scanner)]}), encoding="utf-8")
    monkeypatch.setattr(exception_manager, "REGISTER", register)
    if scanner == "trivy":
        write_json(folder / "trivy.json", report([finding("CRITICAL", "2.0")]))
    else:
        data = load_json(folder / "grype.json")
        data["matches"] = [{"artifact": {"name": "example", "version": "1.0"}, "vulnerability": {
            "id": "CVE-TEST", "severity": "Critical", "fix": {"state": "fixed", "versions": ["2.0"]}}}]
        write_json(folder / "grype.json", data)
    refresh_exception_evidence(folder)
    assert load_json(folder / "exceptions.json")["exceptions"][0]["state"] == "remediation-review-required"
    assert evaluate_job(folder, "container")["status"] == decision


@pytest.mark.parametrize("change", ["commit", "image", "scanner_error", "missing", "runtime", "checksum"])
def test_gate_rejects_invalid_association_and_execution(valid_container_evidence: Path, change: str) -> None:
    folder = valid_container_evidence
    data = load_json(folder / "status.json")
    if change == "commit":
        data["context"]["commit"] = "d" * 40
    elif change == "image":
        data["controls"]["runtime"]["image_id"] = "sha256:" + "b" * 64
    elif change == "scanner_error":
        data["controls"]["trivy"]["exit_code"] = 127
    elif change == "runtime":
        data["controls"]["runtime"]["status"] = "FAIL"
    elif change == "missing":
        (folder / "sbom.cdx.json").unlink()
    else:
        write_json(folder / "trivy.json", {})
    write_json(folder / "status.json", data)
    if change != "checksum":
        checksum_files(folder)
    if change in {"scanner_error", "missing", "runtime"}:
        assert evaluate_job(folder, "container")["status"] in {"ERROR", "FAIL"}
    else:
        with pytest.raises((ReportError, OSError)):
            evaluate_job(folder, "container")


@pytest.mark.parametrize(("code", "findings", "status"), [
    (0, [], "PASS"),
    (10, [{"RuleID": "test-rule", "Secret": "fake-unissued-value"}], "FAIL"),
    (127, None, "ERROR"),
    (1, None, "ERROR"),
    (0, {}, "ERROR"),
])
def test_image_transfer_source_check_withholds_bad_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    code: int, findings: object, status: str
) -> None:
    monkeypatch.setenv("GITHUB_SHA", "c" * 40)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(image_delivery, "ROOT", tmp_path)
    monkeypatch.setattr(ci_checks, "snapshot_sources", lambda path: path.mkdir())
    def fake_scan(command: list[str]) -> int:
        if findings is not None:
            write_json(Path(command[command.index("--report-path") + 1]), findings)
        return code
    monkeypatch.setattr(image_delivery, "execute", fake_scan)
    if status == "PASS":
        image_delivery.check_export_sources()
    else:
        with pytest.raises(ReportError):
            image_delivery.check_export_sources()
    record = load_json(tmp_path / "reports/container/export-source-check.json")
    assert record["status"] == status
    assert "fake-unissued-value" not in str(record)
    stdout = capsys.readouterr().out
    assert f"Export source-secret check: {status}" in stdout
    assert "fake-unissued-value" not in stdout
    if status == "ERROR":
        assert record["error"]
        assert record["stage"] in {"gitleaks-execution", "report-validation"}
    assert not (tmp_path / "publication-image/image.tar").exists()
