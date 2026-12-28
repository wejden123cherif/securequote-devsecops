"""Notification policy and mocked GitHub API; no real issues or network calls."""

from copy import deepcopy
import json
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest
import yaml

from scripts import security_notifications as notifications
from scripts.evidence import checksum_files, context, write_json
from scripts.security_policy import ReportError, load_json
from tests.test_security_policy import IMAGE, finding, report


@pytest.fixture
def evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for key, value in {"GITHUB_REPOSITORY": notifications.REPOSITORY, "GITHUB_EVENT_NAME": "push",
                       "GITHUB_REF": "refs/heads/demo/trivy-security-gate", "GITHUB_SHA": "c" * 40,
                       "GITHUB_RUN_ID": "12345", "GITHUB_RUN_ATTEMPT": "1"}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    for job in ("gate", "container", "secrets"):
        write_json(folder(tmp_path, job) / "status.json", {
            "schema_version": 1, "job": job, "context": context(),
            "tools": load_json(Path("security/tools.json")), "decision": "FAIL" if job == "gate" else "PASS",
            "controls": {},
        })
    write_json(folder(tmp_path, "container") / "build.json", {
        "image_id": IMAGE, "context": context(), "tag": "securequote:sha-" + context()["commit"],
    })
    write_json(folder(tmp_path, "container") / "trivy.json", report([finding("CRITICAL", "2.0")]))
    components = [{"name": name, "type": "library", "bom-ref": name, "version": "1.0",
                   "purl": f"pkg:pypi/{name}@1.0"} for name in ("fastapi", "uvicorn", "pydantic")]
    components += [{"name": "example", "type": "library", "bom-ref": "example", "version": "1.0",
                    "purl": "pkg:deb/debian/example@1.0?arch=amd64"}]
    write_json(folder(tmp_path, "container") / "sbom.cdx.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components,
    })
    update_status(tmp_path, "container", controls={
        "build": {"status": "PASS", "image_id": IMAGE},
        "trivy": {"status": "FAIL", "exit_code": 0},
        "sbom": {"status": "PASS", "exit_code": 0, "image_id": IMAGE},
    })
    for mode in ("git", "dir"):
        write_json(folder(tmp_path, "secrets") / f"gitleaks-{mode}.json", [])
    update_status(tmp_path, "secrets", controls={"gitleaks-git": {"exit_code": 0}, "gitleaks-dir": {"exit_code": 0}})
    seal(tmp_path)
    return tmp_path


def folder(root: Path, job: str) -> Path:
    return root / f"evidence-{job}-1"


def update_status(root: Path, job: str, **fields: object) -> None:
    path = folder(root, job) / "status.json"
    write_json(path, {**load_json(path), **fields})


def seal(root: Path) -> None:
    for job in ("gate", "container", "secrets"):
        checksum_files(folder(root, job))


def snapshot(root: Path, result: str = "failure") -> dict:
    return notifications.collect_snapshot(root, result)


def only_finding(data: dict) -> dict:
    assert len(data["findings"]) == 1
    return next(iter(data["findings"].values()))


class FakeGitHub:
    def __init__(self):
        self.issues: list[dict] = []
        self.calls: list[tuple] = []
        self.head = context()["commit"]
        self.fail_patch = False

    def pages(self, resource: str, **parameters: str) -> list[dict]:
        self.calls.append(("LIST", resource, parameters))
        return deepcopy(self.issues) if resource == "issues" else [{"name": name} for name in notifications.LABELS]

    def request(self, method: str, path: str, data: dict | None = None) -> dict:
        self.calls.append((method, path, data))
        if method == "GET":
            return {"sha": self.head}
        if method == "POST" and path == "issues":
            issue = {**deepcopy(data), "number": len(self.issues) + 1, "state": "open",
                     "user": {"login": "github-actions[bot]", "type": "Bot"}}
            issue["labels"] = [{"name": name} for name in data["labels"]]
            self.issues.append(issue)
            return issue
        if method == "PATCH":
            if self.fail_patch:
                raise ReportError("GitHub API HTTP 403")
            issue = next(item for item in self.issues if item["number"] == int(path.split("/")[-1]))
            issue.update(deepcopy(data))
            issue["labels"] = [{"name": name} for name in data["labels"]]
            return issue
        raise AssertionError((method, path))


@pytest.mark.parametrize(("event", "ref", "repository", "allowed"), [
    ("push", "refs/heads/main", notifications.REPOSITORY, True),
    ("push", "refs/heads/demo/trivy-security-gate", notifications.REPOSITORY, True),
    ("push", "refs/heads/demo/trivy-security-gate-evil", notifications.REPOSITORY, False),
    ("push", "refs/heads/feature", notifications.REPOSITORY, False),
    ("push", "refs/tags/main", notifications.REPOSITORY, False),
    ("pull_request", "refs/heads/main", notifications.REPOSITORY, False),
    ("pull_request_target", "refs/heads/main", notifications.REPOSITORY, False),
    ("workflow_dispatch", "refs/heads/main", notifications.REPOSITORY, False),
    ("push", "refs/heads/main", "attacker/fork", False),
])
def test_trusted_conditions(evidence: Path, monkeypatch: pytest.MonkeyPatch,
                            event: str, ref: str, repository: str, allowed: bool) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("GITHUB_REF", ref)
    monkeypatch.setenv("GITHUB_REPOSITORY", repository)
    assert notifications.trusted_push() is allowed
    if not allowed:
        api = FakeGitHub()
        with pytest.raises(ReportError):
            notifications.synchronize({}, api, lambda _: None)
        assert api.calls == []


def test_blocker_despite_aggregate_infrastructure_error(evidence: Path) -> None:
    update_status(evidence, "gate", controls={"container-security": {"status": "ERROR"}})
    seal(evidence)
    data = snapshot(evidence)
    item = only_finding(data)
    assert item["scope"]["vulnerability_id"] == "CVE-TEST"
    assert item["severity"] == "CRITICAL" and item["fixed_versions"] == ["2.0"]
    assert data["errors"] == []
    payload = notifications.issue_content(item)
    for expected in ("CVE-TEST", "example", "CRITICAL", "2.0", "c" * 40,
                     "demo/trivy-security-gate", "actions/runs/12345/attempts/1", "evidence-container-1"):
        assert expected in payload["body"]


@pytest.mark.parametrize(("severity", "fixed"), [("HIGH", "2.0"), ("CRITICAL", ""), ("LOW", "")])
def test_nonblocking_findings_do_not_notify(evidence: Path, severity: str, fixed: str) -> None:
    write_json(folder(evidence, "container") / "trivy.json", report([finding(severity, fixed)]))
    seal(evidence)
    data = snapshot(evidence)
    assert not data["findings"] and len(data["observed"]) == 1
    api = FakeGitHub()
    notifications.synchronize(data, api, lambda _: None)
    assert not api.issues


@pytest.mark.parametrize("code", [1, 2, 124, 127])
def test_scanner_errors_are_not_vulnerabilities(evidence: Path, code: int) -> None:
    metadata = load_json(folder(evidence, "container") / "status.json")
    metadata["controls"]["trivy"].update(status="ERROR", exit_code=code)
    write_json(folder(evidence, "container") / "status.json", metadata)
    seal(evidence)
    data = snapshot(evidence)
    assert not data["findings"] and "trivy" not in data["verified"]
    assert data["errors"] == ["trivy: evidence unavailable or invalid"]


@pytest.mark.parametrize("tamper", ["checksum", "context", "image", "missing", "exit-conflict"])
def test_stale_or_invalid_evidence_cannot_notify(evidence: Path, tamper: str) -> None:
    target = folder(evidence, "container")
    if tamper == "checksum":
        (target / "trivy.json").write_text("{}", encoding="utf-8")
    elif tamper == "context":
        update_status(evidence, "container", context={**context(), "run_id": "999"})
    elif tamper == "image":
        data = load_json(target / "trivy.json")
        data["Metadata"]["ImageID"] = "sha256:" + "b" * 64
        write_json(target / "trivy.json", data)
    elif tamper == "missing":
        (target / "trivy.json").unlink()
    else:
        update_status(evidence, "container", process_exit_codes={"trivy": 124})
    if tamper != "checksum":
        seal(evidence)
    data = snapshot(evidence)
    assert not data["findings"] and data["errors"]


@pytest.mark.parametrize(("result", "decision"), [("success", "FAIL"), ("failure", "PASS"), ("skipped", "FAIL")])
def test_requires_real_gate_result(evidence: Path, result: str, decision: str) -> None:
    update_status(evidence, "gate", decision=decision)
    seal(evidence)
    with pytest.raises(ReportError):
        snapshot(evidence, result)


def test_missing_gate_stops_processing(evidence: Path) -> None:
    (folder(evidence, "gate") / "status.json").unlink()
    with pytest.raises(ReportError):
        snapshot(evidence)


def test_secret_content_and_locations_never_enter_issue(evidence: Path) -> None:
    target = folder(evidence, "secrets")
    write_json(target / "gitleaks-dir.json", [{"RuleID": "sensitive-rule-name", "File": "private-customer-file.py",
               "StartLine": 12, "Secret": "REDACTED", "Match": "REDACTED", "Author": "private-person",
               "Description": "SUPER-SENSITIVE-TOKEN", "Message": "private-message"}])
    update_status(evidence, "secrets", controls={"gitleaks-git": {"exit_code": 0}, "gitleaks-dir": {"exit_code": 10}})
    seal(evidence)
    data = snapshot(evidence)
    item = next(item for item in data["findings"].values() if item["scope"]["control"] == "gitleaks-dir")
    public = json.dumps(notifications.issue_content(item)) + json.dumps(data)
    for forbidden in ("sensitive-rule-name", "private-customer-file.py", "private-person", "SUPER-SENSITIVE-TOKEN", "private-message"):
        assert forbidden not in public
    assert "revoke/rotate" in public


def test_unredacted_secret_report_is_error(evidence: Path) -> None:
    write_json(folder(evidence, "secrets") / "gitleaks-dir.json", [{"RuleID": "rule", "File": "file", "StartLine": 1,
                                                               "Secret": "DO-NOT-PUBLISH", "Match": "REDACTED"}])
    seal(evidence)
    data = snapshot(evidence)
    assert len(data["findings"]) == 1  # Independently valid Trivy blocker remains visible.
    assert "DO-NOT-PUBLISH" not in json.dumps(data)
    assert "gitleaks-dir: evidence unavailable or invalid" in data["errors"]


@pytest.mark.parametrize("value", ["pkg\n@everyone", "<script>", "a`[link](https://evil)", "@someone", "a" * 201])
def test_rejects_unsafe_public_fields(evidence: Path, value: str) -> None:
    row = finding("CRITICAL", "2.0")
    row["PkgName"] = value
    write_json(folder(evidence, "container") / "trivy.json", report([row]))
    seal(evidence)
    data = snapshot(evidence)
    assert not data["findings"] and data["errors"]


def test_export_secret_detection_is_not_an_execution_error(evidence: Path) -> None:
    path = folder(evidence, "container") / "export-source-check.json"
    base = {"context": context(), "exit_code": 10, "status": "FAIL", "secret_count": 1,
            "findings": [{"RuleID": "rule", "File": "private.py", "StartLine": 1}]}
    write_json(path, base)
    seal(evidence)
    assert any(row["scope"]["control"] == "export-source-check" for row in snapshot(evidence)["findings"].values())
    write_json(path, {**base, "status": "ERROR", "exit_code": 124, "error": "private error text"})
    seal(evidence)
    data = snapshot(evidence)
    assert len(data["findings"]) == 1
    assert "private error text" not in json.dumps(data)


def test_deduplication_update_reopen_and_branch_scope(evidence: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = snapshot(evidence)
    api, actions = FakeGitHub(), []
    notifications.synchronize(data, api, actions.append)
    notifications.synchronize(data, api, actions.append)
    assert len(api.issues) == 1 and [r["action"] for r in actions] == ["created", "unchanged"]
    # Installed version changes do not create a second issue for the same CVE/package/branch.
    only_finding(data)["installed_versions"] = ["1.1"]
    notifications.synchronize(data, api, actions.append)
    assert len(api.issues) == 1 and actions[-1]["action"] == "updated"
    api.issues[0]["state"] = "closed"
    notifications.synchronize(data, api, actions.append)
    assert len(api.issues) == 1 and actions[-1]["action"] == "reopened"
    # Same finding in main has its own issue and cannot close the demo issue.
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    item = deepcopy(only_finding(data))
    item["scope"]["branch"] = "main"
    data["findings"] = {notifications.fingerprint(item["scope"]): item}
    notifications.synchronize(data, api, actions.append)
    assert len(api.issues) == 2


def test_multiple_versions_of_same_finding_are_grouped(evidence: Path) -> None:
    other = {**finding("CRITICAL", "3.0"), "InstalledVersion": "1.1"}
    write_json(folder(evidence, "container") / "trivy.json", report([finding("CRITICAL", "2.0"), other]))
    seal(evidence)
    item = only_finding(snapshot(evidence))
    assert item["installed_versions"] == ["1.0", "1.1"] and item["fixed_versions"] == ["2.0", "3.0"]


def test_human_labels_preserved_and_missing_security_label_restored(evidence: Path) -> None:
    api, actions = FakeGitHub(), []
    data = snapshot(evidence)
    notifications.synchronize(data, api, actions.append)
    issue = api.issues[0]
    issue["labels"] = [label for label in issue["labels"] if label["name"] != "severity:critical"]
    issue["labels"].append({"name": "team:backend"})
    notifications.synchronize(data, api, actions.append)
    assert actions[-1]["action"] == "updated"
    assert {label["name"] for label in issue["labels"]} >= {"team:backend", "severity:critical"}


def test_missing_repository_labels_are_created_before_issue(evidence: Path) -> None:
    class MissingLabels(FakeGitHub):
        def pages(self, resource, **parameters):
            return [] if resource == "labels" else super().pages(resource, **parameters)

        def request(self, method, path, data=None):
            if method == "POST" and path == "labels":
                self.calls.append((method, path, data))
                return data
            return super().request(method, path, data)
    api = MissingLabels()
    notifications.synchronize(snapshot(evidence), api, lambda _: None)
    created = [call[2]["name"] for call in api.calls if call[:2] == ("POST", "labels")]
    assert set(created) == set(notifications.LABELS) and len(api.issues) == 1


def test_branch_advance_during_processing_prevents_write(evidence: Path) -> None:
    class AdvancingBranch(FakeGitHub):
        def pages(self, resource, **parameters):
            result = super().pages(resource, **parameters)
            self.head = "b" * 40
            return result
    api = AdvancingBranch()
    with pytest.raises(ReportError, match="Branch advanced"):
        notifications.synchronize(snapshot(evidence), api, lambda _: None)
    assert not any(call[0] in {"POST", "PATCH"} for call in api.calls)


def fixed_snapshot(root: Path) -> dict:
    update_status(root, "gate", decision="PASS")
    write_json(folder(root, "container") / "trivy.json", report([]))
    path = folder(root, "container") / "sbom.cdx.json"
    bom = load_json(path)
    bom["components"][-1].update(version="2.0", purl="pkg:deb/debian/example@2.0?arch=amd64")
    write_json(path, bom)
    seal(root)
    return snapshot(root, "success")


def test_specific_remediation_closes_only_matching_bot_issue(evidence: Path) -> None:
    api, actions = FakeGitHub(), []
    data = snapshot(evidence)
    notifications.synchronize(data, api, actions.append)
    unrelated = deepcopy(api.issues[0])
    unrelated.update(number=99, body="Unrelated issue", user={"login": "human", "type": "User"})
    api.issues.append(unrelated)
    clean = fixed_snapshot(evidence)
    assert notifications.remediation_matches(only_finding(data), clean)
    notifications.synchronize(clean, api, actions.append)
    assert api.issues[0]["state"] == "closed" and api.issues[1]["state"] == "open"
    assert actions[-1]["action"] == "closed-verified-remediation"
    assert "Verified remediation" in api.issues[0]["body"]
    count = len(actions)
    notifications.synchronize(clean, api, actions.append)
    assert len(actions) == count


@pytest.mark.parametrize("reason", ["gate-error", "scan-error", "sbom-error", "present-lower-severity", "coverage-missing",
                                    "package-absent", "wrong-package", "wrong-ecosystem", "unverified-version", "mixed-versions"])
def test_passing_pipeline_alone_never_proves_remediation(evidence: Path, reason: str) -> None:
    old = only_finding(snapshot(evidence))
    clean = fixed_snapshot(evidence)
    if reason == "gate-error":
        clean["gate_decision"] = "FAIL"
    elif reason in {"scan-error", "sbom-error"}:
        clean["verified"].remove("trivy" if reason == "scan-error" else "sbom")
    elif reason == "present-lower-severity":
        clean["observed"] = [notifications.fingerprint(old["scope"])]
    elif reason == "coverage-missing":
        clean["coverage"] = ["pypi"]
    elif reason == "package-absent":
        clean["inventory"] = []
    elif reason == "wrong-package":
        clean["inventory"][-1]["package"] = "other"
    elif reason == "wrong-ecosystem":
        clean["inventory"][-1]["ecosystem"] = "pypi"
    elif reason == "unverified-version":
        clean["inventory"][-1]["version"] = "3.0"
    else:
        clean["inventory"].append({"package": "example", "ecosystem": "deb", "version": "1.0"})
    assert not notifications.remediation_matches(old, clean)


def test_secrets_never_auto_close(evidence: Path) -> None:
    item = notifications.secret_findings([{"RuleID": "x", "File": "file", "StartLine": 1}], "gitleaks-dir", "main")[0]
    assert not notifications.remediation_matches(item, fixed_snapshot(evidence))


def test_stale_run_does_not_write_issues(evidence: Path) -> None:
    api, actions = FakeGitHub(), []
    api.head = "b" * 40
    notifications.synchronize(snapshot(evidence), api, actions.append)
    assert actions == [{"action": "skipped-stale-run"}] and not api.issues
    assert all(call[0] == "GET" for call in api.calls)


def test_duplicate_managed_issues_stop_mutations(evidence: Path) -> None:
    api = FakeGitHub()
    data = snapshot(evidence)
    notifications.synchronize(data, api, lambda _: None)
    api.issues.append({**deepcopy(api.issues[0]), "number": 22})
    count = len(api.calls)
    with pytest.raises(ReportError, match="Duplicate managed"):
        notifications.synchronize(data, api, lambda _: None)
    assert all(call[0] in {"GET", "LIST"} for call in api.calls[count:])


@pytest.mark.parametrize("alter", ["human", "pr", "label", "marker", "scope", "two-markers"])
def test_unrelated_or_forged_issue_not_managed(evidence: Path, alter: str) -> None:
    api = FakeGitHub()
    notifications.synchronize(snapshot(evidence), api, lambda _: None)
    issue = api.issues[0]
    if alter == "human":
        issue["user"]["login"] = "human"
    elif alter == "pr":
        issue["pull_request"] = {}
    elif alter == "label":
        issue["labels"] = []
    elif alter == "marker":
        issue["body"] = "Unrelated"
    elif alter == "scope":
        issue["body"] = issue["body"].replace('"package":"example"', '"package":"other"')
    else:
        issue["body"] *= 2
    assert notifications.managed_finding(issue) is None


def test_api_failure_is_reported_and_not_silenced(evidence: Path) -> None:
    api, actions = FakeGitHub(), []
    data = snapshot(evidence)
    notifications.synchronize(data, api, actions.append)
    only_finding(data)["installed_versions"] = ["1.1"]
    api.fail_patch = True
    with pytest.raises(ReportError, match="403"):
        notifications.synchronize(data, api, actions.append)
    assert len(actions) == 1


@pytest.mark.parametrize("error", [HTTPError("url", 403, "SECRET-RESPONSE", {}, None), URLError("SECRET-RESPONSE")])
def test_rest_errors_never_echo_response_or_token(error: Exception) -> None:
    class FailingOpener:
        def open(self, request, timeout):
            assert request.full_url.startswith("https://api.github.com/repos/" + notifications.REPOSITORY)
            assert request.headers["Authorization"] == "Bearer PRIVATE-TOKEN"
            assert timeout == 20
            raise error
    api = notifications.GitHub("PRIVATE-TOKEN")
    api.opener = FailingOpener()
    with pytest.raises(ReportError) as caught:
        api.request("GET", "issues")
    assert "SECRET-RESPONSE" not in str(caught.value) and "PRIVATE-TOKEN" not in str(caught.value)


def test_pagination_and_incomplete_dedup_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    api = notifications.GitHub("token")
    calls = []
    def get(method, path, data=None):
        calls.append(path)
        return [{}] * (100 if len(calls) == 1 else 1)
    monkeypatch.setattr(api, "request", get)
    assert len(api.pages("issues", state="all")) == 101
    assert "page=2" in calls[1] and "state=all" in calls[1]
    monkeypatch.setattr(api, "request", lambda *args, **kwargs: [{}] * 100)
    with pytest.raises(ReportError, match="pagination limit"):
        api.pages("issues")


def test_main_preserves_partial_actions_on_error(evidence: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from scripts import evidence as evidence_module
    write_json(evidence / "security/tools.json", load_json(Path("security/tools.json")))
    monkeypatch.chdir(evidence)
    monkeypatch.setattr(evidence_module, "ROOT", evidence)
    monkeypatch.setenv("GATE_RESULT", "failure")
    monkeypatch.setenv("GITHUB_TOKEN", "PRIVATE-TOKEN")
    data = snapshot(evidence)
    monkeypatch.setattr(notifications, "collect_snapshot", lambda *args: data)
    def fail_after_create(snapshot, api, record):
        record({"action": "created", "issue_number": 42})
        raise ReportError("GitHub API HTTP 403")
    monkeypatch.setattr(notifications, "synchronize", fail_after_create)
    assert notifications.main() == 1
    result = load_json(evidence / "reports/notifications/notifications.json")
    assert result["actions"] == [{"action": "created", "issue_number": 42}]
    status = load_json(evidence / "reports/notifications/status.json")
    assert status["decision"] == "FAIL"
    assert "PRIVATE-TOKEN" not in json.dumps(result) + json.dumps(status)


def test_workflow_permissions_and_release_dependency_are_preserved() -> None:
    workflow = yaml.load(Path(".github/workflows/devsecops.yml").read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    for name, job in jobs.items():
        if name != "security-notification":
            assert "issues" not in job.get("permissions", {})
    notify = jobs["security-notification"]
    assert notify["permissions"] == {"contents": "read", "issues": "write"}
    assert notify["needs"] == ["security-gate"]
    condition = notify["if"]
    for required in ("!cancelled()", "github.event_name == 'push'", "github.ref == 'refs/heads/main'",
                     "github.ref == 'refs/heads/demo/trivy-security-gate'", notifications.REPOSITORY):
        assert required in condition
    assert jobs["publish-sign"]["needs"] == ["security-gate"]
    assert "needs.security-gate.outputs.decision == 'PASS'" in jobs["publish-sign"]["if"]
    assert not any("continue-on-error" in step for step in notify["steps"])
