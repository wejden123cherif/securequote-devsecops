"""Synthetic CD evidence and mocked APIs/commands; never access a VM or registry."""

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
import zipfile

import pytest
import yaml

from scripts import deploy as cd

ROOT = Path(__file__).resolve().parents[1]


def encoded(data) -> bytes:
    return json.dumps(data, sort_keys=True).encode()


def archive(files: dict) -> bytes:
    data = {name: encoded(value) for name, value in files.items()}
    data["checksums.json"] = encoded({name: hashlib.sha256(body).hexdigest() for name, body in data.items()})
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as output:
        for name, body in data.items():
            output.writestr(name, body)
    return buffer.getvalue()


def run(number=10, identifier=1001, commit="c" * 40) -> dict:
    return {"id": identifier, "run_number": number, "run_attempt": 1, "workflow_id": 456,
            "path": cd.WORKFLOW, "repository": {"id": 123, "full_name": cd.REPOSITORY},
            "head_repository": {"id": 123, "full_name": cd.REPOSITORY}, "head_sha": commit,
            "head_branch": "main", "event": "push", "status": "completed", "conclusion": "success",
            "created_at": datetime.now(timezone.utc).isoformat()}


class FakeAPI:
    def __init__(self):
        self.head = "c" * 40
        self.runs, self.artifacts, self.archives, self.manifests = {}, {}, {}, {}
        self.failed_job = False
        self.calls = []
        self.deployments, self.statuses, self.posts = {}, {}, []
        self.add(run())

    def add(self, source):
        candidate = {"run_id": source["id"], "run_number": source["run_number"], "run_attempt": source["run_attempt"], "commit": source["head_sha"]}
        image_id = "sha256:" + hashlib.sha256(str(source["id"]).encode()).hexdigest()
        manifest = encoded({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": image_id},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]})
        image = cd.REGISTRY + "@sha256:" + hashlib.sha256(manifest).hexdigest()
        context = {"commit": candidate["commit"], "run_id": str(candidate["run_id"]), "run_attempt": "1", "event": "push", "ref": "refs/heads/main"}
        publication = {"context": context, "state": "SIGNED_AND_VERIFIED", "image_id": image_id,
                       "digest_reference": image, "tag": cd.REGISTRY + ":sha-" + candidate["commit"],
                       "identity": cd.IDENTITY, "issuer": cd.ISSUER,
                       "publication_status": "PASS", "signing_status": "PASS", "verification_status": "PASS"}
        files = {"publication.json": publication, "cosign-verification.json": [{"critical": {
                    "image": {"docker-manifest-digest": image.split("@")[1]}, "identity": {"docker-reference": cd.REGISTRY}}}],
                 "status.json": {"schema_version": 1, "job": "release", "decision": "PASS", "context": context,
                                 "controls": {"publish-sign-verify": {"status": "PASS", **publication}}}}
        payload = archive(files)
        artifact = {"id": source["id"] + 20, "expired": False, "name": "release-verification-1",
                    "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
                    "workflow_run": {"id": source["id"], "head_sha": candidate["commit"], "head_branch": "main", "repository_id": 123, "head_repository_id": 123}}
        self.runs[source["id"]] = deepcopy(source)
        self.artifacts[source["id"]] = [artifact]
        self.archives[artifact["id"]] = payload
        self.manifests[image] = manifest
        return {**candidate, "image": image, "image_id": image_id, "artifact_id": artifact["id"], "artifact_digest": artifact["digest"]}

    def api(self, path):
        self.calls.append(path)
        if re.fullmatch(r"/deployments/\d+", path):
            return deepcopy(self.deployments[int(path.rsplit("/", 1)[1])])
        if path == "":
            return {"id": 123, "full_name": cd.REPOSITORY, "default_branch": "main", "archived": False}
        if path == "/actions/workflows/456":
            return {"id": 456, "path": cd.WORKFLOW, "name": "SecureQuote DevSecOps", "state": "active"}
        if path == "/branches/main":
            return {"commit": {"sha": self.head}}
        if "/workflows/456/runs?" in path:
            return {"workflow_runs": list(self.runs.values())}
        if re.fullmatch(r"/actions/runs/\d+", path):
            return deepcopy(self.runs[int(path.rsplit("/", 1)[1])])
        if path.startswith("/compare/"):
            return {"status": "ahead"}
        raise AssertionError(path)

    def deployment_rows(self, path):
        if path.startswith("/deployments?"):
            return deepcopy(list(self.deployments.values()))
        return deepcopy(self.statuses.get(int(path.split("/")[2]), []))

    def deployment_post(self, path, body):
        self.posts.append((path, deepcopy(body)))
        if path == "/deployments":
            identifier = len(self.deployments) + 1
            row = {"id": identifier, "sha": body["ref"], **deepcopy(body)}
            self.deployments[identifier] = row
        else:
            rows = self.statuses.setdefault(int(path.split("/")[2]), [])
            row = {"id": len(rows) + 1, **deepcopy(body)}
            rows.append(row)
        return deepcopy(row)

    def pages(self, path, key):
        identifier = int(path.split("/")[3])
        if key == "artifacts":
            return deepcopy(self.artifacts[identifier])
        return [{"name": name, "run_id": identifier, "head_sha": self.runs[identifier]["head_sha"],
                 "status": "completed", "conclusion": "failure" if self.failed_job else "success"} for name in cd.REQUIRED_JOBS]

    def archive(self, item):
        return self.archives[item["id"]]

    def image_manifest(self, image):
        return self.manifests[image]


class FakeKube:
    def __init__(self, template):
        self.live = deepcopy(template)
        self.live["spec"]["template"]["spec"]["containers"][0]["image"] = cd.REGISTRY + "@sha256:" + "b" * 64
        self.live["metadata"].update(resourceVersion="1", generation=1, uid="deployment-id")
        self.writes = []
        self.failed_images = set()
        self.reject = False
        self.signature_failed = False
        self.enforce = True
        self.signatures = []

    def identity(self):
        return None

    def get(self, resource, name):
        assert (resource, name) == ("deployment", "securequote")
        return deepcopy(self.live)

    def admission(self, document):
        cd.require(self.enforce, "KYVERNO_ENFORCEMENT_NOT_PROVEN")

    def verify_signature(self, release):
        self.signatures.append(release["run_id"])
        cd.require(not self.signature_failed, "SIGNATURE_VERIFICATION_FAILED")

    def healthy(self, release, wait=False):
        cd.require(release["image"] not in self.failed_images, "HEALTH_CHECK_FAILED")
        cd.require(cd.deployment_image(self.live) == release["image"], "DEPLOYED_DIGEST_MISMATCH")

    def k(self, *args, body):
        assert args == ("replace", "-f", "-")
        cd.require(not self.reject, "ADMISSION_REJECTED")
        self.writes.append(deepcopy(body))
        self.live = deepcopy(body)
        self.live["metadata"].update(generation=len(self.writes) + 1, uid="deployment-id", resourceVersion=str(len(self.writes) + 1))


@pytest.fixture
def setup(tmp_path):
    manifests = tmp_path / "k8s"
    manifests.mkdir()
    original = (ROOT / "k8s/deployment.yaml").read_text(encoding="utf-8")
    (manifests / "deployment.yaml").write_text(original, encoding="utf-8")
    config = cd.Config(123, 456, manifests, tmp_path / "state", tmp_path / "kubeconfig")
    api = FakeAPI()
    kube = FakeKube(yaml.safe_load(original))
    return config, api, kube, cd.Agent(config, api, kube)


def test_success_and_duplicate_release(setup):
    config, api, kube, agent = setup
    original = (config.manifests / "deployment.yaml").read_bytes()
    result = agent.tick()
    assert result["status"] == "DEPLOYED" and result["signature_verification"] == "PASS"
    assert result["release"]["run_id"] == 1001 and result["release"]["commit"] == api.head
    assert len(kube.writes) == 1
    assert agent.tick()["status"] == "ALREADY_DEPLOYED" and len(kube.writes) == 1
    assert original == (config.manifests / "deployment.yaml").read_bytes()
    assert len(list((config.state_dir / "evidence").glob("*.json"))) == 2


def test_github_deployment_lifecycle_and_restart_deduplication(setup):
    config, api, kube, agent = setup
    result = agent.tick()
    record = api.deployments[1]
    assert record["ref"] == record["sha"] == api.head
    assert record["environment"] == "minikube" and record["auto_merge"] is False
    assert record["required_contexts"] == []  # Agent checks exact attempt-specific jobs.
    assert record["payload"]["image"] == result["release"]["image"]
    assert record["payload"]["workflow_url"] == f"https://github.com/{cd.REPOSITORY}/actions/runs/1001"
    assert [s["state"] for s in api.statuses[1]] == ["pending", "in_progress", "success"]
    assert all(s["auto_inactive"] is False for s in api.statuses[1])
    before = deepcopy(api.posts)
    restarted = cd.Agent(config, api, kube)
    assert restarted.tick()["status"] == "ALREADY_DEPLOYED"
    assert api.posts == before and len(kube.writes) == 1
    report = result["github_deployments"][0]
    assert report["deployment_id"] == 1 and report["reporting_status"] == "DELIVERED"
    assert report["desired_state"] == "success" and report["error"] is None


def test_github_failed_rollout_remains_failure_after_verified_rollback(setup):
    _, api, kube, agent = setup
    previous = prepare_previous(api, kube, agent)
    release = agent.approve(1001, require_head=True)
    kube.failed_images.add(release["image"])
    result = agent.tick()
    assert result["status"] == "FAILED" and result["rollback_status"] == "SUCCEEDED"
    assert agent.state["last_success"] == previous and agent.state["failed"] == release
    assert [s["state"] for s in api.statuses[1]] == ["pending", "in_progress", "failure"]
    assert "success" not in [s["state"] for s in api.statuses[1]]


def test_github_admission_preflight_error_is_not_deployment_success(setup):
    _, api, kube, agent = setup
    kube.enforce = False
    with pytest.raises(cd.DeploymentError, match="KYVERNO_ENFORCEMENT_NOT_PROVEN"):
        agent.tick()
    assert not kube.writes
    assert [s["state"] for s in api.statuses[1]] == ["pending", "error"]


@pytest.mark.parametrize("mode", ["read", "create", "status"])
def test_reporting_outage_never_rolls_back_or_redeploys_healthy_app(setup, monkeypatch, mode):
    config, api, kube, agent = setup
    original_rows, original_post = api.deployment_rows, api.deployment_post
    def rows(path):
        if mode == "read":
            raise cd.DeploymentError("NETWORK_UNAVAILABLE")
        return original_rows(path)
    def post(path, body):
        if (mode == "create" and path == "/deployments") or (mode == "status" and path.endswith("/statuses")):
            raise cd.ReportingRejected(429, {})
        return original_post(path, body)
    monkeypatch.setattr(api, "deployment_rows", rows)
    monkeypatch.setattr(api, "deployment_post", post)
    result = agent.tick()
    assert result["status"] == "DEPLOYED" and result["health"] == "PASS"
    assert result["github_deployments"][0]["reporting_status"] == "PENDING"
    assert len(kube.writes) == 1 and not agent.state.get("failed") and not agent.state.get("pending")
    monkeypatch.setattr(api, "deployment_rows", original_rows)
    monkeypatch.setattr(api, "deployment_post", original_post)
    for entry in agent.state["github_deployments"].values(): entry.pop("retry_at", None)
    agent.save()
    result = cd.Agent(config, api, kube).tick()
    assert result["status"] == "ALREADY_DEPLOYED" and len(kube.writes) == 1
    assert result["github_deployments"][0]["reporting_status"] == "DELIVERED"
    assert len(api.deployments) == 1


@pytest.mark.parametrize("path_suffix", ["create", "status"])
def test_lost_post_response_recovers_remote_record_without_duplicate(setup, monkeypatch, path_suffix):
    config, api, kube, agent = setup
    original = api.deployment_post
    lost = []
    def post(path, body):
        result = original(path, body)
        if not lost and ((path_suffix == "create" and path == "/deployments") or
                         (path_suffix == "status" and path.endswith("/statuses"))):
            lost.append(True)
            raise cd.DeploymentError("REPORT_WRITE_UNCERTAIN")
        return result
    monkeypatch.setattr(api, "deployment_post", post)
    assert agent.tick()["status"] == "DEPLOYED"
    result = cd.Agent(config, api, kube).tick()
    assert result["github_deployments"][0]["reporting_status"] == "DELIVERED"
    assert len(api.deployments) == 1
    assert [s["state"] for s in api.statuses[1]] == ["pending", "in_progress", "success"]
    assert len(kube.writes) == 1


def test_ambiguous_create_without_visible_record_holds_reporting_only(setup, monkeypatch):
    _, api, kube, agent = setup
    calls = []
    def lost(path, body):
        calls.append(path)
        raise cd.DeploymentError("REPORT_WRITE_UNCERTAIN")
    monkeypatch.setattr(api, "deployment_post", lost)
    assert agent.tick()["status"] == "DEPLOYED"
    result = agent.tick()
    assert result["status"] == "ALREADY_DEPLOYED" and len(kube.writes) == 1
    assert calls == ["/deployments"] and not api.deployments
    assert result["github_deployments"][0]["error"] == "REPORT_CREATE_UNCERTAIN_REQUIRES_REVIEW"


def test_reporting_retries_honor_rate_limit_without_sleep_or_deploy_retry(setup, monkeypatch):
    _, api, kube, agent = setup
    clock = [1000.0]
    monkeypatch.setattr(cd.time, "time", lambda: clock[0])
    original = api.deployment_post
    attempts = []
    def limited(path, body):
        attempts.append(path)
        raise cd.ReportingRejected(429, {"Retry-After": "120", "X-RateLimit-Reset": "1180"})
    monkeypatch.setattr(api, "deployment_post", limited)
    assert agent.tick()["status"] == "DEPLOYED"
    clock[0] = 1179
    assert agent.tick()["status"] == "ALREADY_DEPLOYED" and attempts == ["/deployments"]
    clock[0] = 1180
    monkeypatch.setattr(api, "deployment_post", original)
    assert agent.tick()["github_deployments"][0]["reporting_status"] == "DELIVERED"
    assert len(kube.writes) == 1


def test_check_only_never_flushes_existing_outbox_or_creates_records(setup):
    config, api, kube, agent = setup
    release = agent.approve(1001, require_head=True)
    agent.reporter.queue(release, "pending")
    before = agent.path.read_bytes()
    assert agent.tick(check_only=True)["status"] == "READY_FOR_REVIEW"
    assert agent.path.read_bytes() == before and not api.posts and not kube.writes
    assert not cd.Agent(config, api, kube).tick(check_only=True)["github_deployments"][0]["deployment_id"]


def test_interrupted_mutation_recovers_health_before_reporting_success(setup):
    config, api, kube, agent = setup
    release = agent.approve(1001, require_head=True)
    document = cd.render(config, release, kube.live)
    agent.state.update(highwater=release, pending={"release": release, "previous": None, "deployment_uid": "deployment-id"})
    agent.reporter.queue(release, "pending")
    agent.reporter.queue(release, "in_progress")
    kube.k("replace", "-f", "-", body=document)
    result = cd.Agent(config, api, kube).tick()
    assert result["status"] == "RECOVERED" and result["health"] == "PASS"
    assert len(kube.writes) == 1 and [s["state"] for s in api.statuses[1]] == ["pending", "in_progress", "success"]


def test_outgoing_reporting_is_allowlisted_and_sanitizes_arbitrary_errors(setup, monkeypatch):
    _, api, kube, agent = setup
    def fail(path, body):
        raise RuntimeError("private-token https://10.0.0.1:8443 PRIVATE-RAW-LOG")
    monkeypatch.setattr(api, "deployment_post", fail)
    result = agent.tick()
    assert result["status"] == "DEPLOYED" and len(kube.writes) == 1
    assert result["github_deployments"][0]["error"] == "REPORT_CREATE_UNCERTAIN_REQUIRES_REVIEW"
    assert not any(word in json.dumps(result) for word in ("private-token", "10.0.0.1", "PRIVATE-RAW-LOG"))
    entry = next(iter(agent.state["github_deployments"].values()))
    payload = agent.reporter.payload(agent.reporter.key(result["release"]), entry)
    assert set(payload) == {"agent", "key", "commit", "run_id", "run_attempt", "image", "timestamp", "workflow_url"}


@pytest.mark.parametrize("field,value", [("sha", "d" * 40), ("environment", "production"), ("ref", "main"), ("payload", {})])
def test_remote_deployment_id_cannot_be_rebound(setup, field, value):
    _, api, _, agent = setup
    release = agent.tick()["release"]
    entry = agent.reporter.entry(release)
    agent.reporter.queue(release, "error")
    api.deployments[1][field] = value
    agent.reporter.flush()
    assert entry["error"] == "REPORT_RECORD_MISMATCH"
    assert api.statuses[1][-1]["state"] == "success"


@pytest.mark.parametrize("status", [401, 403, 422, 429, 500, 503])
def test_deployment_post_is_single_attempt_and_sanitized(monkeypatch, status):
    from urllib.error import HTTPError
    api = cd.GitHub("synthetic-credential")
    calls = []
    def fail(request, timeout):
        calls.append(request)
        raise HTTPError(request.full_url, status, "PRIVATE-RAW-LOG", {"Retry-After": "120"}, None)
    monkeypatch.setattr(api.opener, "open", fail)
    with pytest.raises(cd.DeploymentError) as caught:
        api.deployment_post("/deployments", {"ref": "c" * 40})
    assert len(calls) == 1 and "PRIVATE" not in str(caught.value)
    assert calls[0].get_method() == "POST" and calls[0].full_url == f"https://api.github.com/repos/{cd.REPOSITORY}/deployments"
    assert isinstance(caught.value, cd.ReportingRejected) == (status < 500)


@pytest.mark.parametrize("path", ["https://attacker.invalid", "/issues", "/deployments/../statuses", "/deployments/0/statuses"])
def test_deployment_writes_cannot_target_other_api_paths(path):
    with pytest.raises(cd.DeploymentError, match="INVALID_DEPLOYMENT_PATH"):
        cd.GitHub("synthetic-credential").deployment_post(path, {})


def test_success_is_not_queued_until_runtime_health_validation(setup, monkeypatch):
    _, api, kube, agent = setup
    original = kube.healthy
    def healthy(release, wait=False):
        assert all(row["state"] != "success" for row in api.statuses[1])
        assert agent.reporter.entry(release)["events"][-1]["state"] == "in_progress"
        original(release, wait=wait)
    monkeypatch.setattr(kube, "healthy", healthy)
    assert agent.tick()["status"] == "DEPLOYED"
    assert api.statuses[1][-1]["state"] == "success"


def test_reporting_outage_does_not_mask_failed_deployment(setup, monkeypatch):
    _, api, kube, agent = setup
    kube.reject = True
    def unavailable(path):
        raise cd.DeploymentError("NETWORK_UNAVAILABLE")
    monkeypatch.setattr(api, "deployment_rows", unavailable)
    result = agent.tick()
    assert result["status"] == "FAILED" and result["error"] == "ADMISSION_REJECTED"
    assert agent.state["failed"] and result["github_deployments"][0]["desired_state"] == "failure"
    assert result["github_deployments"][0]["reporting_status"] == "PENDING"


def test_explicit_reviewed_retry_reuses_record_and_appends_lifecycle(setup):
    _, api, kube, agent = setup
    kube.reject = True
    assert agent.tick()["status"] == "FAILED"
    before = deepcopy(api.posts)
    with pytest.raises(cd.DeploymentError, match="FAILED_RELEASE_REQUIRES_REVIEW"):
        agent.tick()
    assert api.posts == before
    kube.reject = False
    assert agent.tick(retry_failed=True)["status"] == "DEPLOYED"
    assert len(api.deployments) == 1
    assert [s["state"] for s in api.statuses[1]] == ["pending", "in_progress", "failure", "pending", "in_progress", "success"]


def test_reporting_cannot_advance_main_between_final_check_and_mutation(setup, monkeypatch):
    _, api, kube, agent = setup
    original = api.deployment_post
    def advance(path, body):
        result = original(path, body)
        if body.get("state") == "in_progress": api.head = "e" * 40
        return result
    monkeypatch.setattr(api, "deployment_post", advance)
    with pytest.raises(cd.DeploymentError, match="RELEASE_ADVANCED_DURING_CHECKS"):
        agent.tick()
    assert not kube.writes and not agent.state.get("pending")
    assert api.statuses[1][-1]["state"] == "error"


def test_successful_reporting_retries_even_when_main_has_no_eligible_release(setup, monkeypatch):
    _, api, kube, agent = setup
    original = api.deployment_rows
    def unavailable(path): raise cd.DeploymentError("NETWORK_UNAVAILABLE")
    monkeypatch.setattr(api, "deployment_rows", unavailable)
    assert agent.tick()["status"] == "DEPLOYED"
    api.head = "e" * 40
    monkeypatch.setattr(api, "deployment_rows", original)
    result = agent.tick()
    assert result["status"] == "NO_ELIGIBLE_RELEASE" and len(kube.writes) == 1
    assert result["github_deployments"][0]["reporting_status"] == "DELIVERED"


def test_error_evidence_after_lock_release_does_not_retry_reporting(setup, monkeypatch):
    _, api, _, agent = setup
    release = agent.approve(1001, require_head=True)
    agent.reporter.queue(release, "pending")
    def forbidden(): pytest.fail("Reporting must remain inside the deployment lock")
    monkeypatch.setattr(agent.reporter, "flush", forbidden)
    assert agent.evidence("ERROR", release, flush_reporting=False)["status"] == "ERROR"
    assert not api.posts


def test_reporting_budget_defers_without_consuming_create_intent(setup, monkeypatch):
    _, api, _, agent = setup
    release = agent.approve(1001, require_head=True)
    agent.reporter.queue(release, "pending")
    agent.reporter.deadline = 1
    monkeypatch.setattr(cd.time, "monotonic", lambda: 2)
    agent.reporter.flush()
    assert not api.posts and agent.reporter.entry(release)["creation"] == "ready"
    agent.reporter.deadline = 3
    agent.reporter.flush()
    assert len(api.deployments) == 1


@pytest.mark.parametrize("status,headers", [(429, {"Retry-After": "120"}),
    (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "2000"})])
def test_read_rate_limits_do_not_retry_immediately(monkeypatch, status, headers):
    from urllib.error import HTTPError
    api = cd.GitHub("synthetic-credential")
    attempts = []
    monkeypatch.setattr(cd.time, "time", lambda: 1000)
    def limited(request, timeout):
        attempts.append(request)
        raise HTTPError(request.full_url, status, "PRIVATE-RAW-LOG", headers, None)
    monkeypatch.setattr(api.opener, "open", limited)
    with pytest.raises(cd.ReportingRejected) as caught:
        api.deployment_rows("/deployments")
    assert len(attempts) == 1 and caught.value.retry_at > 1060


def test_status_timeout_without_remote_match_is_not_reposted(setup, monkeypatch):
    _, api, kube, agent = setup
    original = api.deployment_post
    attempts = []
    def lost(path, body):
        if path.endswith("/statuses"):
            attempts.append(path)
            raise cd.DeploymentError("REPORT_WRITE_UNCERTAIN")
        return original(path, body)
    monkeypatch.setattr(api, "deployment_post", lost)
    assert agent.tick()["status"] == "DEPLOYED"
    result = agent.tick()
    assert result["status"] == "ALREADY_DEPLOYED" and len(kube.writes) == 1
    assert len(attempts) == 1 and len(api.deployments) == 1
    assert result["github_deployments"][0]["error"] == "REPORT_STATUS_UNCERTAIN_REQUIRES_REVIEW"


@pytest.mark.parametrize("fault", ["failed-ci", "failed-signature", "stale"])
def test_ineligible_release_cannot_create_github_deployment(setup, fault):
    _, api, kube, agent = setup
    if fault == "failed-ci": api.failed_job = True
    elif fault == "failed-signature": kube.signature_failed = True
    else: api.runs[1001]["created_at"] = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    with pytest.raises(cd.DeploymentError): agent.tick()
    assert not api.posts and not kube.writes and not agent.state.get("github_deployments")


@pytest.mark.parametrize("transport", ["timeout", "invalid-json", "wrong-status"])
def test_post_transport_or_malformed_response_is_uncertain(monkeypatch, transport):
    api = cd.GitHub("synthetic-credential")
    calls = []
    @contextmanager
    def response(request, timeout):
        calls.append(request)
        if transport == "timeout": raise TimeoutError("PRIVATE-RAW-LOG")
        yield SimpleNamespace(status=201 if transport == "invalid-json" else 202, read=lambda size: b'{bad-json')
    monkeypatch.setattr(api.opener, "open", response)
    with pytest.raises(cd.DeploymentError, match="REPORT_WRITE_UNCERTAIN"):
        api.deployment_post("/deployments", {})
    assert len(calls) == 1


@pytest.mark.parametrize("value", [None, "", cd.REGISTRY + ":latest", cd.REGISTRY + "@sha256:abc",
    "ghcr.io/other/image@sha256:" + "a" * 64, cd.REGISTRY + ":sha256-" + "a" * 64 + ".sig",
    cd.REGISTRY + "@sha256:" + "A" * 64])
def test_invalid_application_digest(value):
    with pytest.raises(cd.DeploymentError):
        cd.approved_image(value)


@pytest.mark.parametrize(("field", "value"), [("event", "pull_request"), ("head_branch", "feature"),
    ("conclusion", "failure"), ("status", "in_progress"), ("workflow_id", 999), ("head_sha", "invalid"),
    ("run_attempt", True), ("path", ".github/workflows/other.yml"), ("created_at", "not-a-date")])
def test_ineligible_ci_records(setup, field, value):
    config, _, _, _ = setup
    source = run(); source[field] = value
    with pytest.raises(cd.DeploymentError):
        cd.validate_run(source, config)


def test_failed_job_never_deploys(setup):
    _, api, kube, agent = setup
    api.failed_job = True
    with pytest.raises(cd.DeploymentError, match="REQUIRED_JOB_FAILED"):
        agent.tick()
    assert not kube.writes


def test_failed_signature_never_deploys(setup):
    _, _, kube, agent = setup
    kube.signature_failed = True
    with pytest.raises(cd.DeploymentError, match="SIGNATURE_VERIFICATION_FAILED"):
        agent.tick()
    assert not kube.writes and agent.signature_verification == "ERROR"


def test_stale_release_and_repository_substitution(setup):
    config, api, kube, agent = setup
    api.runs[1001]["created_at"] = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    with pytest.raises(cd.DeploymentError, match="STALE_RELEASE"):
        agent.tick()
    source = run(); source["head_repository"]["id"] = 999
    with pytest.raises(cd.DeploymentError, match="REPOSITORY_IDENTITY_MISMATCH"):
        cd.validate_run(source, config)
    assert not kube.writes


def test_old_success_does_not_replace_failed_or_pending_main(setup):
    _, api, kube, agent = setup
    api.head = "e" * 40
    assert agent.tick()["status"] == "NO_ELIGIBLE_RELEASE"
    assert not kube.writes


def test_highwater_and_advance_during_verification(setup, monkeypatch):
    _, api, kube, agent = setup
    agent.state["highwater"] = {"run_number": 20, "run_attempt": 1, "run_id": 9999}
    with pytest.raises(cd.DeploymentError, match="STALE_RELEASE"):
        agent.tick()
    agent.state.pop("highwater")
    def advance(release):
        api.head = "e" * 40
    monkeypatch.setattr(kube, "verify_signature", advance)
    with pytest.raises(cd.DeploymentError, match="RELEASE_ADVANCED_DURING_CHECKS"):
        agent.tick()
    assert not kube.writes


def test_check_only_and_missing_kyverno(setup):
    _, _, kube, agent = setup
    assert agent.tick(check_only=True)["status"] == "READY_FOR_REVIEW" and not kube.writes
    assert not agent.state.get("highwater")
    kube.enforce = False
    with pytest.raises(cd.DeploymentError, match="KYVERNO_ENFORCEMENT_NOT_PROVEN"):
        agent.tick()
    assert not kube.writes


def test_rejected_deployment_requires_review(setup):
    _, _, kube, agent = setup
    kube.reject = True
    result = agent.tick()
    assert result["status"] == "FAILED" and result["error"] == "ADMISSION_REJECTED"
    assert not kube.writes and agent.state.get("failed")
    with pytest.raises(cd.DeploymentError, match="FAILED_RELEASE_REQUIRES_REVIEW"):
        agent.tick()


def prepare_previous(api, kube, agent):
    api.add(run(number=9, identifier=1000, commit="a" * 40))
    previous = agent.approve(1000, require_head=False)
    agent.state["last_success"] = previous
    kube.live["spec"]["template"]["spec"]["containers"][0]["image"] = previous["image"]
    return previous


def test_failed_rollout_verifies_and_restores_previous(setup):
    _, api, kube, agent = setup
    previous = prepare_previous(api, kube, agent)
    candidate = agent.approve(1001, require_head=True)
    kube.failed_images.add(candidate["image"])
    result = agent.tick()
    assert result["status"] == "FAILED" and result["rollback_status"] == "SUCCEEDED"
    assert cd.deployment_image(kube.live) == previous["image"]
    assert agent.state["highwater"]["run_number"] == 10
    assert kube.signatures.count(1000) == 2  # Cached approval alone is insufficient.


def test_unverifiable_rollback_is_not_applied(setup, monkeypatch):
    _, api, kube, agent = setup
    previous = prepare_previous(api, kube, agent)
    candidate = agent.approve(1001, require_head=True)
    kube.failed_images.add(candidate["image"])
    original = kube.verify_signature
    def reject_previous(release):
        cd.require(release != previous, "SIGNATURE_VERIFICATION_FAILED")
        original(release)
    monkeypatch.setattr(kube, "verify_signature", reject_previous)
    result = agent.tick()
    assert result["rollback_status"] == "FAILED_REQUIRES_REVIEW" and len(kube.writes) == 1


def test_interrupted_deployment_is_recovered(setup):
    _, _, kube, agent = setup
    release = agent.approve(1001, require_head=True)
    document = cd.render(agent.config, release, kube.live)
    kube.k("replace", "-f", "-", body=document)
    agent.state.update(highwater=release, pending={"release": release, "previous": None, "deployment_uid": "deployment-id"})
    agent.save()
    result = cd.Agent(agent.config, agent.api, kube).tick()
    assert result["status"] == "RECOVERED" and len(kube.writes) == 1


@pytest.mark.parametrize("kind", ["path", "duplicate", "checksum", "symlink", "script"])
def test_hostile_artifact_rejected(kind):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as output:
        if kind == "path": output.writestr("../deploy.py", "pass")
        elif kind == "script": output.writestr("deploy.py", "pass")
        elif kind == "symlink":
            item = zipfile.ZipInfo("publication.json"); item.external_attr = 0o120777 << 16
            output.writestr(item, "/etc/passwd")
        elif kind == "duplicate":
            output.writestr("publication.json", "{}")
            with pytest.warns(UserWarning, match="Duplicate name"):
                output.writestr("publication.json", "{}")
        else:
            for name in ("status.json", "publication.json", "cosign-verification.json", "checksums.json"):
                output.writestr(name, "{}")
    with pytest.raises(cd.DeploymentError):
        cd.unpack_release(buffer.getvalue())


def test_signature_oci_artifact_is_not_an_application(setup):
    _, api, _, agent = setup
    release = agent.approve(1001, require_head=True)
    manifest = json.loads(api.manifests[release["image"]])
    manifest["artifactType"] = "application/vnd.dev.cosign.simplesigning.v1+json"
    body = encoded(manifest)
    release["image"] = cd.REGISTRY + "@sha256:" + hashlib.sha256(body).hexdigest()
    with pytest.raises(cd.DeploymentError, match="SIGNATURE_ARTIFACT_REJECTED"):
        cd.validate_application_manifest(body, release)


@pytest.mark.parametrize("kind", ["missing", "expired", "other-run", "duplicate"])
def test_release_artifact_selection_is_exact(setup, kind):
    _, api, kube, agent = setup
    if kind == "missing": api.artifacts[1001] = []
    elif kind == "expired": api.artifacts[1001][0]["expired"] = True
    elif kind == "other-run": api.artifacts[1001][0]["workflow_run"]["id"] = 1000
    else: api.artifacts[1001].append(deepcopy(api.artifacts[1001][0]))
    with pytest.raises(cd.DeploymentError):
        agent.tick()
    assert not kube.writes


@pytest.mark.parametrize("fault", ["audit", "rbac", "timeout"])
def test_admission_must_be_specific_kyverno_enforcement(setup, fault):
    config, _, kube, agent = setup
    release = agent.approve(1001, require_head=True)
    document = cd.render(config, release, kube.live)
    def runner(args, **kwargs):
        assert "--dry-run=server" in args
        if fault == "audit": return subprocess.CompletedProcess(args, 0, "accepted", "")
        return subprocess.CompletedProcess(args, 1, "", "Forbidden: insufficient RBAC" if fault == "rbac" else "kyverno webhook request timeout")
    with pytest.raises(cd.DeploymentError, match="KYVERNO_ENFORCEMENT_NOT_PROVEN"):
        cd.Kubernetes(config, runner).admission(document)


def test_admission_canaries_never_make_live_writes(setup):
    config, _, kube, agent = setup
    release = agent.approve(1001, require_head=True)
    document = cd.render(config, release, kube.live)
    observed = []
    def runner(args, **kwargs):
        assert "--dry-run=server" in args and "--validate=strict" in args
        body = json.loads(kwargs["input"])
        observed.append(body)
        pod = body["spec"]["template"]["spec"]
        c = pod["containers"][0]
        if pod["securityContext"]["runAsUser"] == 0: policy = "require-non-root"
        elif c["securityContext"]["privileged"]: policy = "disallow-privileged"
        elif "@" not in c["image"]: policy = "require-image-digest"
        elif "example.invalid" in c["image"]: policy = "restrict-registries"
        elif c["image"].endswith("0" * 64): policy = "verify-image-signature"
        else: return subprocess.CompletedProcess(args, 0, "accepted", "")
        return subprocess.CompletedProcess(args, 1, "", f'admission webhook "validate.kyverno.svc" denied the request: policy {policy}')
    cd.Kubernetes(config, runner).admission(document)
    assert len(observed) == 6
    assert all(d["metadata"]["name"] == d["metadata"]["namespace"] == "securequote" for d in observed)
    assert document == observed[-1]


@pytest.mark.parametrize("fault", [None, "exit", "digest", "empty"])
@pytest.mark.parametrize("reference", ["bare", "immutable"])
def test_cosign_exact_identity_issuer_and_payload(setup, fault, reference):
    config, _, _, agent = setup
    release = agent.approve(1001, require_head=True)
    def runner(args, **kwargs):
        assert args[args.index("--certificate-identity") + 1] == cd.IDENTITY
        assert args[args.index("--certificate-oidc-issuer") + 1] == cd.ISSUER
        assert not any("ignore" in a or "insecure" in a for a in args)
        digest = release["image"].split("@")[1] if fault != "digest" else "sha256:" + "f" * 64
        identity = cd.REGISTRY if reference == "bare" else release["image"]
        signatures = [] if fault == "empty" else [{"critical": {"image": {"docker-manifest-digest": digest}, "identity": {"docker-reference": identity}}}]
        return subprocess.CompletedProcess(args, 1 if fault == "exit" else 0, json.dumps(signatures), "PRIVATE-COMMAND-OUTPUT")
    if fault:
        with pytest.raises(cd.DeploymentError, match="SIGNATURE_VERIFICATION_FAILED") as caught:
            cd.Kubernetes(config, runner).verify_signature(release)
        assert "PRIVATE" not in str(caught.value)
    else:
        cd.Kubernetes(config, runner).verify_signature(release)


SIGNATURE_IMAGE = cd.REGISTRY + "@sha256:" + "a" * 64  # Synthetic, never pulled.


def signature_payload(reference=cd.REGISTRY, digest="sha256:" + "a" * 64):
    return [{"critical": {"identity": {"docker-reference": reference},
                          "image": {"docker-manifest-digest": digest}}}]


@pytest.mark.parametrize("reference", [cd.REGISTRY, SIGNATURE_IMAGE])
def test_signature_payload_supported_repository_forms(reference):
    cd.validate_signature_payload(signature_payload(reference), SIGNATURE_IMAGE)


@pytest.mark.parametrize("reference", [
    "ghcr.io/other/securequote-devsecops",
    "ghcr.io/other/securequote-devsecops@sha256:" + "a" * 64,
    cd.REGISTRY + "-other",
    cd.REGISTRY + ":main",
    cd.REGISTRY + "@sha256:" + "b" * 64,
])
def test_signature_payload_rejects_non_exact_reference(reference):
    with pytest.raises(cd.DeploymentError, match="^SIGNATURE_VERIFICATION_FAILED$"):
        cd.validate_signature_payload(signature_payload(reference), SIGNATURE_IMAGE)


@pytest.mark.parametrize("reference", [cd.REGISTRY, SIGNATURE_IMAGE])
def test_signature_payload_always_requires_exact_manifest_digest(reference):
    with pytest.raises(cd.DeploymentError, match="^SIGNATURE_VERIFICATION_FAILED$"):
        cd.validate_signature_payload(signature_payload(reference, "sha256:" + "b" * 64), SIGNATURE_IMAGE)


@pytest.mark.parametrize("payload", [
    None, [], {}, "not a decoded signature array", False, [None], [False], [[]], [{}],
    [{"critical": None}], [{"critical": []}], [{"critical": "malformed"}],
    [{"critical": {}}],
    [{"critical": {"image": None, "identity": {"docker-reference": cd.REGISTRY}}}],
    [{"critical": {"image": [], "identity": {"docker-reference": cd.REGISTRY}}}],
    [{"critical": {"image": {"docker-manifest-digest": "sha256:" + "a" * 64}, "identity": None}}],
    [{"critical": {"image": {"docker-manifest-digest": "sha256:" + "a" * 64}, "identity": []}}],
    signature_payload(reference=[]), signature_payload(digest=None),
])
def test_empty_or_malformed_signature_payload_is_a_controlled_failure(payload):
    with pytest.raises(cd.DeploymentError, match="^SIGNATURE_VERIFICATION_FAILED$"):
        cd.validate_signature_payload(payload, SIGNATURE_IMAGE)


@pytest.mark.parametrize("bad_image", [cd.REGISTRY, "example.invalid/image@sha256:" + "a" * 64])
def test_signature_validator_itself_requires_approved_image(bad_image):
    with pytest.raises(cd.DeploymentError, match="^INVALID_APPLICATION_IMAGE$"):
        cd.validate_signature_payload(signature_payload(), bad_image)


def test_every_signature_must_match_and_custom_evidence_code_is_preserved():
    valid = signature_payload(SIGNATURE_IMAGE) + signature_payload()
    cd.validate_signature_payload(valid, SIGNATURE_IMAGE)
    with pytest.raises(cd.DeploymentError, match="^RELEASE_SIGNATURE_EVIDENCE_INVALID$"):
        cd.validate_signature_payload(valid + signature_payload("example.invalid/image"),
                                      SIGNATURE_IMAGE, code="RELEASE_SIGNATURE_EVIDENCE_INVALID")


@pytest.mark.parametrize("reference", ["bare", "immutable"])
def test_release_artifact_accepts_both_verified_reference_forms(setup, reference):
    _, api, _, agent = setup
    artifact = api.artifacts[1001][0]
    with zipfile.ZipFile(io.BytesIO(api.archives[artifact["id"]])) as source:
        files = {name: json.loads(source.read(name)) for name in source.namelist() if name != "checksums.json"}
    image = files["publication.json"]["digest_reference"]
    files["cosign-verification.json"][0]["critical"]["identity"]["docker-reference"] = cd.REGISTRY if reference == "bare" else image
    payload = archive(files)
    api.archives[artifact["id"]] = payload
    artifact["digest"] = "sha256:" + hashlib.sha256(payload).hexdigest()
    assert agent.approve(1001, require_head=True)["image"] == image


@pytest.mark.parametrize("fault", [None, "ready", "runtime-digest", "health", "privileged", "other-owner", "port-name", "protocol", "deployment-drift"])
def test_real_runtime_validator(setup, monkeypatch, fault):
    config, _, fake, agent = setup
    release = agent.approve(1001, require_head=True)
    live = cd.render(config, release, fake.live)
    live["metadata"].update(uid="deployment-id", generation=1)
    live["status"] = {"observedGeneration": 1, "updatedReplicas": 2, "readyReplicas": 2, "availableReplicas": 2}
    rs = {"metadata": {"uid": "rs-id", "ownerReferences": [{"uid": "deployment-id", "controller": True}]},
          "spec": {"template": deepcopy(live["spec"]["template"])}}
    pods = [{"metadata": {"uid": str(i), "ownerReferences": [{"uid": "rs-id", "controller": True}]},
             "spec": deepcopy(live["spec"]["template"]["spec"]),
             "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                        "containerStatuses": [{"name": "securequote", "ready": True, "imageID": "docker-pullable://" + release["image"]}]}} for i in range(2)]
    if fault == "ready": live["status"]["readyReplicas"] = 1
    elif fault == "runtime-digest": pods[0]["status"]["containerStatuses"][0]["imageID"] = release["image_id"]
    elif fault == "privileged": pods[0]["spec"]["containers"][0]["securityContext"]["privileged"] = True
    elif fault == "other-owner": pods[0]["metadata"]["ownerReferences"][0]["uid"] = "other-deployment"
    service = yaml.safe_load((ROOT / "k8s/service.yaml").read_text())
    if fault == "port-name": service["spec"]["ports"][0]["name"] = "other"
    if fault == "protocol": service["spec"]["ports"][0]["protocol"] = "UDP"
    kube = cd.Kubernetes(config)
    def get(resource, name=None):
        return deepcopy({"deployment": live, "replicasets": {"items": [rs]}, "pods": {"items": pods}, "service": service}[resource])
    monkeypatch.setattr(kube, "get", get)
    calls = []
    def proxy(*args, **kwargs):
        calls.append(args)
        assert args == ("get", "--raw", cd.HEALTH_PROXY_PATH, "--request-timeout=5s")
        if fault == "deployment-drift": live["metadata"]["generation"] += 1
        return subprocess.CompletedProcess([], 0, json.dumps({"status": "unhealthy" if fault == "health" else "healthy"}), "")
    monkeypatch.setattr(kube, "k", proxy)
    if fault:
        with pytest.raises(cd.DeploymentError): kube.healthy(release)
    else:
        kube.healthy(release)
    assert len(calls) == (1 if fault in {None, "health", "deployment-drift"} else 0)


@pytest.mark.parametrize("transient_count", [0, 1, 3])
def test_named_service_proxy_health_retries_only_until_success(setup, transient_count):
    config, _, _, _ = setup
    calls, delays = [], []
    def runner(args, **kwargs):
        calls.append(args)
        assert args[-4:] == ["get", "--raw", "/api/v1/namespaces/securequote/services/securequote:http/proxy/health", "--request-timeout=5s"]
        assert kwargs["timeout"] == 10
        if len(calls) <= transient_count:
            return subprocess.CompletedProcess(args, 1, "", "Error from server (ServiceUnavailable): no endpoints available")
        return subprocess.CompletedProcess(args, 0, '{"status":"healthy"}', "")
    cd.Kubernetes(config, runner=runner, sleep=delays.append).service_health()
    assert len(calls) == transient_count + 1 and delays == [1, 2, 4][:transient_count]


def test_service_proxy_transient_failures_are_bounded_and_sanitized(setup):
    config, _, _, _ = setup
    calls, delays = [], []
    def runner(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1, "", "Error from server (ServiceUnavailable): PRIVATE-ENDPOINT-DATA")
    with pytest.raises(cd.DeploymentError, match="^HEALTH_PROXY_UNAVAILABLE$") as caught:
        cd.Kubernetes(config, runner=runner, sleep=delays.append).service_health()
    assert len(calls) == 4 and delays == [1, 2, 4]
    assert "PRIVATE" not in str(caught.value)


@pytest.mark.parametrize("message,code", [
    ("Error from server (Forbidden): PRIVATE-CREDENTIAL", "HEALTH_PROXY_FORBIDDEN"),
    ("Error from server (Unauthorized): PRIVATE-CREDENTIAL", "HEALTH_PROXY_UNAUTHORIZED"),
    ("Error from server (NotFound): PRIVATE-RESOURCE", "HEALTH_PROXY_REQUEST_FAILED"),
    ("Error from server (Forbidden): (ServiceUnavailable)", "HEALTH_PROXY_FORBIDDEN"),
    ("connection refused PRIVATE-HOST", "HEALTH_PROXY_REQUEST_FAILED"),
])
def test_permanent_proxy_errors_fail_without_retry(setup, message, code):
    config, _, _, _ = setup
    calls, delays = [], []
    def runner(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1, "", message)
    with pytest.raises(cd.DeploymentError, match="^" + code + "$") as caught:
        cd.Kubernetes(config, runner=runner, sleep=delays.append).service_health()
    assert len(calls) == 1 and not delays and "PRIVATE" not in str(caught.value)


@pytest.mark.parametrize("body", ["", "not-json-PRIVATE", "null", "[]", '{"status":"unhealthy"}',
    '{"status":"healthy","extra":true}', '{"status":"healthy","status":"healthy"}'])
def test_proxy_success_requires_exact_healthy_json_without_retry(setup, body):
    config, _, _, _ = setup
    calls, delays = [], []
    def runner(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, body, "")
    with pytest.raises(cd.DeploymentError, match="^HEALTH_CHECK_FAILED$"):
        cd.Kubernetes(config, runner=runner, sleep=delays.append).service_health()
    assert len(calls) == 1 and not delays


def test_proxy_command_timeout_is_not_misclassified_as_endpoint_readiness(setup):
    config, _, _, _ = setup
    calls, delays = [], []
    def runner(args, **kwargs):
        calls.append(args)
        raise subprocess.TimeoutExpired(args, 10, output="PRIVATE-OUTPUT")
    with pytest.raises(cd.DeploymentError, match="^COMMAND_TIMEOUT$"):
        cd.Kubernetes(config, runner=runner, sleep=delays.append).service_health()
    assert len(calls) == 1 and not delays


def test_exhausted_health_retries_preserve_verified_rollback_and_failed_tracking(setup):
    config, api, kube, agent = setup
    previous = prepare_previous(api, kube, agent)
    candidate = agent.approve(1001, require_head=True)
    calls, delays = [], []
    def runner(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1, "", "Error from server (ServiceUnavailable): no endpoints")
    actual = cd.Kubernetes(config, runner=runner, sleep=delays.append)
    original = kube.healthy
    def healthy(release, wait=False):
        if release == candidate:
            actual.service_health()
        original(release, wait=wait)
    kube.healthy = healthy
    result = agent.tick()
    assert result["status"] == "FAILED" and result["error"] == "HEALTH_PROXY_UNAVAILABLE"
    assert result["rollback_status"] == "SUCCEEDED" and cd.deployment_image(kube.live) == previous["image"]
    assert agent.state["failed"] == candidate and agent.state["highwater"]["run_number"] == 10
    assert kube.signatures.count(previous["run_id"]) == 2 and len(calls) == 4
    with pytest.raises(cd.DeploymentError, match="FAILED_RELEASE_REQUIRES_REVIEW"):
        agent.tick()


def test_github_credential_never_follows_storage_redirect(monkeypatch):
    api = cd.GitHub("synthetic-credential")
    calls = []
    payload = b"synthetic-archive"
    def fetch(url, *, headers=None):
        calls.append((url, headers))
        if len(calls) == 1: return 302, b"", {"Location": "https://example.blob.core.windows.net/data?signature=synthetic"}
        return 200, payload, {}
    monkeypatch.setattr(api, "fetch", fetch)
    assert api.archive({"id": 10, "digest": "sha256:" + hashlib.sha256(payload).hexdigest()}) == payload
    assert calls[0][1]["Authorization"] == "Bearer synthetic-credential"
    assert "Authorization" not in calls[1][1]


@pytest.mark.parametrize("host", ["https://attacker.invalid/zip", "http://example.blob.core.windows.net/zip", "https://user@example.blob.core.windows.net/zip"])
def test_untrusted_download_redirect_rejected(monkeypatch, host):
    api = cd.GitHub("synthetic-credential")
    monkeypatch.setattr(api, "fetch", lambda *args, **kwargs: (302, b"", {"Location": host}))
    with pytest.raises(cd.DeploymentError, match="UNTRUSTED_ARTIFACT_HOST"):
        api.archive({"id": 10})


def test_bounded_network_retries_and_sanitized_errors(monkeypatch):
    from urllib.error import HTTPError
    delays = []
    api = cd.GitHub("synthetic-credential", sleep=delays.append)
    count = []
    def fail(*args, **kwargs):
        count.append(1)
        raise HTTPError("https://api.github.com/", 503, "PRIVATE-TOKEN-OR-RESPONSE", {}, None)
    monkeypatch.setattr(api.opener, "open", fail)
    with pytest.raises(cd.DeploymentError, match="HTTP_REQUEST_FAILED") as caught:
        api.api("")
    assert len(count) == 3 and delays == [1, 2] and "PRIVATE" not in str(caught.value)


def test_concurrent_lock_is_nonblocking_and_released(tmp_path, monkeypatch):
    held = []
    def flock(stream, flags):
        if flags == 8: held.clear()
        elif held: raise BlockingIOError()
        else: held.append(stream)
    monkeypatch.setitem(sys.modules, "fcntl", SimpleNamespace(flock=flock, LOCK_EX=1, LOCK_NB=4, LOCK_UN=8))
    with cd.exclusive_lock(tmp_path):
        with pytest.raises(cd.DeploymentError, match="DEPLOYMENT_ALREADY_RUNNING"):
            with cd.exclusive_lock(tmp_path): pytest.fail("Must not acquire second lock")
    with cd.exclusive_lock(tmp_path): assert held


def test_rbac_and_systemd_boundaries():
    role, binding = list(yaml.safe_load_all((ROOT / "deployment/rbac.yaml").read_text()))
    assert role["metadata"]["namespace"] == binding["metadata"]["namespace"] == "securequote"
    assert binding["roleRef"]["kind"] == "Role" and binding["roleRef"]["name"] == "securequote-deployer"
    assert binding["subjects"][0]["kind"] == "User" and binding["subjects"][0]["name"] == "securequote-deployer"
    assert all(not (set(rule["verbs"]) & {"*", "create", "delete", "patch"}) for rule in role["rules"])
    assert not any("secrets" in rule["resources"] or "pods/exec" in rule["resources"] for rule in role["rules"])
    assert role["rules"][0]["resourceNames"] == ["securequote"]
    services = [rule for rule in role["rules"] if "services" in rule["resources"]]
    proxy = [rule for rule in role["rules"] if "services/proxy" in rule["resources"]]
    assert services == [{"apiGroups": [""], "resources": ["services"], "resourceNames": ["securequote"], "verbs": ["get"]}]
    assert proxy == [{"apiGroups": [""], "resources": ["services/proxy"], "resourceNames": ["securequote:http"], "verbs": ["get"]}]
    assert all("*" not in rule["resources"] and "*" not in rule.get("resourceNames", []) for rule in role["rules"])
    assert {resource for rule in role["rules"] for resource in rule["resources"]} == {
        "deployments", "replicasets", "pods", "services", "services/proxy"}
    service = (ROOT / "deployment/securequote-cd.service").read_text()
    timer = (ROOT / "deployment/securequote-cd.timer").read_text()
    for line in ("User=securequote-cd", "Type=oneshot", "ProtectSystem=strict", "ProtectHome=true", "NoNewPrivileges=true",
                 "LoadCredential=github-token:/etc/securequote-cd/github-token", "UMask=0077"):
        assert line in service
    assert "OnUnitActiveSec=60s" in timer and "RemainAfterExit" not in service
    assert "docker.sock" not in service and "GITHUB_TOKEN=" not in service


def kubeconfig() -> dict:
    return {"apiVersion": "v1", "kind": "Config", "clusters": [{"name": "minikube", "cluster": {
        "server": "https://127.0.0.1:8443", "certificate-authority-data": "synthetic-ca"}}],
        "contexts": [{"name": "securequote-cd", "context": {"cluster": "minikube", "user": "securequote-deployer", "namespace": "securequote"}}],
        "users": [{"name": "securequote-deployer", "user": {"client-certificate-data": "synthetic-cert", "client-key-data": "synthetic-key"}}]}


@pytest.mark.parametrize("fault", [None, "plugin", "insecure", "external-key", "multiple", "namespace", "admin"])
def test_dedicated_kubeconfig_and_api_identity(setup, monkeypatch, fault):
    config, _, _, _ = setup
    data = kubeconfig()
    if fault == "plugin": data["users"][0]["user"]["exec"] = {"command": "untrusted-script"}
    elif fault == "insecure": data["clusters"][0]["cluster"]["insecure-skip-tls-verify"] = True
    elif fault == "external-key": data["users"][0]["user"] = {"client-key": "/root/admin.key"}
    elif fault == "multiple": data["contexts"].append(deepcopy(data["contexts"][0]))
    elif fault == "namespace": data["contexts"][0]["context"]["namespace"] = "monitoring"
    config.kubeconfig.write_text(yaml.safe_dump(data), encoding="utf-8")
    kube = cd.Kubernetes(config)
    output = {"status": {"userInfo": {"username": "securequote-deployer", "groups": ["system:masters"] if fault == "admin" else []}}}
    calls = []
    def command(*args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess([], 0, json.dumps(output), "")
    monkeypatch.setattr(kube, "k", command)
    if fault:
        with pytest.raises(cd.DeploymentError): kube.identity()
    else:
        kube.identity()
        assert calls[1:] == [
            ("auth", "can-i", "get", "services/securequote", "--quiet"),
            ("auth", "can-i", "get", "services/securequote:http", "--subresource=proxy", "--quiet"),
        ]


@pytest.mark.parametrize("denied,code", [
    ("services/securequote", "SERVICE_READ_AUTHORIZATION_REQUIRED"),
    ("services/securequote:http", "SERVICE_PROXY_AUTHORIZATION_REQUIRED"),
])
def test_health_authorization_preflight_stops_before_release_or_deployment(setup, denied, code):
    config, api, fake, agent = setup
    config.kubeconfig.write_text(yaml.safe_dump(kubeconfig()), encoding="utf-8")
    calls = []
    def runner(args, **kwargs):
        calls.append(args)
        if "whoami" in args:
            return subprocess.CompletedProcess(args, 0, json.dumps({"status": {"userInfo": {"username": "securequote-deployer", "groups": []}}}), "")
        return subprocess.CompletedProcess(args, 1 if denied in args else 0, "", "PRIVATE-AUTHORIZATION-OUTPUT")
    real = cd.Kubernetes(config, runner=runner)
    fake.identity = real.identity
    with pytest.raises(cd.DeploymentError, match="^" + code + "$") as caught:
        agent.tick()
    assert not api.calls and not fake.writes and not agent.state.get("pending")
    assert "PRIVATE" not in str(caught.value)


def test_external_spec_change_stops_rollback(setup, monkeypatch):
    _, api, kube, agent = setup
    prepare_previous(api, kube, agent)
    def edit_then_fail(release, wait=False):
        kube.live["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] = "512Mi"
        raise cd.DeploymentError("HEALTH_CHECK_FAILED")
    monkeypatch.setattr(kube, "healthy", edit_then_fail)
    result = agent.tick()
    assert len(kube.writes) == 1 and result["rollback_status"] == "FAILED_REQUIRES_REVIEW"
    assert result["rollback_error"] == "ROLLBACK_NOT_AUTHORIZED"


def test_cli_failure_evidence_omits_credentials(setup, monkeypatch, capsys, tmp_path):
    config, api, kube, _ = setup
    token = tmp_path / "credential"
    token.write_text("PRIVATE-CREDENTIAL-NOT-ISSUED", encoding="utf-8")
    kube.signature_failed = True
    @contextmanager
    def lock(folder): yield
    monkeypatch.setattr(cd.sys, "platform", "linux")
    monkeypatch.setattr(cd.os, "geteuid", lambda: 10020, raising=False)
    monkeypatch.setattr(cd, "trusted_install", lambda config: None)
    monkeypatch.setattr(cd, "exclusive_lock", lock)
    monkeypatch.setattr(cd, "GitHub", lambda token: api)
    monkeypatch.setattr(cd, "Kubernetes", lambda config: kube)
    monkeypatch.setattr(sys, "argv", ["deploy", "--repository-id", "123", "--workflow-id", "456",
        "--manifests", str(config.manifests), "--state-dir", str(config.state_dir),
        "--kubeconfig", str(config.kubeconfig), "--token-file", str(token)])
    assert cd.main() == 1
    output = capsys.readouterr().out
    assert "PRIVATE-CREDENTIAL" not in output
    evidence = json.loads(output)
    assert evidence["release"]["run_id"] == 1001 and evidence["signature_verification"] == "ERROR"
    assert not kube.writes


def test_changed_persistent_identity_fails_closed(setup):
    config, api, kube, _ = setup
    cd.atomic_json(config.state_dir / "state.json", {"schema_version": 1, "repository_id": 999, "workflow_id": 456})
    with pytest.raises(cd.DeploymentError, match="STATE_IDENTITY_MISMATCH"):
        cd.Agent(config, api, kube)


def test_artifact_body_must_match_github_digest(monkeypatch):
    api = cd.GitHub("synthetic-credential")
    values = iter([(302, b"", {"Location": "https://example.blob.core.windows.net/artifact"}), (200, b"tampered", {})])
    monkeypatch.setattr(api, "fetch", lambda *args, **kwargs: next(values))
    with pytest.raises(cd.DeploymentError, match="ARTIFACT_DIGEST_MISMATCH"):
        api.archive({"id": 10, "digest": "sha256:" + "a" * 64})


@pytest.mark.parametrize("path", [cd.WORKFLOW, cd.WORKFLOW + "@main", cd.WORKFLOW + "@refs/heads/main"])
def test_documented_main_workflow_path_formats(setup, path):
    config, _, _, _ = setup
    source = run(); source["path"] = path
    assert cd.validate_run(source, config)["run_id"] == 1001
