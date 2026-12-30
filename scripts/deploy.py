"""Local pull-based CD. Consume evidence as data; never execute downloaded code."""

import argparse
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

import yaml

REPOSITORY = "wejden123cherif/securequote-devsecops"
REGISTRY = "ghcr.io/" + REPOSITORY
WORKFLOW = ".github/workflows/devsecops.yml"
IDENTITY = f"https://github.com/{REPOSITORY}/{WORKFLOW}@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
NAMESPACE = "securequote"
SERVICE_PROXY_REFERENCE = "securequote:http"
HEALTH_PROXY_PATH = f"/api/v1/namespaces/{NAMESPACE}/services/{SERVICE_PROXY_REFERENCE}/proxy/health"
REQUIRED_JOBS = {
    "Application and policy tests", "Redacted source and history secret detection",
    "Local Semgrep and Hadolint analysis", "Build once, validate runtime, scan image and SBOM",
    "Mandatory evidence and policy gate", "Publish, keylessly sign, and verify the scanned image",
    "Notify blocking findings and verify specific remediation",
    "Validate governance and aggregate technical alignment evidence",
}
LABELS = {"app.kubernetes.io/name": "securequote", "app.kubernetes.io/part-of": "securequote"}
MAX_BYTES = 8_000_000


class DeploymentError(RuntimeError):
    """Controlled error code only: raw HTTP/command responses never enter logs."""


class ReportingRejected(DeploymentError):
    def __init__(self, status: int, headers):
        super().__init__(f"REPORT_REJECTED_{status}")
        now = time.time()
        retry = headers.get("Retry-After", "")
        reset = headers.get("X-RateLimit-Reset", "")
        self.retry_at = max(now + 60, now + int(retry) if retry.isdigit() else now,
                            int(reset) if reset.isdigit() else now)


def require(condition: bool, code: str) -> None:
    if not condition:
        raise DeploymentError(code)


def parse_json(payload: bytes | str):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(payload, object_pairs_hook=unique)


def atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    if os.name == "posix":
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def approved_image(value: str) -> str:
    require(isinstance(value, str), "INVALID_APPLICATION_IMAGE")
    require(not (value.endswith((".sig", ".att")) or ":sha256-" in value), "SIGNATURE_ARTIFACT_REJECTED")
    require(bool(re.fullmatch(re.escape(REGISTRY) + r"@sha256:[0-9a-f]{64}", value)), "INVALID_APPLICATION_IMAGE")
    return value


def positive_integer(value) -> bool:
    return type(value) is int and value > 0


@dataclass(frozen=True)
class Config:
    repository_id: int
    workflow_id: int
    manifests: Path
    state_dir: Path
    kubeconfig: Path
    context: str = "securequote-cd"
    kubectl: str = "/opt/securequote-cd/bin/kubectl"
    cosign: str = "/opt/securequote-cd/bin/cosign"
    max_age_days: int = 7


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    """Credential-isolated reads; writes only to this repository's Deployments API."""
    def __init__(self, token: str, sleep=time.sleep):
        require(bool(token.strip()) and "\n" not in token.strip(), "INVALID_GITHUB_CREDENTIAL")
        self.token = token.strip()
        self.sleep = sleep
        self.opener = build_opener(NoRedirect())

    def fetch(self, url: str, *, headers: dict | None = None) -> tuple[int, bytes, dict]:
        require(urlparse(url).scheme == "https" and not urlparse(url).username, "UNSAFE_DOWNLOAD_URL")
        for attempt in range(3):
            try:
                with self.opener.open(Request(url, headers=headers or {}), timeout=25) as response:
                    body = response.read(MAX_BYTES + 1)
                    require(len(body) <= MAX_BYTES, "HTTP_RESPONSE_TOO_LARGE")
                    return response.status, body, dict(response.headers)
            except HTTPError as error:
                if error.code == 302:
                    return 302, b"", {"Location": error.headers.get("Location", "")}
                if url.startswith("https://api.github.com/") and (error.code == 429 or
                        (error.code == 403 and (error.headers.get("Retry-After") or error.headers.get("X-RateLimit-Remaining") == "0"))):
                    raise ReportingRejected(error.code, error.headers) from None
                if error.code not in {429, 500, 502, 503, 504} or attempt == 2:
                    raise DeploymentError("HTTP_REQUEST_FAILED") from None
            except (URLError, TimeoutError, OSError):
                if attempt == 2:
                    raise DeploymentError("NETWORK_UNAVAILABLE") from None
            self.sleep(2 ** attempt)
        raise DeploymentError("NETWORK_UNAVAILABLE")

    def api(self, suffix: str):
        require((suffix == "" or suffix.startswith("/")) and ".." not in suffix, "INVALID_API_PATH")
        code, body, _ = self.fetch("https://api.github.com/repos/" + REPOSITORY + suffix,
            headers={"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2026-03-10", "User-Agent": "SecureQuote-local-CD"})
        require(code == 200, "UNEXPECTED_API_RESPONSE")
        return parse_json(body)

    def pages(self, path: str, key: str) -> list:
        result = []
        separator = "&" if "?" in path else "?"
        for page in range(1, 11):
            data = self.api(f"{path}{separator}per_page=100&page={page}")
            rows = data[key]
            require(isinstance(rows, list), "INVALID_API_LIST")
            result.extend(rows)
            if len(rows) < 100:
                return result
        raise DeploymentError("API_PAGINATION_LIMIT")

    def deployment_rows(self, path: str) -> list:
        result = []
        separator = "&" if "?" in path else "?"
        for page in range(1, 11):
            rows = self.api(f"{path}{separator}per_page=100&page={page}")
            require(isinstance(rows, list), "INVALID_DEPLOYMENT_LIST")
            result.extend(rows)
            if len(rows) < 100:
                return result
        raise DeploymentError("DEPLOYMENT_PAGINATION_LIMIT")

    def deployment_post(self, path: str, body: dict) -> dict:
        # POST has no documented idempotency key. Never blindly retry a request
        # which might have reached GitHub; the durable outbox reconciles it first.
        require(bool(re.fullmatch(r"/deployments(?:/[1-9][0-9]*/statuses)?", path)), "INVALID_DEPLOYMENT_PATH")
        request = Request("https://api.github.com/repos/" + REPOSITORY + path,
            data=json.dumps(body).encode(), method="POST", headers={
                "Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
                "Content-Type": "application/json", "X-GitHub-Api-Version": "2026-03-10",
                "User-Agent": "SecureQuote-local-CD"})
        try:
            with self.opener.open(request, timeout=25) as response:
                payload = response.read(MAX_BYTES + 1)
                require(response.status == 201 and len(payload) <= MAX_BYTES, "REPORT_WRITE_UNCERTAIN")
                result = parse_json(payload)
                require(isinstance(result, dict) and positive_integer(result.get("id")), "REPORT_WRITE_UNCERTAIN")
                return result
        except HTTPError as error:
            # Definite rejection can be retried on a later poll (including rate
            # limiting); redirects, 5xx and transport loss remain ambiguous.
            if error.code in {400, 401, 403, 404, 409, 422, 429}:
                raise ReportingRejected(error.code, error.headers) from None
            raise DeploymentError("REPORT_WRITE_UNCERTAIN") from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise DeploymentError("REPORT_WRITE_UNCERTAIN") from None

    def archive(self, artifact: dict) -> bytes:
        code, _, headers = self.fetch(f"https://api.github.com/repos/{REPOSITORY}/actions/artifacts/{artifact['id']}/zip",
            headers={"Authorization": "Bearer " + self.token, "User-Agent": "SecureQuote-local-CD"})
        require(code == 302, "INVALID_ARTIFACT_REDIRECT")
        url = headers["Location"]
        parsed = urlparse(url)
        require(parsed.scheme == "https" and parsed.port in {None, 443} and not parsed.username and not parsed.password
                and bool(parsed.hostname) and parsed.hostname.endswith((".blob.core.windows.net", ".actions.githubusercontent.com", ".githubusercontent.com")),
                "UNTRUSTED_ARTIFACT_HOST")
        # Never forward the GitHub token to object storage or log its signed URL.
        code, body, _ = self.fetch(url, headers={"User-Agent": "SecureQuote-local-CD"})
        require(code == 200, "ARTIFACT_DOWNLOAD_FAILED")
        require(artifact.get("digest") == "sha256:" + hashlib.sha256(body).hexdigest(), "ARTIFACT_DIGEST_MISMATCH")
        return body

    def image_manifest(self, image: str) -> bytes:
        image = approved_image(image)
        query = urlencode({"service": "ghcr.io", "scope": "repository:" + REPOSITORY + ":pull"})
        code, body, _ = self.fetch("https://ghcr.io/token?" + query)
        require(code == 200, "REGISTRY_AUTH_FAILED")
        token = parse_json(body)["token"]  # Anonymous public-package pull token, not a GitHub credential.
        code, manifest, _ = self.fetch(f"https://ghcr.io/v2/{REPOSITORY}/manifests/{image.split('@')[1]}", headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"})
        require(code == 200, "IMAGE_MANIFEST_UNAVAILABLE")
        return manifest


def validate_run(run: dict, config: Config, *, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    require(all(positive_integer(run.get(k)) for k in ("id", "run_number", "run_attempt")), "INVALID_RUN_IDENTITY")
    require(run.get("repository", {}).get("id") == config.repository_id
            and run["repository"].get("full_name") == REPOSITORY
            and run.get("head_repository", {}).get("id") == config.repository_id
            and run["head_repository"].get("full_name") == REPOSITORY, "REPOSITORY_IDENTITY_MISMATCH")
    require(run.get("workflow_id") == config.workflow_id and run.get("path") in {
        WORKFLOW, WORKFLOW + "@main", WORKFLOW + "@refs/heads/main"}, "WORKFLOW_IDENTITY_MISMATCH")
    require(run.get("event") == "push" and run.get("head_branch") == "main"
            and run.get("status") == "completed" and run.get("conclusion") == "success", "CI_NOT_ELIGIBLE")
    require(isinstance(run.get("head_sha"), str) and bool(re.fullmatch(r"[0-9a-f]{40}", run["head_sha"])), "INVALID_COMMIT")
    try:
        created = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError, AttributeError):
        raise DeploymentError("INVALID_RUN_TIMESTAMP") from None
    require(created.tzinfo is not None and timedelta(minutes=-5) <= now - created <= timedelta(days=config.max_age_days), "STALE_RELEASE")
    return {"run_id": run["id"], "run_number": run["run_number"], "run_attempt": run["run_attempt"], "commit": run["head_sha"]}


def identity(api: GitHub, config: Config) -> str:
    repo = api.api("")
    require(repo.get("id") == config.repository_id and repo.get("full_name") == REPOSITORY
            and repo.get("default_branch") == "main" and repo.get("archived") is False, "REPOSITORY_IDENTITY_MISMATCH")
    workflow = api.api(f"/actions/workflows/{config.workflow_id}")
    require(workflow.get("id") == config.workflow_id and workflow.get("path") == WORKFLOW
            and workflow.get("name") == "SecureQuote DevSecOps" and workflow.get("state") == "active", "WORKFLOW_IDENTITY_MISMATCH")
    head = api.api("/branches/main")["commit"]["sha"]
    require(isinstance(head, str) and bool(re.fullmatch(r"[0-9a-f]{40}", head)), "INVALID_MAIN_HEAD")
    return head


def required_jobs(api: GitHub, candidate: dict) -> None:
    rows = api.pages(f"/actions/runs/{candidate['run_id']}/attempts/{candidate['run_attempt']}/jobs", "jobs")
    for name in REQUIRED_JOBS:
        jobs = [row for row in rows if row.get("name") == name]
        require(len(jobs) == 1 and jobs[0].get("status") == "completed" and jobs[0].get("conclusion") == "success"
                and jobs[0].get("run_id") == candidate["run_id"] and jobs[0].get("head_sha") == candidate["commit"], "REQUIRED_JOB_FAILED")


def unpack_release(payload: bytes) -> dict:
    """Read a small flat data archive in memory; no extractall, paths or code."""
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        files = {}
        for entry in archive.infolist():
            name = entry.filename
            require(name == PurePosixPath(name).name and "/" not in name and "\\" not in name
                    and name not in {".", ".."} and name not in files and not entry.is_dir()
                    and not stat.S_ISLNK(entry.external_attr >> 16), "UNSAFE_ARTIFACT_ENTRY")
            require(entry.file_size <= MAX_BYTES and sum(len(v) for v in files.values()) + entry.file_size <= MAX_BYTES, "ARCHIVE_TOO_LARGE")
            require(name in {"status.json", "publication.json", "cosign-verification.json", "checksums.json", "summary.md", "presentation.json"}, "UNEXPECTED_ARTIFACT_FILE")
            files[name] = archive.read(entry)
    require({"status.json", "publication.json", "cosign-verification.json", "checksums.json"} <= files.keys(), "MISSING_RELEASE_EVIDENCE")
    checksums = parse_json(files.pop("checksums.json"))
    require(isinstance(checksums, dict) and set(checksums) == set(files), "EVIDENCE_INVENTORY_MISMATCH")
    require(all(checksums[k] == hashlib.sha256(v).hexdigest() for k, v in files.items()), "EVIDENCE_CHECKSUM_MISMATCH")
    return {name: parse_json(files[name]) for name in ("status.json", "publication.json", "cosign-verification.json")}


def release_evidence(api: GitHub, config: Config, candidate: dict) -> dict:
    artifacts = api.pages(f"/actions/runs/{candidate['run_id']}/artifacts", "artifacts")
    artifacts = [a for a in artifacts if a.get("name") == f"release-verification-{candidate['run_attempt']}"]
    require(len(artifacts) == 1, "RELEASE_ARTIFACT_AMBIGUOUS_OR_MISSING")
    artifact = artifacts[0]
    association = artifact.get("workflow_run", {})
    require(positive_integer(artifact.get("id")) and artifact.get("expired") is False
            and association.get("id") == candidate["run_id"] and association.get("head_sha") == candidate["commit"]
            and association.get("head_branch") == "main" and association.get("repository_id") == config.repository_id
            and association.get("head_repository_id") == config.repository_id, "ARTIFACT_RUN_MISMATCH")
    files = unpack_release(api.archive(artifact))
    status, publication = files["status.json"], files["publication.json"]
    expected = {"commit": candidate["commit"], "run_id": str(candidate["run_id"]), "run_attempt": str(candidate["run_attempt"]),
                "event": "push", "ref": "refs/heads/main"}
    require(type(status.get("schema_version")) is int and status["schema_version"] == 1 and status.get("job") == "release" and status.get("decision") == "PASS"
            and status.get("context") == publication.get("context") == expected, "RELEASE_CONTEXT_MISMATCH")
    control = status.get("controls", {}).get("publish-sign-verify", {})
    require(control.get("status") == "PASS" and publication.get("state") == "SIGNED_AND_VERIFIED"
            and all(publication.get(k) == "PASS" for k in ("publication_status", "signing_status", "verification_status"))
            and files["cosign-verification.json"], "RELEASE_NOT_VERIFIED")
    require(publication.get("identity") == IDENTITY and publication.get("issuer") == ISSUER, "SIGNER_IDENTITY_MISMATCH")
    image = approved_image(publication.get("digest_reference"))
    validate_signature_payload(files["cosign-verification.json"], image, "RELEASE_SIGNATURE_EVIDENCE_INVALID")
    require(isinstance(publication.get("image_id"), str) and bool(re.fullmatch(r"sha256:[0-9a-f]{64}", publication["image_id"]))
            and control.get("image_id") == publication["image_id"] and control.get("digest_reference") == image
            and publication.get("tag") == REGISTRY + ":sha-" + candidate["commit"], "IMAGE_ASSOCIATION_MISMATCH")
    return {**candidate, "image": image, "image_id": publication["image_id"], "artifact_id": artifact["id"], "artifact_digest": artifact["digest"]}


def validate_signature_payload(signatures: object, image: str, code: str = "SIGNATURE_VERIFICATION_FAILED") -> None:
    """Bind verified Cosign output to the approved repository and manifest digest."""
    image = approved_image(image)
    digest = image.split("@")[1]
    require(isinstance(signatures, list) and bool(signatures), code)
    for row in signatures:
        require(isinstance(row, dict), code)
        critical = row.get("critical")
        require(isinstance(critical, dict), code)
        manifest, identity = critical.get("image"), critical.get("identity")
        # Cosign output may identify either the repository or its full immutable
        # reference. Both forms must still bind to exactly the approved digest.
        require(isinstance(manifest, dict) and isinstance(identity, dict)
                and manifest.get("docker-manifest-digest") == digest
                and identity.get("docker-reference") in (REGISTRY, image), code)


def validate_application_manifest(payload: bytes, release: dict) -> None:
    require("sha256:" + hashlib.sha256(payload).hexdigest() == release["image"].split("@")[1], "REGISTRY_MANIFEST_DIGEST_MISMATCH")
    manifest = parse_json(payload)
    require(type(manifest.get("schemaVersion")) is int and manifest["schemaVersion"] == 2
            and manifest.get("mediaType") in {"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"}
            and not manifest.get("artifactType") and not manifest.get("subject"), "SIGNATURE_ARTIFACT_REJECTED")
    config = manifest.get("config", {})
    require(config.get("mediaType") in {"application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json"}
            and config.get("digest") == release["image_id"], "APPLICATION_CONFIG_MISMATCH")
    layers = manifest.get("layers")
    types = {"application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip",
             "application/vnd.oci.image.layer.v1.tar+zstd", "application/vnd.docker.image.rootfs.diff.tar.gzip"}
    require(isinstance(layers, list) and bool(layers) and all(isinstance(row, dict) and row.get("mediaType") in types for row in layers), "SIGNATURE_ARTIFACT_REJECTED")


class Kubernetes:
    def __init__(self, config: Config, runner=subprocess.run, sleep=time.sleep):
        self.config, self.runner, self.sleep = config, runner, sleep

    def command(self, args: list[str], *, body: dict | None = None, timeout: int = 30, allow_error=False):
        try:
            result = self.runner(args, input=json.dumps(body) if body is not None else None, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            raise DeploymentError("COMMAND_TIMEOUT") from None
        except OSError:
            raise DeploymentError("COMMAND_UNAVAILABLE") from None
        require(len(result.stdout) + len(result.stderr) <= MAX_BYTES, "COMMAND_RESPONSE_TOO_LARGE")
        require(allow_error or result.returncode == 0, "KUBERNETES_OR_VERIFICATION_COMMAND_FAILED")
        return result

    def k(self, *args: str, body: dict | None = None, timeout=30, allow_error=False):
        return self.command([self.config.kubectl, "--kubeconfig=" + str(self.config.kubeconfig),
                             "--context=" + self.config.context, "--namespace=" + NAMESPACE, *args],
                            body=body, timeout=timeout, allow_error=allow_error)

    def get(self, resource: str, name: str | None = None):
        args = ["get", resource, *([name] if name else ["-l", "app.kubernetes.io/name=securequote,app.kubernetes.io/part-of=securequote"]), "-o", "json"]
        return parse_json(self.k(*args).stdout)

    def identity(self) -> None:
        validate_kubeconfig(self.config)
        user = parse_json(self.k("auth", "whoami", "-o", "json").stdout)["status"]["userInfo"]
        require(user.get("username") == "securequote-deployer" and "system:masters" not in user.get("groups", []),
                "DEDICATED_KUBERNETES_IDENTITY_REQUIRED")
        for resource, extra, code in (
            ("services/securequote", [], "SERVICE_READ_AUTHORIZATION_REQUIRED"),
            ("services/" + SERVICE_PROXY_REFERENCE, ["--subresource=proxy"], "SERVICE_PROXY_AUTHORIZATION_REQUIRED"),
        ):
            result = self.k("auth", "can-i", "get", resource, *extra, "--quiet", allow_error=True)
            require(result.returncode == 0, code)

    def verify_signature(self, release: dict) -> None:
        output = self.command([self.config.cosign, "verify", "--certificate-identity", IDENTITY,
                               "--certificate-oidc-issuer", ISSUER, "--output=json", approved_image(release["image"])], timeout=120, allow_error=True)
        require(output.returncode == 0, "SIGNATURE_VERIFICATION_FAILED")
        validate_signature_payload(parse_json(output.stdout), release["image"])

    def admission(self, document: dict) -> None:
        # Require live, policy-specific Kyverno denial, not just an ERROR exit or
        # RBAC/PodSecurity/API failure. Canary updates are server dry-runs only.
        variants = []
        for policy in ("require-non-root", "disallow-privileged", "require-image-digest", "restrict-registries", "verify-image-signature"):
            bad = deepcopy(document)
            pod = bad["spec"]["template"]["spec"]
            container = pod["containers"][0]
            if policy == "require-non-root":
                pod["securityContext"].update(runAsNonRoot=False, runAsUser=0)
            elif policy == "disallow-privileged":
                container["securityContext"]["privileged"] = True
                container["securityContext"]["allowPrivilegeEscalation"] = True
            elif policy == "require-image-digest":
                container["image"] = REGISTRY + ":admission-canary-not-for-deployment"
            elif policy == "restrict-registries":
                container["image"] = "example.invalid/securequote@" + container["image"].split("@")[1]
            else:
                # Deliberately nonexistent digest: proves fail-closed admission,
                # not that a real unsigned image was inspected or executed.
                container["image"] = REGISTRY + "@sha256:" + "0" * 64
            variants.append((policy, bad))
        for policy, bad in variants:
            result = self.k("replace", "--dry-run=server", "--validate=strict", "-f", "-", body=bad, allow_error=True)
            message = result.stderr.lower()
            require(result.returncode != 0 and "admission webhook" in message and "kyverno" in message
                    and "denied the request" in message and policy in message, "KYVERNO_ENFORCEMENT_NOT_PROVEN")
        self.k("replace", "--dry-run=server", "--validate=strict", "-f", "-", body=document)

    def service_health(self) -> None:
        """Retry only transient API ServiceUnavailable responses, never waive health."""
        for attempt in range(4):
            result = self.k("get", "--raw", HEALTH_PROXY_PATH, "--request-timeout=5s",
                            timeout=10, allow_error=True)
            if result.returncode == 0:
                try:
                    health = parse_json(result.stdout)
                except (ValueError, DeploymentError):
                    raise DeploymentError("HEALTH_CHECK_FAILED") from None
                require(health == {"status": "healthy"}, "HEALTH_CHECK_FAILED")
                return
            message = result.stderr.lower()
            require("(forbidden)" not in message, "HEALTH_PROXY_FORBIDDEN")
            require("(unauthorized)" not in message, "HEALTH_PROXY_UNAUTHORIZED")
            require("(serviceunavailable)" in message, "HEALTH_PROXY_REQUEST_FAILED")
            require(attempt < 3, "HEALTH_PROXY_UNAVAILABLE")
            self.sleep(2 ** attempt)

    def healthy(self, release: dict, *, wait=False) -> None:
        if wait:
            self.k("rollout", "status", "deployment/securequote", "--timeout=180s", timeout=200)
        deployment = self.get("deployment", "securequote")
        require(deployment_image(deployment) == release["image"] and deployment["spec"].get("replicas") == 2, "DEPLOYED_DIGEST_MISMATCH")
        status = deployment.get("status", {})
        require_hardened(deployment["spec"]["template"]["spec"])
        require(status.get("observedGeneration", 0) >= deployment["metadata"]["generation"]
                and all(status.get(key) == 2 for key in ("updatedReplicas", "readyReplicas", "availableReplicas")), "REPLICAS_NOT_READY")
        replicasets = self.get("replicasets")["items"]
        rs_ids = {rs["metadata"]["uid"] for rs in replicasets if any(
            owner.get("uid") == deployment["metadata"]["uid"] and owner.get("controller") is True
            for owner in rs["metadata"].get("ownerReferences", []))
            and rs["spec"]["template"]["spec"]["containers"][0]["image"] == release["image"]}
        active = [pod for pod in self.get("pods")["items"] if not pod["metadata"].get("deletionTimestamp")]
        pods = [pod for pod in active if any(owner.get("uid") in rs_ids and owner.get("controller") is True
                                          for owner in pod["metadata"].get("ownerReferences", []))]
        require(len(active) == len(pods), "UNEXPECTED_SERVICE_BACKENDS")
        require(len(pods) == 2, "OWNED_REPLICAS_NOT_READY")
        for pod in pods:
            require(pod.get("status", {}).get("phase") == "Running" and any(
                c.get("type") == "Ready" and c.get("status") == "True" for c in pod["status"].get("conditions", [])), "POD_NOT_READY")
            containers = pod["spec"]["containers"]
            require_hardened(pod["spec"])
            require(len(containers) == 1 and containers[0].get("name") == "securequote"
                    and containers[0].get("image") == release["image"], "POD_IMAGE_MISMATCH")
            statuses = pod["status"].get("containerStatuses", [])
            require(len(statuses) == 1 and statuses[0].get("ready") is True
                    and statuses[0].get("imageID", "").removeprefix("docker-pullable://") in {
                        release["image"], release["image"].split("@")[1]}, "RUNNING_DIGEST_NOT_PROVEN")
        service = self.get("service", "securequote")
        require(service["spec"].get("type") == "ClusterIP" and service["spec"].get("selector") == LABELS
                and len(service["spec"]["ports"]) == 1 and service["spec"]["ports"][0].get("name") == "http"
                and service["spec"]["ports"][0].get("protocol", "TCP") == "TCP" and service["spec"]["ports"][0].get("port") == 8000
                and service["spec"]["ports"][0].get("targetPort") == 8000, "SERVICE_SCOPE_MISMATCH")
        self.service_health()
        final = self.get("deployment", "securequote")
        require(final["metadata"]["uid"] == deployment["metadata"]["uid"]
                and final["metadata"]["generation"] == deployment["metadata"]["generation"], "DEPLOYMENT_CHANGED_DURING_VALIDATION")


def deployment_image(document: dict) -> str:
    require(document.get("metadata", {}).get("name") == NAMESPACE
            and document["metadata"].get("namespace") == NAMESPACE, "DEPLOYMENT_SCOPE_MISMATCH")
    containers = document.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
    require(len(containers) == 1 and containers[0].get("name") == NAMESPACE, "UNEXPECTED_CONTAINERS")
    return approved_image(containers[0].get("image"))


def validate_kubeconfig(config: Config) -> None:
    data = yaml.safe_load(config.kubeconfig.read_text(encoding="utf-8"))
    require(data.get("apiVersion") == "v1" and data.get("kind") == "Config"
            and all(len(data.get(key, [])) == 1 for key in ("clusters", "users", "contexts")), "DEDICATED_KUBECONFIG_REQUIRED")
    cluster, user, context = data["clusters"][0], data["users"][0], data["contexts"][0]
    require(context.get("name") == config.context and context["context"].get("namespace") == NAMESPACE
            and context["context"].get("cluster") == cluster.get("name")
            and context["context"].get("user") == user.get("name") == "securequote-deployer", "KUBECONFIG_CONTEXT_MISMATCH")
    settings = cluster["cluster"]
    server = urlparse(settings.get("server", ""))
    require(server.scheme == "https" and bool(server.hostname) and not server.username and not server.password
            and set(settings) <= {"server", "certificate-authority-data"}
            and bool(settings.get("certificate-authority-data")), "KUBECONFIG_TLS_REQUIRED")
    require(set(user["user"]) == {"client-certificate-data", "client-key-data"}
            and all(isinstance(v, str) and bool(v.strip()) for v in user["user"].values()), "CLIENT_CERTIFICATE_ONLY")


def require_hardened(pod: dict) -> None:
    c = pod["containers"][0]
    # Kubernetes may inject read-only projected metadata volumes; no host paths
    # or unexpected containers are accepted as an already-successful deployment.
    require(pod.get("automountServiceAccountToken") is False and not pod.get("initContainers")
            and not pod.get("ephemeralContainers") and not any("hostPath" in v for v in pod.get("volumes", []))
            and all(not pod.get(k, False) for k in ("hostNetwork", "hostPID", "hostIPC"))
            and all(pod.get("securityContext", {}).get(k) == v for k, v in {
                "runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}}.items())
            and all(c.get("securityContext", {}).get(k) == v for k, v in {
                "allowPrivilegeEscalation": False, "privileged": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}.items()),
            "LIVE_OR_LOCAL_TEMPLATE_NOT_HARDENED")


def render(config: Config, release: dict, live: dict) -> dict:
    # Only trusted installed manifests are read, never manifests from CI artifacts.
    document = yaml.safe_load((config.manifests / "deployment.yaml").read_text(encoding="utf-8"))
    require(document.get("apiVersion") == "apps/v1" and document.get("kind") == "Deployment"
            and document["metadata"].get("name") == document["metadata"].get("namespace") == NAMESPACE, "INVALID_LOCAL_TEMPLATE")
    spec, pod = document["spec"], document["spec"]["template"]["spec"]
    require(spec.get("replicas") == 2 and spec["selector"]["matchLabels"] == LABELS
            and spec["template"]["metadata"]["labels"] == LABELS and len(pod["containers"]) == 1, "INVALID_LOCAL_TEMPLATE")
    c = pod["containers"][0]
    require(c.get("image") == REGISTRY + "@sha256:REPLACE_WITH_APPROVED_DIGEST" and c.get("name") == NAMESPACE, "INVALID_LOCAL_TEMPLATE")
    require_hardened(pod)
    require(not pod.get("volumes") and not c.get("volumeMounts"), "INVALID_LOCAL_TEMPLATE_STORAGE")
    require(all(c.get(name, {}).get("httpGet") == {"path": "/health", "port": 8000}
                for name in ("readinessProbe", "livenessProbe")), "INVALID_LOCAL_PROBES")
    c["image"] = approved_image(release["image"])
    annotations = {"securequote.local/ci-run-id": str(release["run_id"]), "securequote.local/ci-attempt": str(release["run_attempt"]),
                   "securequote.local/source-commit": release["commit"]}
    document["metadata"].setdefault("annotations", {}).update(annotations)
    document["spec"]["template"]["metadata"].setdefault("annotations", {}).update(annotations)
    document["metadata"]["resourceVersion"] = live["metadata"]["resourceVersion"]
    return document


def order(release: dict) -> tuple[int, int]:
    return release["run_number"], release["run_attempt"]


def matches(expected, actual) -> bool:
    """Permit API-defaulted fields while detecting edits to managed fields."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(key in actual and matches(value, actual[key]) for key, value in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(expected) == len(actual) and all(matches(a, b) for a, b in zip(expected, actual))
    return type(expected) is type(actual) and expected == actual


class DeploymentReporter:
    """A small durable outbox, independent of Kubernetes success/failure handling.

    Persist intent before POST. After a lost response, reconcile by exact payload
    or event marker. If absent, hold reporting for review instead of risking a
    duplicate POST; GitHub provides no atomic create-if-absent operation.
    """
    def __init__(self, agent):
        self.agent = agent
        self.deadline = float("inf")

    def budget(self) -> None:
        require(time.monotonic() < self.deadline, "REPORT_BUDGET_DEFERRED")

    def key(self, release: dict) -> str:
        values = [self.agent.config.repository_id, self.agent.config.workflow_id,
                  release["run_id"], release["run_attempt"], release["commit"], approved_image(release["image"])]
        return hashlib.sha256(json.dumps(values).encode()).hexdigest()

    def entry(self, release: dict) -> dict | None:
        return self.agent.state.get("github_deployments", {}).get(self.key(release))

    def queue(self, release: dict, state: str) -> None:
        require(state in {"pending", "in_progress", "success", "failure", "error"}, "INVALID_REPORT_STATE")
        key = self.key(release)
        entries = self.agent.state.setdefault("github_deployments", {})
        entry = entries.setdefault(key, {"release": {k: release[k] for k in ("commit", "run_id", "run_attempt", "image")},
                                        "creation": "ready", "events": []})
        if entry["events"] and entry["events"][-1]["state"] == state:
            self.agent.save()
            return
        timestamp = datetime.now(timezone.utc).isoformat()
        entry["events"].append({"state": state, "timestamp": timestamp, "delivery": "ready",
            "description": f"{state} SQCD {key[:20]}:{len(entry['events']) + 1} {timestamp}"})
        # The caller's pending/last_success/failed changes share this atomic save.
        self.agent.save()

    def payload(self, key: str, entry: dict) -> dict:
        return {"agent": "securequote-local-cd", "key": key, **entry["release"],
                "timestamp": entry["events"][0]["timestamp"],
                "workflow_url": f"https://github.com/{REPOSITORY}/actions/runs/{entry['release']['run_id']}"}

    def validate_record(self, record: dict, key: str, entry: dict) -> None:
        require(positive_integer(record.get("id")) and record.get("sha") == entry["release"]["commit"]
                and record.get("ref") == entry["release"]["commit"] and record.get("environment") == "minikube"
                and record.get("task") == "deploy" and record.get("payload") == self.payload(key, entry),
                "REPORT_RECORD_MISMATCH")

    def deliver(self, key: str, entry: dict) -> None:
        api = self.agent.api
        if entry.get("retry_at", 0) > time.time():
            return
        if not entry.get("deployment_id"):
            rows = api.deployment_rows("/deployments?" + urlencode({"sha": entry["release"]["commit"],
                                                                     "environment": "minikube", "task": "deploy"}))
            found = [row for row in rows if isinstance(row.get("payload"), dict) and row["payload"].get("key") == key]
            require(len(found) <= 1, "REPORT_DUPLICATE_REQUIRES_REVIEW")
            if found:
                record = found[0]
            else:
                require(entry["creation"] != "uncertain", "REPORT_CREATE_UNCERTAIN_REQUIRES_REVIEW")
                self.budget()
                entry["creation"] = "uncertain"
                self.agent.save()
                try:
                    record = api.deployment_post("/deployments", {"ref": entry["release"]["commit"],
                        "environment": "minikube", "task": "deploy", "auto_merge": False,
                        # Actual attempt-specific required jobs were checked by approve().
                        "required_contexts": [], "production_environment": False, "transient_environment": False,
                        "description": "SecureQuote verified local deployment", "payload": self.payload(key, entry)})
                except ReportingRejected:
                    entry["creation"] = "ready"
                    raise
            self.validate_record(record, key, entry)
            entry.update(deployment_id=record["id"], creation="sent")
            self.agent.save()
        # Verify persisted ID binding, rather than trusting an unrelated remote ID.
        path = f"/deployments/{entry['deployment_id']}"
        self.budget()
        self.validate_record(api.api(path), key, entry)
        for event in entry["events"]:
            if event["delivery"] == "sent":
                continue
            self.budget()
            body = {"state": event["state"], "description": event["description"],
                    "log_url": self.payload(key, entry)["workflow_url"], "auto_inactive": False}
            existing = api.deployment_rows(path + "/statuses")
            found = [row for row in existing if all(row.get(k) == body[k] for k in ("state", "description", "log_url"))]
            if not found:
                require(event["delivery"] != "uncertain", "REPORT_STATUS_UNCERTAIN_REQUIRES_REVIEW")
                self.budget()
                event["delivery"] = "uncertain"
                self.agent.save()
                try:
                    result = api.deployment_post(path + "/statuses", body)
                    require(all(result.get(k) == body[k] for k in ("state", "description", "log_url")), "REPORT_WRITE_UNCERTAIN")
                except ReportingRejected:
                    event["delivery"] = "ready"
                    raise
            event["delivery"] = "sent"
            self.agent.save()
        entry.pop("error", None)
        entry.pop("retry_at", None)
        self.agent.save()

    def flush(self) -> None:
        for key, entry in self.agent.state.get("github_deployments", {}).items():
            if time.monotonic() >= self.deadline:
                return
            if entry.get("deployment_id") and all(e["delivery"] == "sent" for e in entry["events"]):
                continue
            try:
                self.deliver(key, entry)
            except Exception as error:
                code = str(error) if isinstance(error, DeploymentError) else "REPORT_EXECUTION_ERROR"
                entry["error"] = code if re.fullmatch(r"[A-Z][A-Z0-9_]{1,100}", code) else "REPORT_EXECUTION_ERROR"
                if isinstance(error, ReportingRejected):
                    entry["retry_at"] = error.retry_at
                self.agent.save()

    def summary(self) -> list[dict]:
        return [{"run_id": e["release"]["run_id"], "commit": e["release"]["commit"],
                 "image": e["release"]["image"], "deployment_id": e.get("deployment_id"),
                 "desired_state": e["events"][-1]["state"],
                 "reporting_status": "DELIVERED" if e.get("deployment_id") and all(
                     row["delivery"] == "sent" for row in e["events"]) else "PENDING",
                 "error": e.get("error")} for e in self.agent.state.get("github_deployments", {}).values()]


class Agent:
    def __init__(self, config: Config, api: GitHub, kube: Kubernetes):
        self.config, self.api, self.kube = config, api, kube
        self.path = config.state_dir / "state.json"
        self.active = None
        self.signature_verification = "NOT_RUN"
        self.check_only = False
        self.state = parse_json(self.path.read_bytes()) if self.path.exists() else {
            "schema_version": 1, "repository_id": config.repository_id, "workflow_id": config.workflow_id}
        require(self.state.get("schema_version") == 1 and self.state.get("repository_id") == config.repository_id
                and self.state.get("workflow_id") == config.workflow_id, "STATE_IDENTITY_MISMATCH")
        self.reporter = DeploymentReporter(self)

    def save(self) -> None:
        atomic_json(self.path, self.state)

    def evidence(self, status: str, release: dict | None = None, *, flush_reporting=True, **extra) -> dict:
        if flush_reporting and not self.check_only:
            self.reporter.flush()
        report = {"schema_version": 1, "status": status, "timestamp": datetime.now(timezone.utc).isoformat(),
                  "repository": REPOSITORY, "workflow_id": self.config.workflow_id,
                  "release": release, "signature_verification": self.signature_verification,
                  "github_deployments": self.reporter.summary(), **extra}
        filename = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".json"
        atomic_json(self.config.state_dir / "evidence" / filename, report)
        return report

    def approve(self, run_id: int, *, require_head: bool, record_progress=True) -> dict:
        head = identity(self.api, self.config)
        candidate = validate_run(self.api.api(f"/actions/runs/{run_id}"), self.config)
        if record_progress:
            self.active = candidate
        require(not require_head or candidate["commit"] == head, "STALE_MAIN_HEAD")
        required_jobs(self.api, candidate)
        release = release_evidence(self.api, self.config, candidate)
        if record_progress:
            self.active = release
        validate_application_manifest(self.api.image_manifest(release["image"]), release)
        if record_progress:
            self.signature_verification = "ERROR"
        self.kube.verify_signature(release)
        if record_progress:
            self.signature_verification = "PASS"
        return release

    def fail_and_rollback(self, candidate: dict, previous: dict | None, error: str) -> dict:
        rollback = "NOT_ATTEMPTED"
        rollback_error = None
        try:
            live = self.kube.get("deployment", "securequote")
            current = deployment_image(live)
            marker = live["metadata"].get("annotations", {})
            if current != candidate["image"]:
                rollback = "UNCHANGED" if previous and current == previous["image"] else "DRIFT_REQUIRES_REVIEW"
            else:
                require(previous is not None and marker.get("securequote.local/ci-run-id") == str(candidate["run_id"])
                        and marker.get("securequote.local/ci-attempt") == str(candidate["run_attempt"])
                        and live["metadata"].get("uid") == self.state.get("pending", {}).get("deployment_uid")
                        and matches(render(self.config, candidate, live)["spec"], live["spec"]), "ROLLBACK_NOT_AUTHORIZED")
                verified = self.approve(previous["run_id"], require_head=False, record_progress=False)
                require(verified == previous, "ROLLBACK_RELEASE_CHANGED")
                document = render(self.config, previous, live)
                self.kube.admission(document)
                self.kube.k("replace", "-f", "-", body=document)
                self.kube.healthy(previous, wait=True)
                self.state["last_success"] = previous
                rollback = "SUCCEEDED"
        except Exception as failure:
            rollback = "FAILED_REQUIRES_REVIEW"
            rollback_error = str(failure) if isinstance(failure, DeploymentError) else "ROLLBACK_EXECUTION_ERROR"
        self.state.pop("pending", None)
        self.state["failed"] = candidate
        self.reporter.queue(candidate, "failure")  # Retain high-water even after rollback.
        return self.evidence("FAILED", candidate, error=error, rollback_status=rollback,
                             rollback_release=previous if rollback == "SUCCEEDED" else None, rollback_error=rollback_error)

    def recover(self) -> dict:
        pending = self.state["pending"]
        candidate, previous = pending["release"], pending.get("previous")
        try:
            require(self.approve(candidate["run_id"], require_head=False) == candidate, "PENDING_RELEASE_CHANGED")
            live = self.kube.get("deployment", "securequote")
            require(live["metadata"].get("uid") == pending.get("deployment_uid")
                    and matches(render(self.config, candidate, live)["spec"], live["spec"]), "PENDING_DEPLOYMENT_DRIFT")
            self.kube.healthy(candidate, wait=True)
        except Exception:
            return self.fail_and_rollback(candidate, previous, "INTERRUPTED_DEPLOYMENT")
        self.state.update(last_success=candidate)
        self.state.pop("pending", None)
        self.reporter.queue(candidate, "success")
        return self.evidence("RECOVERED", candidate, signature_verification="PASS", rollout="PASS", health="PASS")

    def tick(self, *, check_only=False, retry_failed=False) -> dict:
        self.check_only = check_only
        self.reporter.deadline = time.monotonic() + 60
        if not check_only:
            self.reporter.flush()
        try:
            return self._tick(check_only=check_only, retry_failed=retry_failed)
        except Exception:
            if not check_only and self.active and "image" in self.active:
                entry = self.reporter.entry(self.active)
                if entry and entry["events"][-1]["state"] in {"pending", "in_progress"}:
                    self.reporter.queue(self.active, "error")
                self.reporter.flush()
            raise

    def _tick(self, *, check_only=False, retry_failed=False) -> dict:
        self.kube.identity()
        require(not check_only or not self.state.get("pending"), "PENDING_REQUIRES_RECOVERY")
        if self.state.get("pending"):
            return self.recover()
        head = identity(self.api, self.config)
        rows = self.api.api(f"/actions/workflows/{self.config.workflow_id}/runs?branch=main&event=push&status=success&per_page=100")["workflow_runs"]
        rows = [row for row in rows if row.get("head_sha") == head]
        if not rows:
            return self.evidence("NO_ELIGIBLE_RELEASE")
        candidates = [validate_run(row, self.config) for row in rows]
        selected = max(candidates, key=order)
        self.active = selected
        release = self.approve(selected["run_id"], require_head=True)
        require(all(release[k] == selected[k] for k in selected), "RUN_ATTEMPT_CHANGED")
        highwater = self.state.get("highwater")
        require(not highwater or order(release) >= order(highwater), "STALE_RELEASE")
        require(not highwater or order(release) != order(highwater) or release["run_id"] == highwater["run_id"], "RUN_ORDER_MISMATCH")
        require(retry_failed or self.state.get("failed") != release, "FAILED_RELEASE_REQUIRES_REVIEW")
        previous = self.state.get("last_success")
        if previous and previous["commit"] != release["commit"]:
            comparison = self.api.api(f"/compare/{previous['commit']}...{release['commit']}")
            require(comparison.get("status") == "ahead", "DIVERGED_OR_STALE_HISTORY")
        live = self.kube.get("deployment", "securequote")
        current = deployment_image(live)  # Existing resources are an operator bootstrap prerequisite.
        document = render(self.config, release, live)
        if not check_only:
            entry = self.reporter.entry(release)
            if not entry or (retry_failed and entry["events"][-1]["state"] in {"failure", "error"}):
                self.reporter.queue(release, "pending")
                self.reporter.flush()
        self.kube.admission(document)
        if check_only:
            return self.evidence("READY_FOR_REVIEW", release, signature_verification="PASS", kyverno_admission="PASS")
        if current == release["image"]:
            self.kube.healthy(release)
            self.state.update(highwater=release, last_success=release)
            self.state.pop("failed", None)
            self.reporter.queue(release, "success")
            return self.evidence("ALREADY_DEPLOYED", release, signature_verification="PASS", rollout="PASS", health="PASS")
        self.reporter.queue(release, "in_progress")
        self.reporter.flush()
        # No reporting network calls between this recheck and the real write.
        fresh = validate_run(self.api.api(f"/actions/runs/{release['run_id']}"), self.config)
        require(fresh == selected and identity(self.api, self.config) == release["commit"], "RELEASE_ADVANCED_DURING_CHECKS")
        prior = previous if previous and previous["image"] == current else None
        self.state.update(highwater=release, pending={"release": release, "previous": prior, "deployment_uid": live["metadata"]["uid"]})
        self.save()  # Durable intent before mutation; recover after interruption.
        try:
            self.kube.k("replace", "-f", "-", body=document)
            self.kube.healthy(release, wait=True)
        except Exception as error:
            return self.fail_and_rollback(release, prior, str(error) if isinstance(error, DeploymentError) else "DEPLOYMENT_EXECUTION_ERROR")
        self.state.update(last_success=release)
        self.state.pop("pending", None)
        self.state.pop("failed", None)
        self.reporter.queue(release, "success")
        return self.evidence("DEPLOYED", release, signature_verification="PASS", kyverno_admission="PASS", rollout="PASS", health="PASS")


def trusted_install(config: Config) -> None:
    root = Path(__file__).resolve().parent
    paths = [root, config.manifests, config.manifests / "deployment.yaml", Path(config.kubectl), Path(config.cosign)]
    # Include the installed environment/packages, not just the entry-point script.
    paths.extend(root.rglob("*"))
    for path in paths:
        resolved = path.resolve(strict=True)
        for target in (path, *path.parents, resolved, *resolved.parents):
            metadata = target.stat()
            require(metadata.st_uid == 0 and metadata.st_mode & 0o022 == 0, "INSTALLATION_NOT_ROOT_PROTECTED")


@contextmanager
def exclusive_lock(folder: Path):
    import fcntl  # Linux deployment host only; pure logic is tested on Windows.
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "deploy.lock").open("a", encoding="utf-8") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeploymentError("DEPLOYMENT_ALREADY_RUNNING") from None
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-id", type=int, required=True)
    parser.add_argument("--workflow-id", type=int, required=True)
    parser.add_argument("--manifests", type=Path, default=Path("/opt/securequote-cd/k8s"))
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/securequote-cd"))
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--context", default="securequote-cd")
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--retry-failed", action="store_true")
    args = parser.parse_args()
    config = Config(args.repository_id, args.workflow_id, args.manifests, args.state_dir, args.kubeconfig, args.context)
    agent = None
    try:
        require(sys.platform == "linux" and os.geteuid() != 0, "NON_ROOT_LINUX_SERVICE_REQUIRED")
        require(positive_integer(config.repository_id) and positive_integer(config.workflow_id), "PIN_NUMERIC_REPOSITORY_AND_WORKFLOW_IDS")
        trusted_install(config)
        with exclusive_lock(config.state_dir):
            api = GitHub(args.token_file.read_text(encoding="utf-8"))
            agent = Agent(config, api, Kubernetes(config))
            report = agent.tick(check_only=args.check_only, retry_failed=args.retry_failed)
            print(json.dumps(report, sort_keys=True))
            return 1 if report["status"] == "FAILED" else 0
    except Exception as error:
        code = str(error) if isinstance(error, DeploymentError) else "DEPLOYMENT_EXECUTION_ERROR"
        status = "SKIPPED_ALREADY_RUNNING" if code == "DEPLOYMENT_ALREADY_RUNNING" else "ERROR"
        # The with-block has released flock. tick() already attempted reporting
        # under that lock; never perform state/API writes from this error handler.
        report = agent.evidence(status, agent.active, error=code, flush_reporting=False) if agent else {"status": status, "error": code}
        print(json.dumps(report, sort_keys=True))
        return 0 if code == "DEPLOYMENT_ALREADY_RUNNING" else 1


if __name__ == "__main__":
    raise SystemExit(main())
