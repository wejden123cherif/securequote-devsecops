"""Read-only GitHub evidence -> bounded, sanitized Prometheus build snapshots.

No scripts from artifacts are executed, and no scanner or deployment is invoked.
The HTTP server serves cached metrics; scraping never initiates GitHub requests.
"""
import argparse
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile

from scripts import security_policy as policy

REPO = "wejden123cherif/securequote-devsecops"
WORKFLOW = ".github/workflows/devsecops.yml"
API = "https://api.github.com/repos/" + REPO
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN")
STATES = {"PASS": 1, "FAIL": 0, "ERROR": -1, "SKIPPED": -2, "MISSING_EVIDENCE": -3,
          "NOT_RUN": -4, "INFORMATIONAL": 2}
JOBS = {"application": "application-tests", "secrets": "secret-scanning", "static": "static-analysis",
        "container": "container-security", "gate": "security-gate", "release": "publish-sign"}
CONTROLS = {"application": ["tests"], "secrets": ["gitleaks-git", "gitleaks-dir"],
            "static": ["semgrep", "hadolint"], "container": ["trivy", "sbom", "grype", "exceptions"],
            "gate": ["security-gate"], "release": ["cosign"]}
LIMIT = 64_000_000
NORMALIZER_VERSION = 1


def require(value, code):
    if not value:
        raise ValueError(code)


def loads(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    def constant(_):
        raise ValueError("NONFINITE_JSON")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=constant)


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None, "TIMESTAMP_TIMEZONE_REQUIRED")
    return parsed.timestamp()


def atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(data, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class GitHub:
    """GET only. Never forwards GitHub authorization to artifact storage."""
    def __init__(self, token_path):
        self.token_path = Path(token_path)
        self.opener = build_opener(NoRedirect())
        self.retry_at = 0

    def get(self, path, *, binary=False):
        require((path == "" or path.startswith("/")) and ".." not in path, "INVALID_API_PATH")
        require(time.time() >= self.retry_at, "GITHUB_RATE_COOLDOWN")
        require(self.token_path.is_file(), "CREDENTIAL_UNAVAILABLE")
        token = self.token_path.read_text().strip()
        require(token and "\n" not in token and "\r" not in token, "CREDENTIAL_UNAVAILABLE")
        request = Request(API + path, headers={"Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10",
            "User-Agent": "SecureQuote-readonly-metrics"})
        try:
            with self.opener.open(request, timeout=25) as response:
                data = response.read(LIMIT + 1)
                require(response.status == 200 and len(data) <= LIMIT, "INVALID_API_RESPONSE")
                return data if binary else loads(data)
        except HTTPError as error:
            if error.code == 302 and binary:
                url = error.headers.get("Location", "")
                parsed = urlparse(url)
                require(parsed.scheme == "https" and parsed.port in {None, 443} and not parsed.username
                        and not parsed.password and parsed.hostname and parsed.hostname.endswith(
                        (".blob.core.windows.net", ".actions.githubusercontent.com", ".githubusercontent.com")), "UNTRUSTED_ARTIFACT_HOST")
                with self.opener.open(Request(url, headers={"User-Agent": "SecureQuote-readonly-metrics"}), timeout=40) as response:
                    data = response.read(LIMIT + 1)
                    require(response.status == 200 and len(data) <= LIMIT, "ARTIFACT_TOO_LARGE")
                    return data
            if error.code in {403, 429}:
                after = error.headers.get("Retry-After", "")
                reset = error.headers.get("X-RateLimit-Reset", "")
                self.retry_at = max(time.time() + 300, time.time() + int(after) if after.isdigit() else 0,
                                    int(reset) if reset.isdigit() else 0)
            # Bounded polling, not immediate retry loops or raw API diagnostics.
            raise ValueError("GITHUB_HTTP_" + str(error.code)) from None
        except (URLError, TimeoutError, OSError):
            raise ValueError("GITHUB_UNAVAILABLE") from None

    def archive(self, artifact):
        body = self.get(f"/actions/artifacts/{artifact['id']}/zip", binary=True)
        require(artifact.get("digest") == "sha256:" + hashlib.sha256(body).hexdigest(), "ARTIFACT_HASH_MISMATCH")
        # Existing governance artifacts include this ancillary validation file
        # without a producer inventory. Never consume it as control evidence.
        auxiliary = {"governance/validation.json"} if re.fullmatch(
            r"governance-compliance-[1-9][0-9]*", artifact.get("name", "")) else set()
        return unpack(body, auxiliary=auxiliary)


def unpack(body, *, auxiliary=frozenset()):
    """Read data in memory. Validate each producer's exact checksum inventory."""
    files = {}
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        require(len(archive.infolist()) <= 150, "ARCHIVE_FILE_LIMIT")
        total = 0
        for entry in archive.infolist():
            path = PurePosixPath(entry.filename)
            require(not path.is_absolute() and ".." not in path.parts and "\\" not in entry.filename
                    and not stat.S_ISLNK(entry.external_attr >> 16), "UNSAFE_ARCHIVE")
            if entry.is_dir():
                continue
            require(entry.filename not in files, "DUPLICATE_ARCHIVE_ENTRY")
            total += entry.file_size
            require(total <= LIMIT * 2 and entry.file_size <= LIMIT, "ARCHIVE_TOO_LARGE")
            files[entry.filename] = archive.read(entry)
    inventories = [key for key in files if PurePosixPath(key).name == "checksums.json"]
    require(inventories, "MISSING_CHECKSUMS")
    covered = set(inventories)
    for name in inventories:
        prefix = name.removesuffix("checksums.json")
        inventory = loads(files[name])
        require(isinstance(inventory, dict) and inventory, "INVALID_CHECKSUMS")
        actual = {k[len(prefix):] for k in files if k.startswith(prefix) and not k.endswith("checksums.json")}
        require(set(inventory) == actual, "EVIDENCE_INVENTORY_MISMATCH")
        for key, digest in inventory.items():
            full = prefix + key
            require(full in files and hashlib.sha256(files[full]).hexdigest() == digest, "EVIDENCE_HASH_MISMATCH")
            covered.add(full)
    require(set(files) - covered <= auxiliary, "UNCHECKSUMMED_EVIDENCE")
    return {key: value for key, value in files.items() if key in covered}


def json_file(files, name):
    matches = [body for key, body in files.items() if PurePosixPath(key).name == name]
    require(len(matches) == 1, "MISSING_OR_AMBIGUOUS_REPORT")
    return loads(matches[0])


def scope(run, attempt):
    return {"commit": run["head_sha"], "run_id": str(run["id"]), "run_attempt": str(attempt),
            "event": "push", "ref": "refs/heads/main"}


def normalize(run, attempt, artifacts, download):
    """Only aggregate counts/statuses survive; raw findings never enter the cache."""
    result = {"normalizer_version": NORMALIZER_VERSION,
              "run_id": str(run["id"]), "attempt": str(attempt), "number": str(run["run_number"]),
              "commit": run["head_sha"], "created": timestamp(run["created_at"]), "conclusion": run["conclusion"],
              "controls": {}, "vulnerabilities": {}, "fixes": {}, "secrets": {}, "exceptions": {}, "compliance": [], "sources": {}}
    for job, names in CONTROLS.items():
        name = f"release-verification-{attempt}" if job == "release" else f"evidence-{job}-{attempt}"
        rows = [a for a in artifacts if a.get("name") == name and not a.get("expired")]
        for control in names: result["controls"][control] = "MISSING_EVIDENCE"
        if not rows:
            continue
        try:
            require(len(rows) == 1, "AMBIGUOUS_ARTIFACT")
            associated = rows[0].get("workflow_run", {})
            require(associated.get("id") == run["id"] and associated.get("head_sha") == run["head_sha"]
                    and associated.get("repository_id") == run["repository"]["id"], "ARTIFACT_SCOPE_MISMATCH")
            files = download(rows[0])
            data = json_file(files, "status.json")
            require(data.get("schema_version") == 1 and data.get("job") == job and data.get("context") == scope(run, attempt), "REPORT_SCOPE_MISMATCH")
            result["sources"][job] = {"id": rows[0]["id"], "digest": rows[0]["digest"]}
            controls = data["controls"]
            if job == "gate":
                require(data.get("decision") in {"PASS", "FAIL"}, "INVALID_GATE_DECISION")
                result["controls"]["security-gate"] = "ERROR" if any(
                    row.get("status") in {"ERROR", "SKIPPED"} for row in controls.values()) else data["decision"]
                continue
            if job == "release":
                publication = json_file(files, "publication.json")
                require(publication.get("context") == scope(run, attempt), "RELEASE_CONTEXT_MISMATCH")
                result["controls"]["cosign"] = controls.get("publish-sign-verify", {}).get("status", "ERROR")
                if result["controls"]["cosign"] == "PASS":
                    require(publication.get("state") == "SIGNED_AND_VERIFIED" and publication.get("verification_status") == "PASS"
                            and publication.get("identity") == f"https://github.com/{REPO}/{WORKFLOW}@refs/heads/main"
                            and publication.get("issuer") == "https://token.actions.githubusercontent.com"
                            and re.fullmatch(r"ghcr.io/" + re.escape(REPO) + r"@sha256:[0-9a-f]{64}", publication.get("digest_reference", ""))
                            and json_file(files, "cosign-verification.json"), "RELEASE_VERIFICATION_MISSING")
                continue
            for control in names:
                recorded = controls.get(control, {})
                state = recorded.get("status", "MISSING_EVIDENCE")
                require(state in STATES, "UNKNOWN_CONTROL_STATE")
                result["controls"][control] = state
                if state in {"ERROR", "SKIPPED", "MISSING_EVIDENCE", "NOT_RUN"}:
                    continue
                try:
                    if control in {"trivy", "grype"}:
                        raw = json_file(files, control + ".json")
                        if control == "trivy":
                            built = json_file(files, "build.json")
                            require(built.get("context") == scope(run, attempt), "BUILD_SCOPE_MISMATCH")
                            evaluated = policy.trivy_policy(raw, recorded["exit_code"], built["image_id"])
                            result["fixes"] = {"available": evaluated["fixable_critical"], "unavailable": evaluated["unfixed_critical"]}
                        else:
                            evaluated = policy.grype_policy(raw, recorded["exit_code"])
                        require(evaluated["status"] == state, "RECORDED_POLICY_MISMATCH")
                        result["vulnerabilities"][control] = {s: evaluated["counts"].get(s, 0) for s in SEVERITIES}
                    elif control.startswith("gitleaks-"):
                        evaluated = policy.gitleaks_policy(json_file(files, control + ".json"), recorded["exit_code"])
                        require(evaluated["status"] == state, "RECORDED_POLICY_MISMATCH")
                        result["secrets"][control] = evaluated["secret_count"]
                    elif control in {"semgrep", "hadolint"}:
                        evaluated = policy.static_policy(control, json_file(files, control + ".json"), recorded["exit_code"])
                        require(evaluated["status"] == state, "RECORDED_POLICY_MISMATCH")
                    elif control == "sbom":
                        bom = json_file(files, "sbom.cdx.json")
                        require(recorded.get("exit_code") == 0 and bom.get("bomFormat") == "CycloneDX"
                                and bom.get("specVersion") in {"1.6", "1.7"}
                                and isinstance(bom.get("components"), list) and bool(bom["components"]), "INVALID_SBOM_EVIDENCE")
                    elif control == "exceptions":
                        report = json_file(files, "exceptions.json")
                        require(report.get("context") == scope(run, attempt) and report.get("findings_suppressed") == 0, "INVALID_EXCEPTION_EVIDENCE")
                        counts = report["lifecycle_counts"]
                        require(all(type(v) is int and v >= 0 for v in counts.values()), "INVALID_EXCEPTION_COUNTS")
                        result["exceptions"] = {s: counts.get(s, 0) for s in ("active", "pending", "expired", "invalid", "unmatched", "remediation-review-required")}
                except Exception:
                    result["controls"][control] = "ERROR"
                    result["vulnerabilities"].pop(control, None)
                    if control == "trivy": result["fixes"] = {}
            if any(value not in STATES for value in result["controls"].values()):
                raise ValueError("UNKNOWN_CONTROL_STATE")
        except Exception:
            for control in names: result["controls"][control] = "ERROR"
    rows = [a for a in artifacts if a.get("name") == f"governance-compliance-{attempt}" and not a.get("expired")]
    if len(rows) == 1:
        try:
            associated = rows[0].get("workflow_run", {})
            require(associated.get("id") == run["id"] and associated.get("head_sha") == run["head_sha"]
                    and associated.get("repository_id") == run["repository"]["id"], "COMPLIANCE_ARTIFACT_SCOPE_MISMATCH")
            report = json_file(download(rows[0]), "compliance-report.json")
            require(report.get("context") == scope(run, attempt) and report.get("report_type") == "technical-alignment", "COMPLIANCE_SCOPE_MISMATCH")
            result["compliance"] = [{"id": row["control_id"], "state": row["execution_status"]}
                for row in report["controls"] if row.get("execution_status") in STATES and re.fullmatch(r"CTL-\d{3}", row.get("control_id", ""))]
        except Exception:
            pass  # Absence stays absent; no inferred compliance success.
    return result


def label(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def metric(name, labels, value):
    require(type(value) in {int, float}, "NON_NUMERIC_METRIC")
    return name + "{" + ",".join(k + '="' + label(v) + '"' for k, v in sorted(labels.items())) + "} " + str(value)


def metrics(snapshot, catalog):
    lines = [metric("securequote_collection_success", {}, snapshot.get("success", 0)),
             metric("securequote_collection_last_success_timestamp_seconds", {}, snapshot.get("last_success", 0)),
             metric("securequote_collection_error", {"code": snapshot.get("error", "NONE")}, 1)]
    rows = sorted(snapshot.get("runs", []), key=lambda r: (int(r["number"]), int(r["attempt"])))
    for index, row in enumerate(rows):
        labels = {"run_id": row["run_id"], "attempt": row["attempt"], "build": row["number"], "commit": row["commit"]}
        lines += [metric("securequote_build_info", {**labels, "conclusion": row["conclusion"]}, 1),
                  metric("securequote_build_timestamp_seconds", labels, row["created"]),
                  metric("securequote_build_latest", labels, int(index == len(rows) - 1))]
        for control, state in row["controls"].items():
            mode = "informational" if control in {"grype", "semgrep", "hadolint", "exceptions"} else "blocking"
            lines.append(metric("securequote_control_state", {**labels, "control": control, "mode": mode}, STATES[state]))
        for scanner, counts in row["vulnerabilities"].items():
            for severity, count in counts.items():
                lines.append(metric("securequote_vulnerabilities", {**labels, "scanner": scanner, "severity": severity}, count))
        for fix, count in row["fixes"].items():
            lines.append(metric("securequote_trivy_critical", {**labels, "fix": fix}, count))
        for mode, count in row["secrets"].items():
            lines.append(metric("securequote_secrets", {**labels, "scan": mode}, count))
        for state, count in row["exceptions"].items():
            lines.append(metric("securequote_exceptions", {**labels, "state": state}, count))
        if index == len(rows) - 1:
            statuses = {c["id"]: c["state"] for c in row["compliance"]}
            for control in catalog:
                lines.append(metric("securequote_compliance_control_state", {"control_id": control["id"], "name": control["name"],
                    "iso": ", ".join(control["iso"]), "dora": ", ".join(control["dora"]),
                    "evidence": f"https://github.com/{REPO}/actions/runs/{row['run_id']}/attempts/{row['attempt']}"},
                    STATES[statuses.get(control["id"], "MISSING_EVIDENCE")]))
    for record in snapshot.get("deployments", []):
        lines.append(metric("securequote_cd_status", record, 1))
    return "\n".join(lines) + "\n"


def runtime_metrics(path):
    """Optional operator-captured evidence; never infer current enforcement."""
    try:
        require(path.stat().st_size < 100_000, "RUNTIME_EVIDENCE_TOO_LARGE")
        report = loads(path.read_bytes())
        require(report.get("schema_version") == 1, "INVALID_RUNTIME_EVIDENCE")
        lines = []
        for row in report["controls"]:
            require(row["control"] in {"Falco", "Kyverno", "CD deployment"} and row["status"] in STATES, "INVALID_RUNTIME_CONTROL")
            observed = timestamp(row["observed_at"])
            require(0 <= time.time() - observed <= 86400, "STALE_RUNTIME_EVIDENCE")
            labels = {"control": row["control"], "basis": row["basis"]}
            lines.append(metric("securequote_runtime_control_state", labels, STATES[row["status"]]))
            lines.append(metric("securequote_runtime_observed_timestamp_seconds", labels, observed))
        return "\n".join(lines) + "\n"
    except Exception:
        return metric("securequote_runtime_evidence_available", {}, 0) + "\n"


class Collector:
    def __init__(self, api, config, state):
        self.api, self.config, self.path = api, config, Path(state)
        self.lock = threading.Lock()
        self.snapshot = loads(self.path.read_bytes()) if self.path.exists() else {"runs": [], "success": 0, "last_success": 0}
        require(1 <= config["history_limit"] <= 30, "INVALID_HISTORY_LIMIT")
        if hasattr(api, "retry_at"):
            api.retry_at = self.snapshot.get("retry_at", 0)

    def collect(self):
        try:
            repo = self.api.get("")
            require(repo["id"] == self.config["repository_id"] and repo["full_name"] == REPO, "REPOSITORY_MISMATCH")
            workflow = self.api.get(f"/actions/workflows/{self.config['workflow_id']}")
            require(workflow.get("path") == WORKFLOW and workflow.get("state") == "active", "WORKFLOW_MISMATCH")
            runs = self.api.get(f"/actions/workflows/{self.config['workflow_id']}/runs?branch=main&event=push&status=completed&per_page=30")["workflow_runs"]
            normalized = []
            for run in runs:
                require(run["repository"]["id"] == self.config["repository_id"] and run["repository"]["full_name"] == REPO
                        and run.get("event") == "push" and run.get("head_branch") == "main" and run.get("status") == "completed"
                        and run.get("workflow_id") == self.config["workflow_id"] and re.fullmatch(r"[0-9a-f]{40}", run["head_sha"]), "RUN_SCOPE_MISMATCH")
                age = time.time() - timestamp(run["created_at"])
                require(age >= -60, "FUTURE_RUN_TIMESTAMP")
                if age > 30 * 86400:
                    continue
                artifacts = self.api.get(f"/actions/runs/{run['id']}/artifacts?per_page=100")
                require(artifacts["total_count"] <= 100, "ARTIFACT_PAGINATION_LIMIT")
                for attempt in range(run["run_attempt"], max(0, run["run_attempt"] - 3), -1):
                    source = run if attempt == run["run_attempt"] else self.api.get(f"/actions/runs/{run['id']}/attempts/{attempt}")
                    old = next((r for r in self.snapshot.get("runs", []) if r["run_id"] == str(run["id"]) and r["attempt"] == str(attempt)), None)
                    compliance_available = any(a.get("name") == f"governance-compliance-{attempt}"
                        and not a.get("expired") for a in artifacts["artifacts"])
                    if (old and old.get("normalizer_version") == NORMALIZER_VERSION and old.get("sources")
                            and (old.get("compliance") or not compliance_available)
                            and all(v not in {"ERROR", "MISSING_EVIDENCE"} for v in old["controls"].values())):
                        normalized.append(old)
                    else:
                        normalized.append(normalize(source, attempt, artifacts["artifacts"], self.api.archive))
                    if len(normalized) >= self.config["history_limit"]: break
                if len(normalized) >= self.config["history_limit"]: break
            deployments = []
            for record in self.api.get("/deployments?environment=minikube&per_page=20"):
                payload = record.get("payload", {})
                if not isinstance(payload, dict) or payload.get("agent") != "securequote-local-cd": continue
                require(record.get("sha") == payload.get("commit") and re.fullmatch(r"ghcr.io/" + re.escape(REPO) + r"@sha256:[0-9a-f]{64}", payload.get("image", "")), "INVALID_CD_RECORD")
                statuses = self.api.get(f"/deployments/{record['id']}/statuses?per_page=1")
                if statuses:
                    state = statuses[0]["state"]
                    require(state in {"pending", "in_progress", "success", "failure", "error", "inactive", "queued"}, "INVALID_CD_STATE")
                    deployments.append({"deployment_id": str(record["id"]), "commit": record["sha"], "run_id": str(payload["run_id"]),
                                        "image": payload["image"], "state": state})
                    break  # Latest agent record only; no inference from unrelated deployments.
            with self.lock:
                self.snapshot = {"runs": normalized, "deployments": deployments, "success": 1, "last_success": time.time(), "error": "NONE"}
                atomic(self.path, self.snapshot)
        except Exception as error:
            code = str(error)
            code = code if re.fullmatch(r"[A-Z][A-Z0-9_]{1,70}", code) else "COLLECTION_FAILED"
            with self.lock:
                self.snapshot.update(success=0, error=code)
                self.snapshot["retry_at"] = getattr(self.api, "retry_at", 0)
                atomic(self.path, self.snapshot)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/config/config.json"))
    parser.add_argument("--token-file", type=Path, default=Path("/credential/token"))
    parser.add_argument("--state", type=Path, default=Path("/state/history.json"))
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    config = loads(args.config.read_bytes())
    catalog = loads(Path("/config/catalog.json").read_bytes())
    collector = Collector(GitHub(args.token_file), config, args.state)
    if args.once:
        collector.collect()
        print(json.dumps({"success": collector.snapshot["success"], "error": collector.snapshot.get("error"),
                          "builds": len(collector.snapshot["runs"])}))
        return
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in {"/metrics", "/healthz"}:
                self.send_error(404)
                return
            with collector.lock:
                body = (metrics(collector.snapshot, catalog) + runtime_metrics(Path("/config/runtime.json"))).encode() if self.path == "/metrics" else b"healthy\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    def loop():
        while True:
            collector.collect()
            time.sleep(300)
    threading.Thread(target=loop, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 9109), Handler).serve_forever()


if __name__ == "__main__":
    main()
