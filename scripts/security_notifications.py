"""Notify from verified evidence; never run scanners or change release decisions.

Only allowlisted vulnerability metadata enters issues. Secret locations are
hashed for deduplication and are never rendered. Network writes happen only in
main(), behind the same repository/event/ref checks as the workflow job.
"""

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from scripts.evidence import Evidence, ROOT, context, verify_checksums, write_json
from scripts.security_policy import (
    ReportError, gitleaks_policy, load_json, require, sbom_policy, trivy_policy,
)

REPOSITORY = "wejden123cherif/securequote-devsecops"
BRANCHES = {"main", "demo/trivy-security-gate"}
LABELS = {"security": "b60205", "securequote-security": "5319e7",
          "scanner:trivy": "d93f0b", "severity:critical": "b60205",
          "secret-detection": "b60205"}
MARKER = re.compile(r"<!-- securequote-notification:v1 ([0-9a-f]{64}) (\{[^\n]+\}) -->")


def trusted_push() -> bool:
    return (os.getenv("GITHUB_REPOSITORY") == REPOSITORY
            and os.getenv("GITHUB_EVENT_NAME") == "push"
            and os.getenv("GITHUB_REF") in {"refs/heads/" + b for b in BRANCHES})


def field(value: Any) -> str:
    """Reject markup, mentions, control characters and unbounded scanner text."""
    require(isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_:~/\-]{0,199}", value)),
            "Unsupported public finding metadata")
    return value


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def fingerprint(scope: dict) -> str:
    return hashlib.sha256(canonical(scope).encode()).hexdigest()


def package_name(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name


def validate_finding(item: dict) -> None:
    require(isinstance(item, dict) and set(item) == {"scope", "installed_versions", "fixed_versions", "severity"},
            "Invalid managed issue metadata")
    scope = item["scope"]
    require(isinstance(scope, dict) and scope.get("branch") in BRANCHES, "Invalid issue branch")
    if scope.get("control") == "trivy":
        require(set(scope) == {"branch", "control", "vulnerability_id", "package", "ecosystem"}, "Invalid vulnerability scope")
        for key in ("vulnerability_id", "package", "ecosystem"):
            field(scope[key])
        require(item["severity"] == "CRITICAL", "Invalid blocking severity")
    else:
        require(scope.get("control") in {"gitleaks-git", "gitleaks-dir", "export-source-check"}
                and set(scope) == {"branch", "control", "location_hash"}
                and bool(re.fullmatch(r"[0-9a-f]{64}", scope.get("location_hash", "")))
                and item["severity"] == "SECRET", "Invalid secret scope")
    for key in ("installed_versions", "fixed_versions"):
        require(isinstance(item[key], list) and len(item[key]) <= 100, "Invalid issue versions")
        for value in item[key]:
            field(value)
    if scope["control"] == "trivy":
        require(bool(item["installed_versions"]) and bool(item["fixed_versions"]), "Missing vulnerability versions")


def read_evidence(root: Path, job: str) -> tuple[Path, dict]:
    folder = root / f"evidence-{job}-{context()['run_attempt']}"
    verify_checksums(folder)
    data = load_json(folder / "status.json")
    require(data.get("schema_version") == 1 and data.get("job") == job, "Evidence job/schema mismatch")
    require(data.get("context") == context(), "Evidence belongs to another run/commit/ref")
    require(data.get("tools") == load_json(ROOT / "security/tools.json"), "Tool pin evidence mismatch")
    return folder, data


def exit_code(data: dict, scanner: str) -> int:
    control_code = data.get("controls", {}).get(scanner, {}).get("exit_code")
    code = data.get("process_exit_codes", {}).get(scanner, control_code)
    require(type(code) is int and (control_code is None or control_code == code), "Missing/inconsistent scanner exit code")
    return code


def secret_findings(rows: list, control: str, branch: str) -> list[dict]:
    items = []
    for row in rows:
        # Never use Secret, Match, snippets, author, message or raw error text.
        location = [row.get("RuleID"), row.get("File"), row.get("StartLine")]
        require(isinstance(location[0], str) and isinstance(location[1], str)
                and type(location[2]) is int, "Incomplete redacted secret location")
        scope = {"control": control, "branch": branch, "location_hash": fingerprint({"location": location})}
        items.append({"scope": scope, "installed_versions": [], "fixed_versions": [], "severity": "SECRET"})
    return items


def collect_snapshot(root: Path, gate_result: str) -> dict:
    """Re-evaluate the two blocking scanners independently of aggregate errors.

An early export-preflight error can hide nested Trivy results in the gate's
summary. Validate producer evidence directly instead of treating that error as
a vulnerability, or losing a separately proven blocking finding.
"""
    require(trusted_push(), "Notifications require a trusted push")
    _, gate = read_evidence(root, "gate")
    decision = gate.get("decision")
    require((gate_result, decision) in {("success", "PASS"), ("failure", "FAIL")}, "Missing/inconsistent gate decision")
    branch = context()["ref"].removeprefix("refs/heads/")
    snapshot: dict = {"gate_decision": decision, "findings": {}, "observed": [], "coverage": [],
                      "verified": [], "inventory": [], "errors": []}

    def assess(name: str, function: Callable[[], None]) -> None:
        try:
            function()
        except Exception:
            # No exception strings or raw scanner data enter public evidence.
            snapshot["errors"].append(name + ": evidence unavailable or invalid")

    def add(item: dict) -> None:
        validate_finding(item)
        key = fingerprint(item["scope"])
        existing = snapshot["findings"].setdefault(key, item)
        for name in ("fixed_versions", "installed_versions"):
            existing[name] = sorted(set(existing[name] + item[name]))

    def secrets() -> None:
        folder, data = read_evidence(root, "secrets")
        for mode in ("git", "dir"):
            name = "gitleaks-" + mode

            def scan(name: str = name) -> None:
                rows = load_json(folder / f"{name}.json")
                gitleaks_policy(rows, exit_code(data, name))
                items = secret_findings(rows, name, branch)
                for item in items:
                    add(item)
                snapshot["verified"].append(name)
            assess(name, scan)
    assess("secrets", secrets)

    def container() -> None:
        folder, data = read_evidence(root, "container")
        built = load_json(folder / "build.json")
        image = built.get("image_id", "")
        require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}", image)), "Invalid image identity")
        require(built.get("context") == context() and built.get("tag") == "securequote:sha-" + context()["commit"]
                and data["controls"]["build"]["image_id"] == image
                and data["controls"]["build"]["status"] == "PASS", "Build image/context mismatch")

        def trivy() -> None:
            report = load_json(folder / "trivy.json")
            trivy_policy(report, exit_code(data, "trivy"), image)
            observed, items = [], []
            for target in report["Results"]:
                ecosystem = "pypi" if target["Type"] == "python-pkg" else ("deb" if target["Type"] == "debian" else field(target["Type"]))
                for row in target.get("Vulnerabilities", []):
                    scope = {"branch": branch, "control": "trivy", "ecosystem": ecosystem,
                             "vulnerability_id": field(row["VulnerabilityID"]),
                             "package": package_name(field(row["PkgName"]), ecosystem)}
                    observed.append(fingerprint(scope))  # Includes non-blocking sightings.
                    if row["Severity"] == "CRITICAL" and row.get("FixedVersion", "").strip():
                        versions = sorted({field(v.strip()) for v in row["FixedVersion"].split(",") if v.strip()})
                        items.append({"scope": scope, "severity": "CRITICAL", "fixed_versions": versions,
                                      "installed_versions": [field(row.get("InstalledVersion"))]})
            for item in items:
                add(item)
            snapshot["observed"] = sorted(set(observed))
            snapshot["coverage"] = sorted({"pypi" if t["Type"] == "python-pkg" else
                                           ("deb" if t["Type"] == "debian" else t["Type"])
                                           for t in report["Results"]})
            snapshot["verified"].append("trivy")
        assess("trivy", trivy)

        def inventory() -> None:
            report = load_json(folder / "sbom.cdx.json")
            require(data["controls"]["sbom"]["image_id"] == image, "SBOM image mismatch")
            sbom_policy(report, exit_code(data, "sbom"))
            packages = []
            for component in report["components"]:
                # Only exact Debian/PyPI package URLs can prove automatic remediation.
                match = re.fullmatch(r"pkg:(pypi|deb)/([^@]+)@([^?#]+)(?:[?#].*)?", component.get("purl", ""))
                if not match:
                    continue
                ecosystem, path, version = match.groups()
                name = unquote(path.split("/")[-1])
                version = field(unquote(version))
                require(component.get("version") == version, "SBOM package version mismatch")
                packages.append({"ecosystem": ecosystem, "package": package_name(field(name), ecosystem), "version": version})
            snapshot["inventory"] = packages
            snapshot["verified"].append("sbom")
        assess("sbom", inventory)

        if (folder / "export-source-check.json").exists():
            def export_secrets() -> None:
                report = load_json(folder / "export-source-check.json")
                require(report.get("context") == context() and report.get("status") in {"PASS", "FAIL"}
                        and report.get("exit_code") in (0, 10), "Export secret check failed to execute")
                rows = report.get("findings")
                require(isinstance(rows, list) and type(report.get("secret_count")) is int
                        and report["secret_count"] == len(rows)
                        and (report["status"] == "FAIL") == bool(rows)
                        and (report["exit_code"] != 10 or bool(rows)), "Invalid export secret evidence")
                for item in secret_findings(rows, "export-source-check", branch):
                    add(item)
                snapshot["verified"].append("export-source-check")
            assess("export-source-check", export_secrets)
    assess("container", container)
    require(decision != "PASS" or not snapshot["findings"], "Passing gate conflicts with blocking reports")
    return snapshot


def run_url() -> str:
    current = context()
    require(bool(re.fullmatch(r"[0-9]+", current["run_id"])) and bool(re.fullmatch(r"[0-9]+", current["run_attempt"]))
            and bool(re.fullmatch(r"[0-9a-f]{40}", current["commit"])), "Invalid run identity")
    return f"https://github.com/{REPOSITORY}/actions/runs/{current['run_id']}/attempts/{current['run_attempt']}"


def issue_content(item: dict, *, remediated: bool = False) -> dict:
    validate_finding(item)
    scope = item["scope"]
    control = scope["control"]
    key = fingerprint(scope)
    url = run_url()
    lines = ["## SecureQuote blocking security finding", "",
             f"Failed control: `{control}`. Branch: `{scope['branch']}`.",
             f"Commit: `{context()['commit']}`.", f"[Workflow execution]({url}).", ""]
    labels = ["security", "securequote-security"]
    if control == "trivy":
        title = f"[Security][{scope['branch']}] {scope['vulnerability_id']} in {scope['package']}"
        lines += [f"Vulnerability: `{scope['vulnerability_id']}`; package: `{scope['package']}` ({scope['ecosystem']}).",
                  "Severity: **CRITICAL**.", "Affected installed version(s): " + ", ".join(f"`{v}`" for v in item["installed_versions"]) + ".",
                  "Reported fixed version(s): " + ", ".join(f"`{v}`" for v in item["fixed_versions"]) + ".", "",
                  "Recommended remediation: review the advisory and compatibility, upgrade the affected package or base image, "
                  "and rerun tests and scans. Assign an accountable owner and record the treatment decision in this issue.",
                  "Exceptions cannot override this mandatory Trivy rule. Grype findings remain informational."]
        labels += ["scanner:trivy", "severity:critical"]
    else:
        title = f"[Security][{scope['branch']}] Redacted secret finding ({key[:12]})"
        lines += ["A secret detector reported a blocking finding. Values, paths, rule text and source snippets are intentionally omitted.",
                  "Severity: credential exposure review required (no vulnerability severity assigned).", "",
                  "Recommended remediation: an authorized responder must inspect restricted evidence, revoke/rotate any real "
                  "credential, review access and remove exposure from source/history as appropriate. Assign an owner. "
                  "A later clean scan cannot prove revocation; human review is required before closure."]
        labels += ["secret-detection"]
    attempt = context()["run_attempt"]
    lines += ["", f"Security artifacts on the [run page]({url}#artifacts):",
              f"- `evidence-gate-{attempt}`: original mandatory gate decision.",
              f"- `evidence-container-{attempt}`: image, Trivy, SBOM, Grype and exception evidence.",
              f"- `evidence-secrets-{attempt}`: redacted detection evidence.",
              f"- `security-notifications-{attempt}`: notification decisions and issue references (uploaded after this step).",
              "", "Artifact access follows repository permissions; default retention is 30 days. "
              "Secret responders must use approved restricted handling, not paste evidence into this public issue."]
    if remediated:
        lines += ["", "**Verified remediation:** the subsequent gate passed; the same vulnerability/package is absent "
                  "from a successful Trivy scan and the image SBOM contains only previously reported fixed version(s) "
                  "for this package. This closes this specific finding, not a general assurance of security."]
    lines += ["", f"<!-- securequote-notification:v1 {key} {canonical(item)} -->"]
    return {"title": title[:256], "body": "\n".join(lines) + "\n", "labels": labels}


def managed_finding(issue: dict) -> dict | None:
    """Ignore PRs, unrelated issues, forged markers and non-bot-created issues."""
    if ("pull_request" in issue or issue.get("user", {}).get("login") != "github-actions[bot]"
            or issue.get("user", {}).get("type") != "Bot"
            or "securequote-security" not in {label.get("name") for label in issue.get("labels", [])}):
        return None
    matches = list(MARKER.finditer(issue.get("body") or ""))
    if len(matches) != 1:
        return None
    try:
        key, payload = matches[0].groups()
        item = json.loads(payload)
        validate_finding(item)
        require(fingerprint(item["scope"]) == key, "Issue fingerprint mismatch")
        return item
    except (ValueError, TypeError, KeyError):
        return None


def remediation_matches(item: dict, snapshot: dict) -> bool:
    """Conservative exact-fix proof, never just a passing pipeline/count of zero."""
    scope = item["scope"]
    if (scope["control"] != "trivy" or snapshot["gate_decision"] != "PASS"
            or not {"trivy", "sbom"} <= set(snapshot["verified"])
            or scope["ecosystem"] not in snapshot["coverage"]
            or fingerprint(scope) in snapshot["observed"]):
        return False
    versions = {p["version"] for p in snapshot["inventory"]
                if p["package"] == scope["package"] and p["ecosystem"] == scope["ecosystem"]}
    return bool(versions) and versions <= set(item["fixed_versions"]) and not versions & set(item["installed_versions"])


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None  # Never forward the token to a redirect destination.


class GitHub:
    def __init__(self, token: str):
        require(bool(token), "Missing job GITHUB_TOKEN")
        self.token = token
        self.opener = build_opener(NoRedirect())

    def request(self, method: str, path: str, data: dict | None = None) -> Any:
        request = Request(f"https://api.github.com/repos/{REPOSITORY}/{path}",
                          data=None if data is None else canonical(data).encode(), method=method,
                          headers={"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
                                   "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json",
                                   "User-Agent": "SecureQuote-security-notifications"})
        try:
            with self.opener.open(request, timeout=20) as response:
                payload = response.read(10_000_001)
            require(len(payload) <= 10_000_000, "GitHub API response too large")
            return json.loads(payload)
        except HTTPError as error:
            # Response bodies can echo submitted data. Only publish the code.
            raise ReportError(f"GitHub API HTTP {error.code}; inspect permissions, limits and repository settings") from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise ReportError("GitHub API transport/response failure") from None

    def pages(self, resource: str, **parameters: str) -> list[dict]:
        items = []
        for page in range(1, 101):
            batch = self.request("GET", resource + "?" + urlencode({**parameters, "per_page": 100, "page": page}))
            require(isinstance(batch, list), "Unexpected GitHub API list")
            items.extend(batch)
            if len(batch) < 100:
                return items
        raise ReportError("GitHub API pagination limit reached; refusing incomplete deduplication")


def synchronize(snapshot: dict, api: GitHub, record: Callable[[dict], None]) -> None:
    require(trusted_push(), "Notifications require a trusted push")
    branch = context()["ref"].removeprefix("refs/heads/")
    require(snapshot["gate_decision"] in {"PASS", "FAIL"}, "Invalid notification gate decision")
    for key, item in snapshot["findings"].items():
        validate_finding(item)
        require(item["scope"]["branch"] == branch and key == fingerprint(item["scope"]), "Notification scope mismatch")

    def current_head() -> bool:
        return api.request("GET", "commits/" + quote(branch, safe="")).get("sha") == context()["commit"]

    if not current_head():
        record({"action": "skipped-stale-run"})
        return
    existing = api.pages("issues", state="all", labels="securequote-security")
    by_key = {}
    for issue in existing:
        item = managed_finding(issue)
        if item and item["scope"]["branch"] == branch:
            key = fingerprint(item["scope"])
            require(key not in by_key, "Duplicate managed issues require human review")
            by_key[key] = (issue, item)

    def fresh() -> None:
        require(current_head(), "Branch advanced during notification; retry on current head")

    if snapshot["gate_decision"] == "FAIL" and snapshot["findings"]:
        fresh()
        existing_labels = {label["name"] for label in api.pages("labels")}
        for name, color in LABELS.items():
            if name not in existing_labels:
                api.request("POST", "labels", {"name": name, "color": color})
        for key, item in sorted(snapshot["findings"].items()):
            fresh()
            payload = issue_content(item)
            if key in by_key:
                issue, _ = by_key[key]
                payload["labels"] = sorted(set(payload["labels"]) | {label["name"] for label in issue.get("labels", [])})
                payload.update(state="open")
                if (issue.get("state") == "open" and issue.get("body") == payload["body"]
                        and set(payload["labels"]) == {label["name"] for label in issue.get("labels", [])}):
                    record({"action": "unchanged", "finding_key": key, "issue_number": issue["number"]})
                    continue
                api.request("PATCH", f"issues/{int(issue['number'])}", payload)
                number, action = issue["number"], "updated" if issue.get("state") == "open" else "reopened"
            else:
                number = api.request("POST", "issues", payload)["number"]
                action = "created"
            record({"action": action, "finding_key": key, "issue_number": number})

    for key, (issue, item) in by_key.items():
        if issue.get("state") == "open" and remediation_matches(item, snapshot):
            fresh()
            payload = issue_content(item, remediated=True)
            payload["labels"] = sorted(set(payload["labels"]) | {label["name"] for label in issue.get("labels", [])})
            payload.update(state="closed", state_reason="completed")
            api.request("PATCH", f"issues/{int(issue['number'])}", payload)
            record({"action": "closed-verified-remediation", "finding_key": key, "issue_number": issue["number"]})


def main() -> int:
    evidence = Evidence("notifications")
    result: dict = {"context": context(), "actions": [], "snapshot": None}
    path = evidence.folder / "notifications.json"

    def record(action: dict) -> None:
        result["actions"].append(action)
        write_json(path, result)  # Preserve partial progress even if a later API request fails.

    def notify() -> dict:
        require(trusted_push(), "Notifications require a trusted push")
        snapshot = collect_snapshot(Path("gate-input"), os.getenv("GATE_RESULT", ""))
        result["snapshot"] = snapshot
        write_json(path, result)
        synchronize(snapshot, GitHub(os.getenv("GITHUB_TOKEN", "")), record)
        errors = len(snapshot["errors"])
        return {"status": "ERROR" if errors else "PASS", "blocking_findings": len(snapshot["findings"]),
                "evidence_errors": errors, "actions": len(result["actions"]),
                "policy_effect": "none"}

    evidence.control("github-issues", notify)
    write_json(path, result)
    lines = ["### Security issue notifications", "", "Notification processing does not change the mandatory gate.", ""]
    for action in result["actions"]:
        number = action.get("issue_number")
        link = f"[Issue #{int(number)}](https://github.com/{REPOSITORY}/issues/{int(number)})" if number else "No issue write"
        lines.append(f"- {action['action']}: {link}.")
    if not result["actions"]:
        lines.append("No issue mutations recorded. See notification status and evidence errors.")
    lines.append("")
    text = "\n".join(lines)
    (evidence.folder / "summary.md").write_text(text, encoding="utf-8")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(text)
    return evidence.finish()


if __name__ == "__main__":
    sys.exit(main())
