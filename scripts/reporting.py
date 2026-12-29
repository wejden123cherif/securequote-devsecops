"""Read explicit evidence paths and render job-specific Markdown without writes.

Presentation is additive: status.json and the mandatory policy remain the
decision sources. Missing/malformed reports are errors, never zero findings.
"""

import html
from pathlib import Path
import re
from typing import Any
import xml.etree.ElementTree as ET

from scripts.security_policy import (
    gitleaks_policy, grype_policy, load_json, require, sbom_policy, static_policy, trivy_policy,
)

STATUSES = {"PASS", "FAIL", "ERROR", "INFORMATIONAL", "SKIPPED"}
REPOSITORY = "wejden123cherif/securequote-devsecops"
TITLES = {"application": "Application tests", "secrets": "Secret scanning", "static": "Static analysis",
          "container": "Container security", "gate": "Security gate", "notifications": "Security notifications",
          "release": "Publication and signing"}


def cell(value: Any) -> str:
    """Escape HTML, Markdown links/emphasis/code, mentions and table delimiters."""
    if value is None:
        return "—"
    if type(value) is bool:
        return "Yes" if value else "No"
    text = str(value).replace("\n", " ").replace("\r", " ")
    return "".join(f"&#{ord(char)};" if char in "|`*_[]()!#@\\" else html.escape(char, quote=False)
                   for char in text)


def short(value: Any) -> str:
    text = str(value or "unavailable")
    return text[:19] + "…" if text.startswith("sha256:") else (text[:12] + "…" if len(text) == 40 else text)


def table(headers: list[str], rows: list[list[Any]]) -> str:
    return "\n".join(["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |",
                       *("| " + " | ".join(cell(v) for v in row) + " |" for row in rows)])


def junit_counts(root: ET.Element) -> dict:
    suites = list(root.iter("testsuite"))
    # Pytest emits leaf suites. Ignore parent suites to avoid counting twice.
    suites = [suite for suite in suites if not list(suite.iter("testsuite"))[1:]]
    values = {key: sum(int(s.get(key, "0")) for s in suites) for key in ("tests", "failures", "errors", "skipped")}
    passed = values["tests"] - values["failures"] - values["errors"] - values["skipped"]
    require(values["tests"] > 0 and min(*values.values(), passed) >= 0, "Missing or inconsistent JUnit counts")
    return {"total": values["tests"], "passed": passed, "failed": values["failures"],
            "errors": values["errors"], "skipped": values["skipped"]}


def exception_view(report: dict) -> dict:
    fields = ("vulnerability_id", "package", "installed_version", "owner", "approval_status", "expires_on")
    return {"status": report["status"], "evaluated_on": report["evaluated_on"],
            "lifecycle_counts": report["lifecycle_counts"], "findings_suppressed": report["findings_suppressed"],
            "evaluation_errors": len(report["errors"]), "exceptions": [
                {"id": row["id"], "state": row["state"], "match_count": row["match_count"],
                 "remediation_review_required": row["remediation_review_required"],
                 "record": {key: row.get("record", {}).get(key) for key in fields}} for row in report["exceptions"]]}


def render_exceptions(report: dict) -> str:
    if "evaluation_errors" not in report:
        report = exception_view(report)
    counts = report["lifecycle_counts"]
    states = ("pending", "active", "expired", "invalid", "rejected", "unmatched",
              "remediation-review-required", "evaluation-error")
    lines = ["### Vulnerability exception assessment", "",
             f"Assessment: **{cell(report['status'])}** · UTC date: {cell(report['evaluated_on'])}.", "",
             table(["Lifecycle", "Count"], [[state.replace("-", " ").title(), counts.get(state, 0)] for state in states]
                   + [["Suppressed findings", report["findings_suppressed"]], ["Evaluation errors", report["evaluation_errors"]]]), ""]
    if report["exceptions"]:
        rows = []
        for row in report["exceptions"]:
            record = row["record"]
            rows.append([row["id"], record.get("vulnerability_id"), record.get("package"), record.get("installed_version"),
                         record.get("owner"), record.get("approval_status"), record.get("expires_on"),
                         row["match_count"], row["state"], row["remediation_review_required"]])
        lines += [table(["Exception", "Vulnerability", "Package", "Version", "Owner", "Approval", "Expires (UTC)",
                         "Matches", "Lifecycle", "Fix review"], rows), ""]
    else:
        lines += ["No exception records evaluated.", ""]
    lines += ["Exceptions annotate evidence only. Pending requests are not approved risk acceptance. "
              "No findings are suppressed; exceptions cannot override mandatory Trivy policy. Grype findings remain informational.",
              "", "Full justifications, compensating controls, input/register hashes and matches: exceptions.json."]
    return "\n".join(lines) + "\n"


def code(data: dict, name: str) -> int:
    alias = "syft" if name == "sbom" else name
    recorded = data.get("controls", {}).get(name, {}).get("exit_code")
    result = data.get("process_exit_codes", {}).get(alias, recorded)
    require(type(result) is int and (recorded is None or result == recorded), "Missing/inconsistent scanner exit code")
    return result


def add_control(model: dict, name: str, execution: str, policy: str, **details: Any) -> None:
    require(execution in STATUSES and policy in STATUSES, "Unknown presentation status")
    model["controls"].append({"control_id": name, "execution_status": execution, "policy_decision": policy, **details})


def failed_control(model: dict, name: str) -> None:
    add_control(model, name, "ERROR", "ERROR", note="Evidence unavailable or invalid; inspect the source artifact")


def scanner(model: dict, data: dict, folder: Path, name: str, image: str | None = None) -> None:
    filenames = {"sbom": "sbom.cdx.json"}
    if data.get("controls", {}).get(name, {}).get("status") == "SKIPPED":
        add_control(model, name, "SKIPPED", "SKIPPED", note="Prerequisite unavailable")
        return
    try:
        if name in {"trivy", "sbom", "grype"}:
            require(isinstance(image, str) and bool(re.fullmatch(r"sha256:[0-9a-f]{64}", image)), "Missing image association")
        raw = load_json(folder / filenames.get(name, name + ".json"))
        exit_value = code(data, name)
        if name == "trivy":
            result = trivy_policy(raw, exit_value, image)
        elif name == "grype":
            result = grype_policy(raw, exit_value)
        elif name == "sbom":
            require(data["controls"][name]["image_id"] == image, "SBOM image mismatch")
            result = sbom_policy(raw, exit_value)
        elif name.startswith("gitleaks-"):
            result = gitleaks_policy(raw, exit_value)
        else:
            result = static_policy(name, raw, exit_value)
        blockers = []
        if name == "trivy":
            # Select identifiers/versions only after the entire report validates.
            for target in raw["Results"]:
                for finding in target.get("Vulnerabilities", []):
                    if finding["Severity"] == "CRITICAL" and finding.get("FixedVersion", "").strip():
                        require(isinstance(finding.get("InstalledVersion", "not reported"), str), "Invalid installed version")
                        blockers.append({"control_id": "trivy", "vulnerability_id": finding["VulnerabilityID"],
                            "package": finding["PkgName"], "installed_version": finding.get("InstalledVersion", "not reported"),
                            "fixed_version": finding["FixedVersion"], "severity": "CRITICAL"})
        add_control(model, name, "PASS", result["status"], process_exit_code=exit_value,
                    evidence=filenames.get(name, name + ".json"),
                    **{k: v for k, v in result.items() if k != "status"})
        model["blocking_findings"].extend(blockers)
    except Exception:
        failed_control(model, name)


def container(model: dict, data: dict, folder: Path, *, exceptions: bool = True) -> None:
    image = None
    try:
        built = load_json(folder / "build.json")
        image = built["image_id"]
        require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}", image)) and built["context"] == data["context"]
                and built["tag"] == "securequote:sha-" + data["context"]["commit"]
                and data["controls"]["build"]["image_id"] == image, "Build image/context mismatch")
        model.update(image_id=image, image_tag=built["tag"])
    except Exception:
        image = None
        failed_control(model, "build-evidence")
    for name in ("build", "runtime"):
        row = data.get("controls", {}).get(name, {})
        status = row.get("status", "ERROR")
        add_control(model, name, status, status, **{k: row[k] for k in ("uid", "binding") if k in row})
    for name in ("trivy", "sbom", "grype"):
        scanner(model, data, folder, name, image)
    if exceptions:
        try:
            from scripts.exception_manager import verify_exception_evidence
            result = verify_exception_evidence(folder, data)
            model["exceptions"] = exception_view(load_json(folder / "exceptions.json"))
            add_control(model, "exceptions", "PASS" if result["status"] != "ERROR" else "ERROR", result["status"],
                        note="Annotations only; no policy waiver")
        except Exception:
            failed_control(model, "exceptions")


def collect_presentation(data: dict, folder: Path, *, inputs: Path = Path("gate-input")) -> dict:
    """No subprocesses, network, environment command files or filesystem writes."""
    job = data["job"]
    model: dict = {"schema_version": 1, "job": job, "context": data["context"], "decision": data.get("decision", "ERROR"),
                   "controls": [], "blocking_findings": [], "tools": [], "evidence_references": []}
    controls = data.get("controls", {})
    if job == "application":
        row = controls.get("tests", {})
        dependency = "PASS" if row.get("pip_check_exit") == 0 else "ERROR"
        add_control(model, "dependencies", dependency, dependency)
        try:
            counts = junit_counts(ET.parse(folder / "junit.xml").getroot())
            require(type(row.get("pytest_exit")) is int, "Missing Pytest exit status")
            clean = row["pytest_exit"] == 0 and counts["failed"] == counts["errors"] == 0
            status = "PASS" if clean else ("FAIL" if row["pytest_exit"] == 1 else "ERROR")
            add_control(model, "tests", "ERROR" if status == "ERROR" else "PASS", status, **counts, evidence="junit.xml")
        except Exception:
            failed_control(model, "tests")
    elif job in {"secrets", "static"}:
        for name in (("gitleaks-dir", "gitleaks-git") if job == "secrets" else ("semgrep", "hadolint")):
            scanner(model, data, folder, name)
    elif job == "container":
        container(model, data, folder)
    elif job == "gate":
        for name in ("application-tests", "secret-scanning", "static-analysis", "container-security"):
            row = controls.get(name, {"status": "ERROR"})
            evaluated = row.get("evaluated", {})
            for child, value in (evaluated.items() if evaluated else [(None, row)]):
                status = value.get("status", "ERROR")
                add_control(model, name + ("/" + child if child else ""),
                            status if status in {"ERROR", "SKIPPED"} else "PASS", status)
            if evaluated and row.get("status") == "ERROR":
                add_control(model, name + "/job-execution", "ERROR", "ERROR")
        try:
            from scripts.evidence import verify_checksums
            source = inputs / f"evidence-container-{data['context']['run_attempt']}"
            verify_checksums(source)
            producer = load_json(source / "status.json")
            require(producer["context"] == data["context"] and producer["job"] == "container"
                    and producer["tools"] == data["tools"], "Gate presentation source mismatch")
            detail = {"controls": [], "blocking_findings": []}
            container(detail, producer, source, exceptions=False)
            model["blocking_findings"] = detail["blocking_findings"]
            model["image_id"] = detail.get("image_id")
            model["image_tag"] = detail.get("image_tag")
        except Exception:
            model["blocker_details_status"] = "ERROR"
    elif job == "notifications":
        row = controls.get("github-issues", {})
        status = row.get("status", "ERROR")
        add_control(model, "github-issues", status, status)
        # Only controlled error categories are rendered, never an arbitrary response.
        error = row.get("error", "")
        match = re.match(r"GitHub API HTTP (\d{3})\b", error)
        if error:
            model["notification_error"] = "GitHub API HTTP " + match[1] if match else "Notification execution or evidence validation failed"
        try:
            report = load_json(folder / "notifications.json")
            require(report["context"] == data["context"], "Notification context mismatch")
            from scripts.security_notifications import validate_finding
            findings = (report.get("snapshot") or {}).get("findings", {})
            for item in findings.values():
                validate_finding(item)
            model["notification_findings"] = [
                {"control_id": item["scope"]["control"], "vulnerability_id": item["scope"].get("vulnerability_id"),
                 "package": item["scope"].get("package")} for item in findings.values()]
            model["notification_actions"] = [
                {k: action.get(k) for k in ("action", "issue_number", "control_id", "vulnerability_id", "package")}
                for action in report["actions"]]
            model["notification_evidence_errors"] = (report.get("snapshot") or {}).get("errors", [])
        except Exception:
            failed_control(model, "notification-evidence")
    elif job == "release":
        row = controls.get("publish-sign-verify", {})
        status = row.get("status", "ERROR")
        add_control(model, "publish-sign-verify", status, status)
        try:
            report = load_json(folder / "publication.json")
            require(report["context"] == data["context"], "Publication context mismatch")
            model["release"] = {key: report.get(key) for key in ("state", "tag", "digest_reference", "identity", "issuer",
                                                               "publication_status", "signing_status", "verification_status")}
            model["image_id"] = report.get("image_id")
        except Exception:
            failed_control(model, "publication-evidence")
    else:
        failed_control(model, "unsupported-job")
    selected = {"secrets": ("gitleaks",), "static": ("semgrep", "hadolint"), "container": ("trivy", "syft", "grype"),
                "gate": ("gitleaks", "semgrep", "hadolint", "trivy", "syft", "grype"), "release": ("cosign",)}
    for name in selected.get(job, ()):
        spec = data.get("tools", {}).get("binaries", {}).get(name, data.get("tools", {}).get(name, {}))
        model["tools"].append({"tool": name, "version": spec.get("version", "unavailable")})
    attempt = data["context"]["run_attempt"]
    artifact = f"evidence-{job}-{attempt}"
    if job == "notifications":
        artifact = f"security-notifications-{attempt}"
    elif job == "release":
        artifact = f"release-verification-{attempt}"
    model["evidence_references"].append({"artifact": artifact, "files": ["status.json", "presentation.json", "summary.md", "checksums.json"]})
    model["reporting_status"] = "ERROR" if (any(c["execution_status"] == "ERROR" for c in model["controls"])
                                            or model.get("blocker_details_status") == "ERROR") else "PASS"
    return model


def render_summary(model: dict) -> str:
    """Pure, deterministic rendering. Never consult ambient CI variables."""
    job, current = model["job"], model["context"]
    lines = [f"## SecureQuote — {TITLES.get(job, 'Evidence error')}", "",
             f"Commit: {cell(short(current.get('commit')))} · Run: {cell(current.get('run_id'))} · Attempt: {cell(current.get('run_attempt'))}",
             f"Branch/ref: {cell(current.get('ref'))}", ""]
    if str(current.get("run_id", "")).isdigit() and str(current.get("run_attempt", "")).isdigit():
        lines += [f"[Workflow execution](https://github.com/{REPOSITORY}/actions/runs/{current['run_id']}/attempts/{current['run_attempt']})", ""]
    if model.get("image_id"):
        lines += [f"Image: {cell(short(model['image_id']))} · Tag: {cell(model.get('image_tag'))}", ""]
    lines += ["### Control results", "", table(["Control", "Execution / validation", "Policy decision", "Details"], [
        [row["control_id"], row["execution_status"], row["policy_decision"], control_details(row)] for row in model["controls"]]), ""]
    counts = [row for row in model["controls"] if "counts" in row]
    if counts:
        severities = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN")
        lines += ["### Vulnerability severity counts", "", table(["Scanner", *severities], [
            [row["control_id"], *(row["counts"].get(s, "—") for s in severities)] for row in counts]), ""]
    blockers = model["blocking_findings"]
    if blockers:
        unique = {tuple(row.values()): row for row in blockers}
        lines += ["### Blocking findings", "", table(["Control", "Vulnerability", "Package", "Installed", "Fixed", "Severity"], [
            [r["control_id"], r["vulnerability_id"], r["package"], r["installed_version"], r["fixed_version"], r["severity"]]
            for r in unique.values()]), ""]
    failures = [row for row in model["controls"] if row["policy_decision"] in {"FAIL", "ERROR", "SKIPPED"}]
    if failures:
        lines += ["### Failed or incomplete controls", "", table(["Control", "Classification"], [
            [r["control_id"], "Execution / evidence error" if r["execution_status"] == "ERROR" else
             ("Not executed" if r["policy_decision"] == "SKIPPED" else "Policy / validation violation")] for r in failures]), ""]
    if job == "container":
        if model.get("exceptions"):
            lines += [render_exceptions(model["exceptions"]), ""]
        lines += ["Trivy blocks fixable CRITICAL findings; unfixed CRITICAL findings remain visible. "
                  "Grype findings are informational; execution errors and SBOM failures remain mandatory failures.", ""]
    if job == "static":
        lines += ["Findings are INFORMATIONAL; scanner execution/report errors block the mandatory gate.", ""]
    if job == "notifications":
        rows = model.get("notification_findings", [])
        if rows:
            lines += ["### Triggering findings", "", table(["Control", "Vulnerability", "Package"], [
                [r["control_id"], r["vulnerability_id"] or "Redacted secret detection", r["package"]] for r in rows]), ""]
        lines += ["### Issue actions", ""]
        for row in model.get("notification_actions", []):
            number = row.get("issue_number")
            link = f"[Issue #{number}](https://github.com/{REPOSITORY}/issues/{number})" if type(number) is int and number > 0 else "No issue mutation"
            scope = " / ".join(str(row[k]) for k in ("control_id", "vulnerability_id", "package") if row.get(k))
            lines.append(f"- {cell(row['action'])}: {link}" + (f" — {cell(scope)}." if scope else "."))
        if not model.get("notification_actions"):
            lines.append("No issue mutations recorded; this does not mean the security gate passed.")
        if model.get("notification_error"):
            lines += ["", "Notification error: " + cell(model["notification_error"]) + "."]
        if model.get("notification_evidence_errors"):
            lines += ["", f"Notification evidence errors: {len(model['notification_evidence_errors'])}; inspect notifications.json."]
        lines += ["", "Notification processing never changes the mandatory gate decision.", ""]
    if job == "release" and model.get("release"):
        release = model["release"]
        lines += ["### Image publication and signature", "", table(["Field", "Evidence"], [
            [label, release.get(key)] for label, key in (("Publication", "publication_status"), ("Cosign signing", "signing_status"),
                ("Signature verification", "verification_status"), ("State", "state"), ("Registry image", "tag"),
                ("Immutable digest reference", "digest_reference"), ("Expected signer identity", "identity"), ("OIDC issuer", "issuer"))]), ""]
    if model["tools"]:
        lines += ["### Reviewed tool pins", "", table(["Tool", "Version"], [[row["tool"], row["version"]] for row in model["tools"]]),
                  "", "Versions identify reviewed pins; execution status is reported separately above.", ""]
    lines += ["### Evidence", ""]
    for reference in model["evidence_references"]:
        lines.append(f"- Artifact: {cell(reference['artifact'])}; status.json, presentation.json, summary.md, checksums.json.")
    extra = {"application": "JUnit: junit.xml; passed/failed/error/skipped counts come from that report.",
             "container": "Raw reports: build.json, trivy.json, sbom.cdx.json, grype.json, exceptions.json.",
             "secrets": "Redacted reports: gitleaks-dir.json, gitleaks-git.json; detected values are never rendered.",
             "static": "Reports: semgrep.json, hadolint.json.", "gate": "Producer artifacts: evidence-application, evidence-secrets, evidence-static, evidence-container (same attempt).",
             "notifications": "Notification details: notifications.json.", "release": "Signature evidence: publication.json, cosign-verification.json."}
    lines += [extra.get(job, ""), "", "Full execution metadata and identifiers are preserved in JSON evidence.", ""]
    if model.get("blocker_details_status") == "ERROR":
        lines += ["Blocking finding detail: **ERROR — producer evidence unavailable or invalid**, not a clean scan.", ""]
    label = "Final security gate decision" if job == "gate" else ("Release decision" if job == "release" else "Job decision")
    if model["reporting_status"] == "ERROR" and model["decision"] == "PASS":
        lines += [f"**Reporting: ERROR** — evidence is incomplete; recorded {label.lower()}: {cell(model['decision'])}."]
    else:
        lines += [f"**{label}: {cell(model['decision'])}**"]
    return "\n".join(lines) + "\n"


def control_details(row: dict) -> str:
    details = []
    if "total" in row:
        details += [f"{row['passed']} passed; {row['failed']} failed; {row['errors']} errors; {row['skipped']} skipped"]
    if "secret_count" in row:
        details.append(f"{row['secret_count']} redacted findings")
    if "finding_count" in row:
        details.append(f"{row['finding_count']} findings")
    if "fixable_critical" in row:
        details += [f"{row['fixable_critical']} fixable critical; {row['unfixed_critical']} unfixed critical"]
    if "component_count" in row:
        details.append(f"{row['component_count']} SBOM components")
    if "uid" in row:
        details.append(f"UID {row['uid']}")
    if "binding" in row:
        details.append(f"Health binding {row['binding']}")
    if "process_exit_code" in row:
        details.append(f"Exit {row['process_exit_code']}")
    if "note" in row:
        details.append(row["note"])
    return "; ".join(details) or "—"
