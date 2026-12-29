"""Run independent CI controls and retain safe evidence, including on failures."""

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET

from scripts.evidence import ROOT, Evidence, capture, execute, output, test_environment, write_json
from scripts.security_policy import (
    ReportError, gitleaks_policy, grype_policy, load_json, require,
    sbom_policy, static_policy, trivy_policy,
)


def application(evidence: Evidence) -> None:
    def tests() -> dict:
        pip_code = execute([sys.executable, "-m", "pip", "check"])
        temporary = ROOT / ".ci-tools"
        temporary.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="pytest-", dir=temporary) as work:
            code = execute([sys.executable, "-m", "pytest", "tests", "-q", f"--basetemp={work}/cases",
                            f"--junitxml={evidence.folder / 'junit.xml'}"],
                           env=test_environment(dict(os.environ)))
        evidence.exit_code("pip-check", pip_code)
        evidence.exit_code("pytest", code)
        root = ET.parse(evidence.folder / "junit.xml").getroot()
        from scripts.reporting import junit_counts
        counts = junit_counts(root)
        return {"status": "PASS" if code == pip_code == 0 else ("FAIL" if code == 1 else "ERROR"),
                "test_count": counts["total"], **counts, "pytest_exit": code, "pip_check_exit": pip_code,
                "report": "junit.xml"}
    evidence.control("tests", tests)


def secrets(evidence: Evidence) -> None:
    # Full checkout already includes branches and tags. Fetch the PR head explicitly
    # so --all also covers fork PR commits alongside the checked-out merge commit.
    number = os.getenv("PR_NUMBER", "")
    if number:
        require(number.isdigit(), "Invalid pull request number")
        capture(["git", "fetch", "--no-tags", "origin",
                 f"refs/pull/{number}/head:refs/remotes/pull/{number}/head"])
    require(capture(["git", "rev-parse", "--is-shallow-repository"]) == "false", "Shallow Git history")
    temporary = ROOT / ".ci-tools" / "temporary"
    temporary.mkdir(parents=True, exist_ok=True)
    for mode in ("git", "dir"):
        def scan(mode: str = mode) -> dict:
            path = evidence.folder / f"gitleaks-{mode}.json"
            with tempfile.TemporaryDirectory(dir=temporary) as directory:
                work = Path(directory)
                source = "."
                if mode == "dir":
                    snapshot = work / "source"
                    snapshot_sources(snapshot)
                    source = str(snapshot)
                raw_path = work / "raw.json"
                command = ["gitleaks", mode, source, "--redact=100", "--no-banner",
                           "--exit-code", "10", "--report-format", "json", "--report-path", str(raw_path),
                           "--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/dev/null"]
                if mode == "git":
                    command.append("--log-opts=--all --full-history")
                code = execute(command)
                evidence.exit_code("gitleaks-" + mode, code)
                raw = load_json(raw_path)
            require(isinstance(raw, list), "Invalid Gitleaks output")
            # Drop snippets, commit messages, authors, and every raw matched value.
            safe = [{**{key: row.get(key) for key in ("RuleID", "File", "StartLine", "EndLine", "Commit")},
                     "Secret": "REDACTED", "Match": "REDACTED"} for row in raw if isinstance(row, dict)]
            require(len(safe) == len(raw), "Malformed Gitleaks finding")
            write_json(path, safe)
            result = gitleaks_policy(safe, code)
            return {**result, "exit_code": code, "report": path.name}
        evidence.control(f"gitleaks-{mode}", scan)


def snapshot_sources(snapshot: Path) -> None:
    """Copy Git source without treating generated CI output as new source."""
    snapshot.mkdir()
    tracked = capture(["git", "ls-files", "--cached", "-z"])
    # Apply these only to untracked files. A tracked file is always scanned,
    # even if its directory is ignored or normally holds generated evidence.
    generated = ("reports/", ".ci-tools/", "gate-input/", "publication-image/",
                 "downloaded-evidence/", ".docker-auth/", ".semgrep/")
    exclusions = [argument for folder in generated for argument in ("--exclude", folder)]
    untracked = capture(["git", "ls-files", "--others", "--exclude-standard", "-z", *exclusions])
    for name in sorted(set(tracked.split("\0")) | set(untracked.split("\0"))):
        if not name:
            continue
        original = ROOT / name
        require(not original.is_symlink() and original.resolve().is_relative_to(ROOT), "Unsafe source path")
        destination = snapshot / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, destination)


def static(evidence: Evidence) -> None:
    def semgrep() -> dict:
        path = evidence.folder / "semgrep.json"
        temporary = ROOT / ".ci-tools" / "temporary"
        temporary.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary) as directory:
            raw_path = Path(directory) / "semgrep.json"
            code = execute(["semgrep", "scan", "--config", "security/semgrep.yml", "--oss-only",
                            "--metrics=off", "--disable-version-check", "--error", "--json", "app/"], raw_path)
            evidence.exit_code("semgrep", code)
            raw = load_json(raw_path)
        require(isinstance(raw, dict), "Invalid Semgrep output")
        # Preserve finding coordinates and rule IDs without uploading source snippets.
        safe = {"version": raw.get("version"), "results": [], "errors": raw.get("errors", [])}
        require(isinstance(raw.get("results"), list), "Missing Semgrep results")
        for row in raw["results"]:
            safe["results"].append({key: row.get(key) for key in ("check_id", "path", "start", "end")})
        safe["errors"] = [{"type": row.get("type"), "message": "Scanner execution/parsing error"}
                          for row in safe["errors"]]
        write_json(path, safe)
        return {**static_policy("semgrep", safe, code), "exit_code": code, "report": path.name}

    def hadolint() -> dict:
        path = evidence.folder / "hadolint.json"
        code = execute(["hadolint", "--format", "json", "Dockerfile"], path)
        evidence.exit_code("hadolint", code)
        raw = load_json(path)
        require(isinstance(raw, list), "Invalid Hadolint output")
        safe = [{key: row.get(key) for key in ("code", "column", "file", "level", "line")} for row in raw]
        write_json(path, safe)
        return {**static_policy("hadolint", safe, code), "exit_code": code, "report": path.name}

    evidence.control("semgrep", semgrep)
    evidence.control("hadolint", hadolint)


def runtime(image_id: str) -> dict:
    configured = load_inspect(image_id, image=True)
    require(configured["Config"]["User"] == "10001:10001", "Image default USER mismatch")
    uid = capture(["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges:true", "--entrypoint", "id", image_id, "-u"])
    require(uid == "10001", "Image default execution UID mismatch")
    code = execute(["docker", "compose", "up", "--detach", "--no-build", "--pull", "never",
                    "--wait", "--wait-timeout", "120", "securequote"], timeout=180)
    require(code == 0, "Compose startup/health validation failed")
    binding = capture(["docker", "compose", "port", "securequote", "8000"])
    require(binding == "127.0.0.1:8001", "Published host port mismatch")
    with urllib.request.urlopen(f"http://{binding}/health", timeout=10) as response:
        require(response.status == 200 and json.load(response) == {"status": "healthy"}, "Health response mismatch")
    container = capture(["docker", "compose", "ps", "--quiet", "securequote"])
    info = load_inspect(container)
    require(info["Image"] == image_id, "Running container uses a different image")
    host = info["HostConfig"]
    require(host["ReadonlyRootfs"] and "ALL" in host["CapDrop"], "Runtime hardening mismatch")
    require("no-new-privileges:true" in host["SecurityOpt"], "Missing no-new-privileges")
    program = (
        "import os,json; from pathlib import Path; "
        "s=dict(l.split(':',1) for l in Path('/proc/1/status').read_text().splitlines()); "
        "print(json.dumps({'uid':os.getuid(),'pid1':s['Uid'].split(),'nnp':s['NoNewPrivs'].strip(),"
        "'caps':[int(s[k].strip(),16) for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')]}))"
    )
    identity = json.loads(capture(["docker", "compose", "exec", "-T", "securequote", "python", "-c", program]))
    require(identity["uid"] == 10001 and identity["pid1"] == ["10001"] * 4, "Application UID mismatch")
    require(identity["nnp"] == "1" and identity["caps"] == [0] * 5, "Process privilege mismatch")
    return {"status": "PASS", "uid": 10001, "binding": binding, "image_id": image_id}


def load_inspect(identifier: str, *, image: bool = False) -> dict:
    command = ["docker", "image", "inspect", identifier] if image else ["docker", "inspect", identifier]
    return json.loads(capture(command))[0]


def container(evidence: Evidence) -> None:
    def build() -> dict:
        require(execute(["docker", "compose", "config", "--quiet"]) == 0, "Invalid Compose configuration")
        require(execute(["docker", "compose", "build", "securequote"], timeout=900) == 0, "Image build failed")
        image_id = load_inspect("securequote:1.0.0", image=True)["Id"]
        tag = "securequote:sha-" + evidence.data["context"]["commit"]
        capture(["docker", "tag", image_id, tag])
        write_json(evidence.folder / "build.json", {"image_id": image_id, "tag": tag, "context": evidence.data["context"]})
        output("image-id", image_id)
        return {"status": "PASS", "image_id": image_id, "tag": tag}

    built = evidence.control("build", build)
    if built["status"] != "PASS":
        for name in ("runtime", "trivy", "sbom", "grype"):
            evidence.data["controls"][name] = {"status": "SKIPPED", "reason": "Image build unavailable"}
        return
    image_id = built["image_id"]
    evidence.control("runtime", lambda: runtime(image_id))

    def trivy() -> dict:
        path = evidence.folder / "trivy.json"
        code = execute(["trivy", "image", "--image-src", "docker", "--scanners", "vuln",
                        "--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL", "--ignorefile", "/dev/null",
                        "--format", "json", "--output", str(path), "--exit-code", "0",
                        "--timeout", "15m", image_id], timeout=1000)
        evidence.exit_code("trivy", code)
        return {**trivy_policy(load_json(path), code, image_id), "exit_code": code, "report": path.name}

    def sbom() -> dict:
        path = evidence.folder / "sbom.cdx.json"
        code = execute(["syft", "scan", "docker:" + image_id, "--output", f"cyclonedx-json={path}"])
        evidence.exit_code("syft", code)
        return {**sbom_policy(load_json(path), code), "exit_code": code, "report": path.name, "image_id": image_id}

    def grype() -> dict:
        path = evidence.folder / "grype.json"
        code = execute(["grype", "sbom:" + str(evidence.folder / "sbom.cdx.json"), "--output", "json"], path)
        evidence.exit_code("grype", code)
        return {**grype_policy(load_json(path), code), "exit_code": code, "report": path.name}

    # Each control captures its failure, so a failing runtime/Trivy check cannot
    # short-circuit SBOM generation or Grype analysis of the actual SBOM.
    evidence.control("trivy", trivy)
    evidence.control("sbom", sbom)
    evidence.control("grype", grype)
    if evidence.data["controls"]["runtime"]["status"] != "PASS":
        # Application logs contain only synthetic CI traffic; no credentials are injected.
        execute(["docker", "compose", "logs", "--no-color", "--timestamps", "--tail", "200", "securequote"],
                evidence.folder / "container.log")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", choices=["application", "secrets", "static", "container"])
    args = parser.parse_args()
    evidence = Evidence(args.job)
    try:
        {"application": application, "secrets": secrets, "static": static, "container": container}[args.job](evidence)
    except Exception as error:
        evidence.data["controls"]["execution"] = {"status": "ERROR", "error": type(error).__name__}
    if args.job == "container":
        # Reuse the existing JSON even after build/runtime/scanner failure. The
        # exception control cannot turn a failing mandatory control into PASS.
        from scripts.exception_manager import collect_exception_evidence
        evidence.control("exceptions", lambda: collect_exception_evidence(evidence.folder, evidence.data))
    return evidence.finish()


if __name__ == "__main__":
    sys.exit(main())
