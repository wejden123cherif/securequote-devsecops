"""Consistent job evidence, checksums, safe status messages, and summaries."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Callable

from scripts.security_policy import ReportError, load_json, require

ROOT = Path(__file__).resolve().parent.parent


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def capture(command: list[str], *, input_text: str | None = None, timeout: int = 180) -> str:
    result = subprocess.run(command, input=input_text, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    return result.stdout.strip()


def execute(command: list[str], output: Path | None = None, timeout: int = 900,
            *, env: dict[str, str] | None = None) -> int:
    """Do not expose scanner stderr/source fragments or secret scan output."""
    try:
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("wb") as stream:
                return subprocess.run(command, stdout=stream, stderr=subprocess.DEVNULL,
                                      timeout=timeout, check=False, env=env).returncode
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=False, env=env).returncode
    except subprocess.TimeoutExpired:
        return 124
    except OSError:
        return 127


def test_environment(environment: dict[str, str]) -> dict[str, str]:
    """Do not give the Pytest child CI command files or service credentials."""
    prefixes = ("GITHUB_", "GH_", "GHCR_", "ACTIONS_", "INPUT_", "AWS_", "AZURE_", "GOOGLE_", "DOCKER_")
    sensitive = ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
    return {key: value for key, value in environment.items()
            if not key.upper().startswith(prefixes)
            and not any(word in key.upper() for word in sensitive)
            and key.upper() not in {"SSH_AUTH_SOCK", "KUBECONFIG"}}


def context() -> dict[str, str]:
    return {
        "commit": os.getenv("GITHUB_SHA") or capture(["git", "rev-parse", "HEAD"]),
        "run_id": os.getenv("GITHUB_RUN_ID", "local"),
        "run_attempt": os.getenv("GITHUB_RUN_ATTEMPT", "1"),
        "event": os.getenv("GITHUB_EVENT_NAME", "local"),
        "ref": os.getenv("GITHUB_REF", "local"),
    }


def output(name: str, value: str) -> None:
    if "\n" in value or "\r" in value:
        raise ValueError("Multiline output is not allowed")
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            stream.write(f"{name}={value}\n")


def eligible_release() -> bool:
    return (os.getenv("GITHUB_EVENT_NAME") == "push"
            and os.getenv("GITHUB_REF") == "refs/heads/main"
            and os.getenv("GITHUB_REPOSITORY") == "wejden123cherif/securequote-devsecops")


def checksum_files(folder: Path) -> None:
    checksums = {}
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            raise ReportError("Evidence must not contain symlinks")
        if path.is_file() and path.name != "checksums.json":
            checksums[path.relative_to(folder).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    write_json(folder / "checksums.json", checksums)


def verify_checksums(folder: Path) -> None:
    checksums = load_json(folder / "checksums.json")
    if not isinstance(checksums, dict) or not checksums:
        raise ReportError("Missing evidence checksums")
    actual = {p.relative_to(folder).as_posix() for p in folder.rglob("*")
              if p.is_file() and p.name != "checksums.json"}
    if actual != set(checksums):
        raise ReportError("Evidence file inventory mismatch")
    for name, digest in checksums.items():
        path = folder / name
        if path.is_symlink() or not path.resolve().is_relative_to(folder.resolve()):
            raise ReportError("Unsafe evidence path")
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ReportError("Evidence checksum mismatch")


class Evidence:
    def __init__(self, job: str, *, folder: Path | None = None):
        self.job = job
        self.folder = folder if folder is not None else ROOT / "reports" / job
        self.folder.mkdir(parents=True, exist_ok=True)
        self.data: dict[str, Any] = {
            "schema_version": 1, "job": job, "context": context(), "controls": {},
            "tools": load_json(ROOT / "security/tools.json"),
        }

    def control(self, name: str, function: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        print(f"{self.job}/{name}: STARTING", flush=True)
        try:
            result = function()
            if result.get("status") not in {"PASS", "FAIL", "ERROR", "SKIPPED", "INFORMATIONAL"}:
                raise ReportError("Unknown control status")
        except Exception as error:
            # Only policy messages are controlled text. Never dump scanner output.
            message = str(error) if isinstance(error, ReportError) else type(error).__name__
            result = {"status": "ERROR", "error": message}
        self.data["controls"][name] = result
        write_json(self.folder / "status.json", self.data)
        print(f"{self.job}/{name}: {result['status']}", flush=True)
        return result

    def exit_code(self, name: str, code: int) -> None:
        self.data.setdefault("process_exit_codes", {})[name] = code

    def finish(self) -> int:
        if not self.data["controls"]:
            self.data["controls"]["execution"] = {"status": "ERROR", "error": "Job did not complete"}
        good = all(c["status"] in {"PASS", "INFORMATIONAL"} for c in self.data["controls"].values())
        self.data["decision"] = "PASS" if good else "FAIL"
        write_json(self.folder / "status.json", self.data)
        checksum_files(self.folder)
        output("decision", self.data["decision"])
        return 0 if good else 1


def finalize(job: str, *, folder: Path | None = None, summary_path: Path | None = None,
             inputs: Path = Path("gate-input")) -> int:
    """The only summary writer: explicit destinations; idempotent per job step."""
    from scripts.reporting import collect_presentation, render_summary
    evidence = Evidence(job, folder=folder)
    path = evidence.folder / "status.json"
    if path.exists():
        try:
            data = load_json(path)
            require(data.get("job") == job and data.get("schema_version") == 1
                    and isinstance(data.get("controls"), dict) and data.get("decision") in {"PASS", "FAIL"},
                    "Invalid job evidence")
            if summary_path is not None:
                require(data.get("context") == context(), "Summary context mismatch")
            evidence.data = data
        except Exception:
            # Preserve malformed source bytes for investigation, never repair
            # them into apparently successful security evidence.
            evidence.data.update(decision="ERROR", controls={"source-evidence": {"status": "ERROR"}})
    else:
        evidence.finish()
    presentation = collect_presentation(evidence.data, evidence.folder, inputs=inputs)
    write_json(evidence.folder / "presentation.json", presentation)
    text = render_summary(presentation)
    (evidence.folder / "summary.md").write_text(text, encoding="utf-8")
    checksum_files(evidence.folder)
    if summary_path is not None:
        summary_path.write_text(text, encoding="utf-8")
    return 1 if presentation["reporting_status"] == "ERROR" else 0


if __name__ == "__main__":
    import sys
    destination = os.getenv("GITHUB_STEP_SUMMARY")
    sys.exit(finalize(sys.argv[1], summary_path=Path(destination) if destination else None))
