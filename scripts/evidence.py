"""Consistent job evidence, checksums, safe status messages, and summaries."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Callable

from scripts.security_policy import ReportError, load_json

ROOT = Path(__file__).resolve().parent.parent


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def capture(command: list[str], *, input_text: str | None = None, timeout: int = 180) -> str:
    result = subprocess.run(command, input=input_text, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    return result.stdout.strip()


def execute(command: list[str], output: Path | None = None, timeout: int = 900) -> int:
    """Do not expose scanner stderr/source fragments or secret scan output."""
    try:
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("wb") as stream:
                return subprocess.run(command, stdout=stream, stderr=subprocess.DEVNULL,
                                      timeout=timeout, check=False).returncode
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=False).returncode
    except subprocess.TimeoutExpired:
        return 124
    except OSError:
        return 127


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
    def __init__(self, job: str):
        self.job = job
        self.folder = ROOT / "reports" / job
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
        summary(self.data)
        return 0 if good else 1


def summary(data: dict[str, Any]) -> None:
    rows = {}
    for name, result in data["controls"].items():
        rows[name] = result
        for child, child_result in result.get("evaluated", {}).items():
            rows[f"{name}/{child}"] = child_result
    lines = [f"### {data['job']}", "", f"Commit: `{data['context']['commit']}`; run: `{data['context']['run_id']}`", "",
             "| Control | Status | Counts / details |", "| --- | --- | --- |"]
    for name, result in rows.items():
        details = {key: value for key, value in result.items() if key not in {"status", "evaluated", "counts"}}
        lines.append(f"| {name} | {result['status']} | {json.dumps(details, sort_keys=True)} |")
    counts = {name: row["counts"] for name, row in rows.items() if "counts" in row}
    if counts:
        severities = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN")
        lines.extend(["", "| Vulnerability report | " + " | ".join(severities) + " |",
                      "| --- | " + " | ".join("---" for _ in severities) + " |"])
        for name, values in counts.items():
            lines.append("| " + name + " | " + " | ".join(str(values.get(key, "n/a")) for key in severities) + " |")
    tools = data["tools"]
    versions = {name: spec["version"] for name, spec in tools["binaries"].items()}
    versions["semgrep"] = tools["semgrep"]["version"]
    if "process_exit_codes" in data:
        lines.extend(["", "Process exit codes: `" + json.dumps(data["process_exit_codes"], sort_keys=True) + "`"])
    label = "Final security decision" if data["job"] == "gate" else "Job decision"
    lines.extend(["", "Pinned tool versions (execution status above): `" + json.dumps(versions, sort_keys=True) + "`",
                  "", f"{label}: **{data.get('decision', 'ERROR')}**", ""])
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write("\n".join(lines))


def finalize(job: str) -> None:
    """Always produce an explicit error record if setup failed before checks ran."""
    evidence = Evidence(job)
    path = evidence.folder / "status.json"
    if path.exists():
        evidence.data = load_json(path)
        checksum_files(evidence.folder)
    else:
        evidence.finish()


if __name__ == "__main__":
    import sys
    finalize(sys.argv[1])
