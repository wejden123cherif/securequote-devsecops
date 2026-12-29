"""Transfer one scanned image unchanged; publish and verify keyless signatures."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from scripts.evidence import ROOT, Evidence, capture, context, eligible_release, execute, load_json, write_json
from scripts.security_policy import ReportError, require

REGISTRY = "ghcr.io/wejden123cherif/securequote-devsecops"
IDENTITY = "https://github.com/wejden123cherif/securequote-devsecops/.github/workflows/devsecops.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"


def digest_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_export_sources() -> None:
    """Do not transfer a source-bearing image artifact after a detected secret."""
    from scripts.ci_checks import snapshot_sources
    result = {"status": "ERROR", "secret_count": None, "context": context(), "stage": "source-snapshot"}
    temporary = ROOT / ".ci-tools/temporary"
    temporary.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=temporary) as directory:
            work = Path(directory)
            source = work / "source"
            snapshot_sources(source)
            report = work / "redacted.json"
            result["stage"] = "gitleaks-execution"
            code = execute(["gitleaks", "dir", str(source), "--redact=100", "--no-banner",
                            "--exit-code", "10", "--report-format", "json", "--report-path", str(report),
                            "--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/dev/null"])
            result["exit_code"] = code
            require(code in (0, 10), "Export Gitleaks execution failed")
            result["stage"] = "report-validation"
            data = load_json(report)
            require(isinstance(data, list), "Export secret report must be a list")
            require(all(isinstance(row, dict) and bool(row.get("RuleID")) for row in data), "Invalid export secret findings")
            require(code != 10 or bool(data), "Export findings exit without findings")
            # Keep locations, never secret values, snippets or raw scanner stderr.
            locations = []
            for row in data:
                file = Path(row.get("File") or "")
                if file.is_absolute() and file.is_relative_to(source):
                    file = file.relative_to(source)
                locations.append({"RuleID": row["RuleID"], "File": file.as_posix(),
                                  "StartLine": row.get("StartLine")})
            result["findings"] = locations
            result["stage"] = "policy-evaluation"
            result.update(status="FAIL" if data else "PASS", secret_count=len(data))
    except Exception as error:
        result["error"] = str(error) if isinstance(error, ReportError) else type(error).__name__
    write_json(Path("reports/container/export-source-check.json"), result)
    print(f"Export source-secret check: {result['status']}; stage={result['stage']}; "
          f"exit_code={result.get('exit_code', 'not-run')}; secret_count={result['secret_count']}", flush=True)
    if result.get("error"):
        print(f"Export source-secret check error: {result['error']}", flush=True)
    elif result["status"] == "FAIL":
        print("See reports/container/export-source-check.json for finding locations; values are omitted.", flush=True)
    require(result["status"] == "PASS", "Image artifact withheld: export source-secret check failed")


def export_image() -> None:
    require(eligible_release(), "Image transfer is restricted to trusted main pushes")
    status = load_json(Path("reports/container/status.json"))
    require(status.get("decision") == "PASS", "Container controls did not pass")
    built = load_json(Path("reports/container/build.json"))
    require(built["context"] == context(), "Export context mismatch")
    check_export_sources()
    folder = Path("publication-image")
    folder.mkdir(exist_ok=True)
    archive = folder / "image.tar"
    capture(["docker", "save", "--output", str(archive), built["image_id"]], timeout=300)
    digest = digest_file(archive)
    (folder / "image.tar.sha256").write_text(f"{digest}  image.tar\n", encoding="utf-8")
    write_json(folder / "archive.json", {**built, "archive_sha256": digest})


def publish(evidence: Evidence) -> dict:
    require(eligible_release(), "Publishing is restricted to trusted main pushes")
    folder = Path("publication-image")
    metadata = load_json(folder / "archive.json")
    require(metadata.get("context") == context(), "Archive context mismatch")
    expected_id = os.environ.get("EXPECTED_IMAGE_ID", "")
    require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}", expected_id)), "Missing gate-approved image ID")
    require(metadata.get("image_id") == expected_id, "Archive image ID differs from approved ID")
    checksum = (folder / "image.tar.sha256").read_text(encoding="utf-8").strip()
    require(checksum == f"{metadata['archive_sha256']}  image.tar", "Archive checksum metadata mismatch")
    require(digest_file(folder / "image.tar") == metadata["archive_sha256"], "Image archive checksum mismatch")
    capture(["docker", "load", "--input", str(folder / "image.tar")], timeout=300)
    loaded = json.loads(capture(["docker", "image", "inspect", expected_id]))[0]
    require(loaded["Id"] == expected_id, "Loaded image ID mismatch")
    tag = f"{REGISTRY}:sha-{context()['commit']}"
    capture(["docker", "tag", expected_id, tag])
    token = os.environ.pop("GHCR_TOKEN")
    capture(["docker", "login", "ghcr.io", "--username", os.environ["GITHUB_ACTOR"], "--password-stdin"], input_text=token)
    pushed = capture(["docker", "push", tag], timeout=600)
    matches = re.findall(r"digest: (sha256:[0-9a-f]{64})", pushed)
    require(len(set(matches)) == 1, "Could not determine pushed registry digest")
    reference = REGISTRY + "@" + matches[0]
    manifest = json.loads(capture(["docker", "buildx", "imagetools", "inspect", reference, "--raw"]))
    require(manifest.get("config", {}).get("digest") == expected_id, "Published image config differs from scanned image")
    progress = {
        "context": context(), "image_id": expected_id, "tag": tag, "digest_reference": reference,
        "state": "PUSHED_NOT_YET_VERIFIED", "identity": IDENTITY, "issuer": ISSUER,
        "publication_status": "PASS", "signing_status": "ERROR", "verification_status": "SKIPPED",
    }
    write_json(evidence.folder / "publication.json", progress)
    # GitHub's OIDC provider is discovered by Cosign; no signing key is stored.
    capture(["cosign", "sign", "--yes", reference], timeout=300)
    progress.update(signing_status="PASS", verification_status="ERROR")
    write_json(evidence.folder / "publication.json", progress)
    verification = capture(["cosign", "verify", "--certificate-identity", IDENTITY,
                            "--certificate-oidc-issuer", ISSUER, "--output", "json", reference], timeout=180)
    parsed = json.loads(verification)
    require(bool(parsed), "Cosign verification returned no evidence")
    write_json(evidence.folder / "cosign-verification.json", parsed)
    approved = {"context": context(), "image_id": expected_id, "tag": tag,
                "digest_reference": reference, "identity": IDENTITY, "issuer": ISSUER,
                "state": "SIGNED_AND_VERIFIED", "publication_status": "PASS",
                "signing_status": "PASS", "verification_status": "PASS"}
    write_json(evidence.folder / "publication.json", approved)
    return {"status": "PASS", **approved}


def main() -> int:
    if sys.argv[1] == "export":
        export_image()
        return 0
    evidence = Evidence("release")
    evidence.control("publish-sign-verify", lambda: publish(evidence))
    return evidence.finish()


if __name__ == "__main__":
    sys.exit(main())
