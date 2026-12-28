# Local validation record

Validation performed on 2026-12-27 against the uncommitted Phase 3 working tree.
The source HEAD was `3834ddc3e275a1f20c40fdcf3687a14a6aed53b4`; this is not a
commit containing the new workflow. Generated reports and downloaded tools are
ignored local files, not committed evidence from a GitHub Actions run.

| Check | Actual result |
| --- | --- |
| Application, policy and gate tests | PASS: 92 tests, with JUnit output. |
| `pip check` | PASS: no broken requirements. |
| Actionlint 1.7.12 | PASS: workflow validation returned exit code 0. |
| `git diff --check` | PASS. |
| Compose configuration and image build | PASS using Windows Docker Desktop. |
| Runtime validation | PASS: HTTP 200 with the expected JSON at `127.0.0.1:8001/health`, default image USER `10001:10001`, PID 1 UID 10001, read-only root, no capabilities and no-new-privileges. |
| Gitleaks 8.30.1 | PASS: current source and available Git history contained zero detected secrets; the export source recheck also passed. |
| Fake-secret blocking demonstration | PASS: an unissued random token in a disposable ignored directory produced exit code 10 and redacted evidence; it was deleted without a Git commit or push. |
| Semgrep 1.190.0 | PASS: the reviewed local rules produced zero findings. |
| Hadolint 2.17.0 | PASS: zero findings. |
| Syft 1.58.0 | PASS: CycloneDX 1.7 JSON, 2,799 components, official offline schema and inventory assertions passed. |
| Trivy 0.77.0 | ERROR: exit code 1 during vulnerability database download; a bounded diagnostic confirmed a download deadline failure. No valid vulnerability report or severity counts are available. |
| Grype 0.124.0 | ERROR: the local 1,200-second process deadline expired while the database was being prepared; exit code 124, no valid JSON report. Vulnerability counts are unavailable. |
| GitHub-hosted workflow, GHCR push, OIDC signing and verification | NOT EXECUTED: these require a real eligible GitHub Actions run. |

The tested local image ID was:

```text
sha256:d3f2596d1be2d2e6d24303861b8d73b3ed8916a9de450e5456fd93da50ef40d9
```

Windows Docker performed build/runtime checks. WSL Ubuntu ran the Linux scanners.
Its user could not access Docker Desktop's Unix socket, so local Syft/Trivy
validation used an archive exported from that same image instead of a daemon
connection. Grype received the actual resulting Syft SBOM. This local adaptation
does not prove that the entire hosted container job has executed. The committed
workflow scans the recorded Docker image ID on its Ubuntu runner.

The Trivy invocation in CI has an explicit 15-minute database/scan timeout.
Network availability and database initialization may still cause failures. There
is no offline clean-result fallback. The current local evidence cannot approve
a release: missing/error vulnerability reports must block the gate. No claim
that the image is vulnerability-free is made.

Application source, runtime requirements, Dockerfile and Compose configuration
were not changed. The existing SecureQuote instance was left running. No commit,
push, registry publication, signing operation or deployment was performed.

## Phase 4A validation — 2026-12-28

The Phase 3 results above are historical. The project owner subsequently
reported successful hosted publication and signing. Phase 4A was validated
locally as follows; its hosted workflow has not been executed by this agent.

| Check | Actual result |
| --- | --- |
| Complete Pytest suite | PASS: 167 tests, JUnit at `reports/application/phase4a-junit.xml`. |
| Dependency consistency | PASS: `pip check` reported no broken requirements. |
| Actionlint 1.7.12 | PASS, exit code 0 for the updated workflow. |
| Diff whitespace validation | PASS. |
| Original report replay | PASS: checked input bytes against the downloaded artifact checksums; evaluated 239 Trivy and 239 Grype findings without changing either report. |
| Real candidate matching | Two pending records, each matching exactly one Grype finding; zero active approvals and zero suppressed findings. |
| Mandatory policy boundaries | Tests confirm approved records cannot override fixable-critical Trivy blocking; Grype findings remain informational. |
| Failure-path evidence | Tests confirm missing/malformed inputs, scanner errors, invalid records and mandatory runtime failure retain explicit error/evaluation evidence; gate rejects missing/altered exception evidence. |

Replay JSON and readable summary are under ignored `reports/phase4a-inputs/`.
No image rebuild or duplicate vulnerability scan was required. PyYAML 6.0.5 was
verified against its official PyPI release and installed into the existing
project virtual environment. Runtime dependencies and application/container
files remain unchanged. The unrelated pre-existing untracked file was untouched.

See [exceptions.md](exceptions.md) for original evidence provenance, dated Debian
advisory checks and limitations, and [compliance.md](../docs/compliance.md) for
governance objectives. No exceptions were approved and no commit or push was made.
