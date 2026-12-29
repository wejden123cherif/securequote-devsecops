# Security pipeline maintenance guide

The root README describes the job graph, policies, exact image delivery and
preliminary compliance mapping. This guide covers operation and maintenance.

## File responsibilities

| File | Responsibility |
| --- | --- |
| `.github/workflows/devsecops.yml` | Triggers, independent jobs, permissions, artifacts, dependency gate, trusted release condition, unconditional cleanup. |
| `scripts/install_tools.py` | Downloads reviewed release assets, checks SHA256, copies only the expected executable out of an archive. |
| `scripts/security_policy.py` | Pure report validation and vulnerability/secret policy; official offline CycloneDX validation. |
| `scripts/evidence.py` | Run/commit context, explicit statuses, safe summaries, per-file checksums and evidence finalization. |
| `scripts/ci_checks.py` | Runs tests, source/history scans, static tools, one image build, runtime checks, Trivy, Syft and Grype. |
| `scripts/security_gate.py` | Checks real upstream job results and re-evaluates downloaded, checksummed evidence. |
| `scripts/exception_manager.py` | Annotates existing findings with scoped risk records without changing release thresholds. |
| `scripts/security_notifications.py`, `tests/test_security_notifications.py` | Verified blocking-finding issues, sanitized content, deduplication and conservative exact-fix closure; API writes are mocked in tests. |
| `security/notifications.md` | Phase 4B trust boundaries, permissions, lifecycle, artifacts, troubleshooting and GitLab comparison. |
| `security/exceptions.yml`, `security/exceptions.md` | Pending candidates, schema, lifecycle, approval requirements and original report provenance. |
| `docs/compliance.md` | Selected ISO/DORA objectives, evidence mapping, planned controls and limitations. |
| `scripts/reporting.py`, `tests/conftest.py` | Pure per-job summaries and default test isolation from CI command files, external services and real reports. |
| `security/controls.yml`, `security/risk-register.yml` | Single mapping/policy catalog and educational risk assessments linked to existing exceptions. |
| `scripts/validate_governance.py`, `scripts/governance_docs.py` | Validate governance references and generate/check catalog-derived documentation tables. |
| `scripts/compliance_report.py`, `tests/test_governance.py` | Read-only current-run technical alignment aggregation and regression coverage. |
| `docs/governance.md`, `docs/continuous-compliance.md` | Modeled governance and report operation, including missing dashboard/archive/deployment integrations. |
| `scripts/image_delivery.py` | Exports the built ID, checks the archive, loads without rebuilding, pushes, signs and verifies. |
| `security/tools.json` | Verified release URLs, asset hashes, action commits, schema sources and package versions. |
| `security/semgrep.yml` | Reviewed local community-edition SAST rules; no remote ruleset download. |
| `security/requirements-policy.txt` | Pinned CI/test JSON Schema validator. |
| `security/requirements-tools.txt` | Pinned CI-only Semgrep CLI. |
| `security/schemas/` | Official CycloneDX schemas and their upstream Apache 2.0 license. |
| `tests/test_security_policy.py`, `tests/test_security_gate.py` | Thresholds, errors, malformed/missing reports, redaction, checksums, stale runs and image substitution. |

The root `.dockerignore` is a deny-by-default allowlist. These helpers, schemas,
scanner environments, reports and image archives are not shipped in the app.

## Scanner inputs and outputs

Gitleaks has two inputs: the checkout's Git history and a snapshot of current Git
files. The snapshot uses tracked files plus non-ignored untracked files for
local checks. Generated CI directories (`reports/`, `.ci-tools/`, `gate-input/`,
`publication-image/`, `downloaded-evidence/`, `.docker-auth/`, `.semgrep/`) are
explicitly excluded from the untracked input even if `.gitignore` is incomplete.
Tracked files remain included even if later ignored. Full-history checkout and
an explicit PR-head fetch cover the available branches/tags, PR head and merge
candidate. Deleted/unreachable commits that GitHub does not expose are outside
this scope. `pull_request` tests the merge candidate by default.

The main-only pre-export source recheck uses the same snapshot. Its
`export-source-check.json` records PASS/FAIL/ERROR, execution stage, exit code,
counts and finding locations, without matched values. A failed export is not
necessarily a detected secret: ERROR means the check could not complete. Inspect
this file in the `evidence-container-<attempt>` artifact before diagnosing a
failure. Commit the CI `.gitignore` exclusions along with the supporting scripts;
an old workflow run will not pick up a later code fix when merely re-run.

Gitleaks uses the free CLI, `--redact=100`, and a dedicated findings exit code
10. Other non-zero codes are execution errors. Raw CLI output is not logged;
only allowlisted finding metadata and literal REDACTED values enter artifacts.
Inline `gitleaks:allow` comments and a local `.gitleaksignore` cannot suppress
these scans. Built-in upstream detection rules still have normal false-negative
and false-positive limitations.

Semgrep scans Python application source, with metrics/version checks disabled,
community engine selection and local rules only. The small baseline detects
dynamic code execution, shell execution, and unsafe pickle loading. It is not a
comprehensive Python security audit. Finding snippets/metavariables are omitted
from evidence. Hadolint emits Dockerfile finding codes and coordinates without
copying Dockerfile lines into reports. Both use exit code 1 for findings; tool
errors or parsing errors produce ERROR, not INFORMATIONAL.

Trivy receives the built local image ID through the Docker source, scans both
OS and language packages, and retains all severities and unfixed issues. Syft
receives the same Docker image ID and emits CycloneDX JSON. Schema validation
uses a local registry with no network retrieval callback; unknown schema
versions fail until deliberately supported. Additional inventory assertions
require Debian/Python packages and FastAPI/Uvicorn/Pydantic. Grype receives
`sbom:.../sbom.cdx.json`, not an image tag. Its report is required but findings
do not determine the release threshold.

No scanner stderr is copied blindly into evidence. Installation/network errors
may therefore need reproduction locally with the same pinned tool for detailed
diagnostics. Complete Trivy/Grype vulnerability reports are retained; Gitleaks
and static results intentionally omit potential source/secret values.

## Safely demonstrate a secret failure

Use a **disposable clone and branch**, after the workflow is committed. Generate
only a random string that resembles a token; it must not be an issued credential.
The token is never used to authenticate or printed by this example.

Ubuntu/Bash, in the disposable clone:

```bash
git switch -c demo/fake-secret
clean_commit=$(git rev-parse HEAD)
python3 - <<'PY'
from pathlib import Path
import secrets
import string

fake = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
Path("fake-demo.txt").write_text("demo_token=" + fake + "\n")
PY
git add fake-demo.txt
git commit -m "test: demonstrate fake secret detection"
git push --set-upstream origin demo/fake-secret
```

Observe the failed secret job and gate, a redacted finding, and a skipped release.
Deleting the file in a new commit is **not** sufficient: the history scan should
still find it. To show a clean correction, rewrite only this disposable demo
branch back to the recorded clean commit:

```bash
# Destructive only to this disposable clone/branch; never apply to main.
git reset --hard "$clean_commit"
git push --force-with-lease origin HEAD:demo/fake-secret
```

Do not leave a second branch or tag pointing to the fake-secret commit if you
expect an all-refs history scan to pass. Delete the disposable remote branch
after the demonstration. For a real leaked credential, revoke/rotate it first;
rewriting Git history cannot make it safe. No real secret or demonstration token
has been introduced by this implementation.

## Local validation and limits

See [local-validation.md](local-validation.md) for the actual implementation-time
results, including the Trivy database failure and Grype timeout. These are
execution errors, not evidence of zero vulnerabilities.

Use Python 3.12 and install the existing dev requirements. `python -m pytest -q`
runs application, policy, gate, and official-schema tests. On Windows the pinned
Actionlint installer selects the verified Windows binary; run
`.venv/ci-bin/actionlint.exe .github/workflows/devsecops.yml`.

On Ubuntu, for optional scanner reproduction:

```bash
python -m scripts.install_tools gitleaks hadolint trivy syft grype actionlint
export PATH="$PWD/.venv/ci-bin:$PATH"
python -m scripts.ci_checks secrets
python -m venv .ci-tools/semgrep
.ci-tools/semgrep/bin/python -m pip install -r security/requirements-tools.txt
export PATH="$PWD/.ci-tools/semgrep/bin:$PATH"
python -m scripts.ci_checks static
```

Semgrep runs in a separate environment because its dependency constraints differ
from the policy validator's. Restore the application/dev environment before
running policy tests or the container helper; do not install Semgrep into it.

Before running the container helper, ensure host port 8001 is available. It
performs one build and starts the existing Compose service. With a unique project
name, clean up only that project afterward:

```bash
export COMPOSE_PROJECT_NAME=securequote-local-ci
python -m scripts.ci_checks container
docker compose down --remove-orphans --timeout 10
```

Do not run that alongside another SecureQuote instance already using port 8001.
Generated evidence is under ignored `reports/`. A policy failure is useful test
output, not a reason to weaken the policy. Tool downloads and live vulnerability
database updates require internet access; there is no fabricated offline clean
fallback. Hosted Actions, artifact transfer, GHCR permissions and public Sigstore
OIDC cannot be fully verified by local Pytest/Actionlint checks.

The committed scripts are allowed to execute code during CI. Main-branch review,
required status checks and repository access controls remain necessary; a user
who can change the workflow/policies can change what they enforce. SHA256
checksums detect transfer corruption but are not independently signed audit
records. Artifact access/retention is bounded by GitHub settings and free quotas.
Phase 4A adds exception lifecycle tracking, without mandatory policy waivers.
Phase 4B adds trusted-push GitHub Issue notifications using the built-in token;
see [notifications.md](notifications.md). There is no external archive, deployment,
policy controller, runtime threat sensor or monitoring integration in this phase.
The downstream governance/compliance report records these gaps as NOT_RUN; see
[continuous compliance](../docs/continuous-compliance.md). It does not authorize
publication or alter existing mandatory policy.

## Updating pins

1. Review the official release in the upstream repository named in tools.json.
2. Resolve action release tags to full commits, including annotated-tag peeling.
3. Check binary asset digests from the official release metadata/checksum files.
4. Update both workflow SHA comments/references and tools.json consistently.
5. For schemas, vendor the official files and license from a verified release
   commit, update their hashes and supported versions deliberately.
6. Re-run Actionlint, tests and actual CLI invocations. Review database/policy
   changes before treating new results as comparable to old runs.

The installer verifies bytes against the reviewed manifest; it does not itself
establish upstream build reproducibility or verify every tool's Sigstore/SLSA
provenance. Semgrep/jsonschema and transitive Python tool dependencies are not
fully hash-locked. All application runtime version pins remain unchanged.

## GitHub Actions versus GitLab CI/CD

| GitHub | GitLab comparison |
| --- | --- |
| `on` | `workflow: rules` / pipeline sources. |
| Independent jobs without `needs` | Same-stage jobs or `needs: []`. |
| `runs-on` | Runner selection via tags; not the job container `image`. |
| `run` / `uses` / `with` | Shell `script` / reusable components with inputs. |
| Job `needs` and outputs | Job dependency DAG plus artifacts/variables. |
| `if: !cancelled()` gate | Explicit failure-aware rules; default success-only dependencies would skip it. |
| `always()` cleanup | Similar intent to `after_script`; cancellation/timeouts have different details. |
| Upload/download artifact actions | Job `artifacts` and dependency artifact retrieval. |
| `permissions` and OIDC `id-token: write` | GitLab job-token scopes and `id_tokens` are related, not identical configuration. |

For the interview, explain why an unfixed critical remains visible, why a Grype
finding differs from a Grype execution error, why image ID differs from registry
digest, why removing a leaked file does not erase history, and why a successful
push is not yet a verified release.
