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

## Phase 4B validation — 2026-12-28

| Check | Actual local result |
| --- | --- |
| Complete Pytest suite | PASS: **232 tests**, including **65 notification cases**; JUnit at `reports/application/phase4b-junit.xml`. Final run completed in 25.77 seconds. |
| Actionlint 1.7.12 | PASS: exit code 0 for `.github/workflows/devsecops.yml`. |
| Dependency consistency | PASS: `pip check` reported no broken requirements. No dependency installation or pin change was needed. |
| Diff whitespace validation | PASS. |
| Notification conditions | Tests cover exact trusted refs, fork/PR/manual/tag rejection, real gate-result agreement, stale attempts, missing/checksum-invalid evidence and image association. |
| Findings versus errors | Tests cover blocking/nonblocking Trivy results, valid redacted Gitleaks detections, export detections, scanner error codes and infrastructure errors without invented vulnerability notifications. |
| Privacy and API behavior | Tests cover rejected public markup/mentions, omission of secret values/locations/descriptions, sanitized API errors, bounded pagination, label creation/preservation and persisted partial progress. |
| Deduplication and remediation | Tests cover repeat/update/reopen, multiple installed versions, separate branches, duplicate-issue errors, stale-head writes, exact-fix closure and rejection of absent/wrong packages, wrong versions/ecosystems, residual findings and incomplete coverage. Secrets never auto-close. |
| Hosted workflow and real issue API writes | **NOT EXECUTED**. API calls were mocked; no real issues were created, edited or closed. Local validation does not prove hosted token permissions, artifact access or notification delivery. |

The first focused run exposed a test-fixture setup error (the temporary root
lacked `security/tools.json`); the fixture was corrected. The final full suite
passed. Existing gate, scanner/exception policies, publication restrictions,
application, Dockerfile, Compose and dependency pins were not changed. Phase 4B
adds no vulnerable dependency and performs no image build or vulnerability scan.
An earlier local demo candidate draft remains separate from this implementation.
An unrelated workspace deletion was left untouched. No commit or push was made.

See [notifications.md](notifications.md) for operation, trust boundaries,
GitLab comparisons and limitations, and [compliance.md](../docs/compliance.md)
for the updated selected ISO/DORA alignment and evidence mapping.

## Reporting correction and governance validation — 2026-12-29

The repository audit found CI/scanner/gate, exception, Issue and signed-image
delivery implementations. No Kubernetes/Kyverno, Falco, Terraform/Checkov,
Grafana or external S3-compatible archive implementation was found. Those
capabilities are documented as planned gaps, not tested operating controls.
Exact ISO references remain provisional pending licensed-edition verification;
public ISO pages and the official DORA PDF were consulted for the mapping boundary.

| Check | Actual local result |
| --- | --- |
| Final complete Pytest suite | **307 passed**, 0 failed/errors/skipped, in **84.13 seconds**, Python **3.12.10**. Includes 31 reporting cases and 44 governance/compliance cases beyond the original 232 tests. |
| Earlier reporting-isolation phase | 263 passed; later first governance run 303 passed; three additional evidence-adapter cases passed separately before the final combined run. |
| CI side-effect isolation | Full suite launched with synthetic summary/output/environment command-file sentinels and CI tokens. All three sentinels remained byte-for-byte unchanged. Existing application/container/secrets/static/gate/notification/release reports remained unchanged. No real API writes, scans or image publication. |
| Governance catalogs | PASS: 18 policies, 22 controls, 16 educational risks, valid IDs/scores/roles/reviews and policy/risk/exception references. No current due-review warnings on 2026-12-29. |
| Catalog-derived documentation | PASS: `python -m scripts.governance_docs --check`; generated matrices match the single mapping catalog. |
| Actionlint | PASS: existing pinned **1.7.12**, exit 0 on modified `.github/workflows/devsecops.yml`. |
| Dependency consistency | PASS: `python -m pip check`, no broken requirements. Existing isolated Python environment synchronized to the unchanged dev requirements. No dependency pins changed. |
| JSON/YAML and malformed/missing evidence | Catalog validation and tests cover duplicate YAML keys/aliases, missing fields, references, dates, scores, invalid states, checksum tampering, historical context, malformed Trivy, missing evidence, skipped jobs and bounded sanitized output. |
| Actual local missing-input report | Generated successfully under `reports/governance-local/missing-evidence/`; unavailable current controls are MISSING_EVIDENCE, planned/no-adapter controls NOT_RUN, never clean PASS. Manifest is verifiable. |
| Successful/failed evidence adapters | Synthetic fixtures exercise all existing producer types, Trivy execution PASS/policy FAIL, Grype informational findings, unchanged input bytes and required Cosign verification evidence. Fixtures are not real vulnerability/registry results. |
| Mandatory behavior | Existing application, Dockerfile, Compose, dependency pins, scanner policies, security gate, exception register and tool manifest unchanged. Prior notification/publication job permissions and eligibility unchanged; new reporting job has only contents:read and no release-authorizing output. |
| Hosted Actions, Issue APIs, GHCR and Cosign | **NOT EXECUTED in this phase**. No hosted run, real notification, registry publication or signature verification is claimed. |
| Dashboard and external archive validation | **NOT APPLICABLE: configurations/implementations absent**. No dashboard provisioned, archive uploaded, external retention/immutability or retrieval proven. |

Reproduction commands from the project root (use the existing Python 3.12 dev
environment; the actual run used `.ci-tools/trivy-demo/test-venv/Scripts/python.exe`):

```powershell
python -m pytest -q
python -m pip check
python -m scripts.validate_governance
python -m scripts.governance_docs --check
python -m scripts.compliance_report --inputs gate-input
.venv/ci-bin/actionlint.exe .github/workflows/devsecops.yml
git diff --check
```

Ignored local validation evidence: `reports/reporting-correction/final-junit.xml`,
`pytest.log`, `validation.json`; catalog validation at
`reports/governance-local/validation.json`. The complete-suite sentinel harness
is local validation only, not a production workflow dependency. Synthetic summary
examples are explicitly labeled in `docs/reporting-examples.md`.

Initial focused runs exposed fixture inventory-copy and empty-Grype expectation
mistakes; they were corrected before the passing final run. Reporting isolation
also required supporting Windows' standard-library socketpair implementation
without permitting arbitrary external connections. No failures were ignored.
The demonstration dependency remains `langchain-core==0.3.81` as found in HEAD;
its scan/remediation outcome is not established by these tests. No risk approval,
organizational certification, full DORA compliance or accepted residual risk is
claimed. Nothing was committed, pushed, deployed or published automatically.

## Local pull-based CD validation — 2026-12-30

Implemented the Python agent, namespace RBAC template, Systemd oneshot/timer,
synthetic tests and staged installation/architecture guides. The existing public
CI workflow, gates, scanner policies, exception records, GHCR publication and
Cosign signing implementation are unchanged. No runner/private repository,
controller, cluster permission or persistent service was installed.

| Check | Actual result |
| --- | --- |
| Final complete suite | **379 passed**, 0 failed/errors/skipped, in **71.21 seconds**, Python **3.12.10**, Windows. Includes **72 CD cases** in addition to the prior 307 tests. |
| Previous focused runs | 33 passed initially, then 58 and 69 as validation coverage expanded; final full run includes all 72 CD cases. |
| CI/test isolation | Full suite launched with synthetic GitHub command-file/token environment. Summary/output/environment sentinels stayed unchanged; pre-existing security/governance evidence inventories/hashes stayed unchanged. |
| CD success and denial behavior | Mocked success, duplicate skip, stale/high-water/main-head rejection, failed jobs/signatures/admission, interrupted recovery, verified rollback, rejected/unverifiable rollback and external drift tests passed. |
| Artifact and credential handling | Tests cover exact artifact selection, ZIP paths/symlinks/duplicates/checksums, signature artifacts, OCI association, protected kubeconfig shape, no credential forwarding and sanitized failures. No real credentials were used. |
| RBAC YAML/schema | Both Role/RoleBinding documents passed official Kubernetes **v1.35.0** reference-schema validation. Not a live v1.37 server/admission/RBAC test. |
| Systemd/RBAC boundaries | Static assertions passed for namespace scope, allowed verbs/resources, non-root oneshot, credentials, filesystem protection and timer. Linux flock was mocked; native locking/Systemd integration was not executed. |
| Guide syntax | Ten Bash blocks passed `bash -n`; embedded Python syntax passed. Commands were parsed, not executed. |
| Existing workflow | Actionlint **1.7.12**, exit 0; workflow bytes unchanged. |
| Dependencies/catalog/doc whitespace | `pip check`, generated governance-table check and `git diff --check` passed. No dependency pin/catalog/policy changes. |
| Public API compatibility observation | A separate read-only public GitHub run-metadata request confirmed the bare workflow-path response format. No full agent approval, release artifact download, registry/Cosign verification or deployment was executed live. |
| VM and controller state | **UNVERIFIED**. Actual host is Windows. Ubuntu/Minikube/Kubernetes 1.37/containerd/kernel/monitoring details are user-reported. No Kyverno/Falco implementation was found in this checkout. |
| Persistent services, live RBAC and rollout | **NOT EXECUTED**; require explicit approval and actual VM access. Timer remains uninstalled/disabled. |

Reproduction with the existing Python 3.12 dev environment:

```powershell
python -m pytest -q -p no:cacheprovider
python -m pytest tests/test_deployment.py -q -p no:cacheprovider
python -m pip check
python -m scripts.governance_docs --check
.venv/ci-bin/actionlint.exe .github/workflows/devsecops.yml
git diff --check
```

Ignored local evidence: `reports/deployment-validation/junit.xml`, `pytest.log`,
`validation.json` and command-file sentinels. The first post-test local schema
helper used Windows' default text encoding and failed after **379 tests had
passed**; explicit UTF-8 reading corrected the helper. The final complete
validation run passed. No implementation failure was ignored or relabeled.

Start with [deployment/README.md](../deployment/README.md) for bootstrap, protected
credentials, check-only/manual execution, approval checkpoints, disabling and
uninstalling. [CD architecture](../docs/continuous-deployment.md) explains CI/CD
separation, evidence-only consumption, signature/admission gates and rollback.
Missing live prerequisites are not claimed implemented merely because CD code
exists. No ISO certification, full DORA compliance or management acceptance is
claimed. No commit, push, deployment or publication was performed.

## Kyverno admission authoring — 2026-12-30

Added `k8s/kyverno/` with a verified chart/CLI version record, Helm values,
five namespaced CEL policies, structural fixtures and a manual server-dry-run
helper. Updated deployment/architecture links; the application, CD agent,
RBAC/Systemd units, CI workflow, scanner rules and vulnerability exceptions are
unchanged. The earlier CD inspection's missing-Kyverno observation predates these
new files. Their presence is not evidence of live enforcement.

| Check | Actual result |
| --- | --- |
| Full Pytest suite | **395 passed**, 0 failures/errors/skips, **109.91 seconds** on Windows/Python 3.12.10. Includes 16 new configuration/dry-run-helper tests. |
| Kyverno CLI | Checksum-verified **1.20.0**, commit `f666af06e9bd310c7e730f1523c0430e90371a89`; **108 structural checks passed** against the actual four validation policies. Includes Pod/Deployment, root overrides, init/ephemeral containers, privilege/capabilities/seccomp, mutable/tag-plus-digest, repository boundaries and namespace exclusions. |
| Image policy schema | All **five policies** passed the CRD schemas bundled in verified Helm chart **3.10.0**, including unknown-property rejection. No real image signature was verified. |
| Kubernetes reference schemas | **46 documents** passed official **v1.37.0** OpenAPI validation. The validator recognizes Kubernetes IntOrString semantics; this is not API-server semantic/admission validation. |
| Helm | Checksum-verified local **4.3.3** lint/render succeeded for chart **3.10.0 / Kyverno 1.20.0**, supplied Kubernetes version **1.37.0**. Rendered configuration has one admission deployment, SecureQuote-only workload selection, native admission-policy generation disabled and no forced failure-policy Ignore. |
| Canary compatibility | New fixture tests compare the five exact bad specs with the unchanged agent's generated canaries. Pinned upstream handlers preserve policy names for failures/errors; actual API denial wording remains unverified. |
| Workflow, dependencies, docs | Actionlint **1.7.12**, `pip check`, governance documentation checks, Bash syntax and whitespace checks passed. |
| Evidence isolation | Existing security/governance report inventory and hashes unchanged; simulated CI summary/output/environment destinations unchanged. |
| VM, signatures and enforcement | **NOT RUN**: no VM connection, Linux CLI execution, real signature verification, server admission, webhook outage test, controller installation, policy application, deployment or timer activation. Kubernetes 1.37.0 on the VM remains user-reported. |

Schema source:
[Kubernetes v1.37.0 OpenAPI](https://raw.githubusercontent.com/kubernetes/kubernetes/v1.37.0/api/openapi-spec/swagger.json),
SHA-256 `465276aedf437726de5a6ed23a41b86d78bb0d347edf251a755ae26a93cdd8a6`.
Ignored evidence: `reports/kyverno-validation/validation.json`, `junit.xml`,
`pytest.log`, `kyverno-cli.log` and Helm/check logs. The live signature canary's
zero digest is deliberately nonexistent; its denial must not be described as
verification of a real unsigned image. The positive signed-image test remains
pending on Ubuntu after approval.

See [Kyverno installation and validation](../k8s/kyverno/README.md) for exact Ubuntu
commands and separate installation/enforcement approval checkpoints. No existing
VulnBank, monitoring, system, CNI or Falco resources were changed. No commit or push
was performed, and governance operating-effectiveness claims were not promoted.

## Cosign payload compatibility fix — 2026-12-30

The operator reported successful Ubuntu **Cosign 3.1.7** verification whose
`critical.identity.docker-reference` contains the full approved immutable image
reference. The earlier validator accepted only the bare repository. The fix
accepts either **exact** form, validates the approved image argument first, and
continues checking every signature's exact manifest digest. Malformed nested
payloads fail with controlled errors rather than incidental attribute errors.
Certificate subject/issuer, verification commands, CI release selection,
mandatory security gates, Kyverno policies and Systemd/RBAC are unchanged.

The admission helper now reports allowlisted error codes and fixed messages,
with only known policy names included for negative-test failures. It distinguishes
Cosign command failure, invalid/ambiguous JSON, payload mismatch and admission
failures without reflecting command output, credentials, paths or exception text.
All failures still return a nonzero exit code.

| Check | Actual result |
| --- | --- |
| Focused CD/admission tests | **142 passed** in **10.57 seconds**. |
| Full existing suite plus regressions | **449 passed**, 0 failures/errors/skips, **98.34 seconds** on Windows/Python 3.12.10. **54 additional cases/parameter combinations** over the prior 395-test suite. |
| Signature regressions | Bare and full references tested in direct payload checks, archived release evidence, fresh-verification wrapper and admission helper. Wrong repository, wrong manifest/reference digest, mixed invalid entries, empty/malformed structures and unapproved image arguments rejected. Exact signer/issuer flags and failed verification exits remain covered. |
| Diagnostic regressions | Malformed/duplicate-key JSON, payload mismatch, command timeout/unavailability, known admission denials and unknown exceptions covered. Synthetic private markers are absent from CLI reports. |
| Change boundary | AST comparison with HEAD confirms the agent outside `validate_signature_payload()` is unchanged. Workflow, security policies, admission policies, dependencies, service/timer and RBAC unchanged. |
| Other checks | Actionlint **1.7.12**, `pip check`, governance-document check, local documentation links and `git diff --check` passed. |
| Evidence isolation | Existing security/governance report inventory and hashes and simulated CI command-file destinations unchanged. |
| Live state | **NOT REPLAYED**: no VM access, real Cosign execution, cluster admission, installed-agent update, deployment or service/timer change. Ubuntu verification is operator-reported, not a result of these local tests. |

Reproduce the tests with the existing Python 3.12 dev environment:

```powershell
python -m pytest tests/test_deployment.py tests/test_kyverno.py -q -p no:cacheprovider
python -m pytest -q -p no:cacheprovider
```

Ignored local evidence is under `reports/cosign-compat-validation/`, including
`validation.json`, `junit.xml`, `pytest.log`, command-file sentinels and check logs.
See [compatibility and installed-copy procedure](../deployment/README.md#cosign-payload-compatibility)
and [sanitized diagnostic codes](../k8s/kyverno/README.md#diagnostic-codes).
Updating the protected installed copy still requires the existing approval and
check-only procedure; do not delete deployment state or bypass gates. No commit
or push was performed.
