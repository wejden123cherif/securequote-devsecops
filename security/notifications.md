# Automated security issue notifications (Phase 4B)

The `security-notification` job follows `security-gate`. It consumes the same
run attempt's gate, container and redacted secret artifacts. It does not build
an image, run scanners, approve exceptions or decide publication eligibility.
The existing gate remains mandatory; fixable CRITICAL Trivy findings block,
Grype findings remain informational, and scanner errors still fail the gate.

## Trust and permissions

Only `push` events in `wejden123cherif/securequote-devsecops` on **exactly**
`main` or `demo/trivy-security-gate` can run the job. Its Python entry point
checks the same conditions again. Pull requests, fork repositories, manual
dispatches, tags and similarly named branches cannot use the notification
path. No `pull_request_target` trigger is introduced.

Only this job receives `issues: write`, alongside `contents: read`. Every other
job retains its existing permissions, including the separately restricted
main-only GHCR/OIDC job. Checkout credential persistence remains disabled.
The built-in `GITHUB_TOKEN` is passed only to the notification step; no PAT,
paid integration or new dependency is needed. The standard-library REST client
uses a fixed GitHub API origin, bounded requests and pagination, rejects
redirects and reports HTTP status codes without response bodies or tokens.

Repository-wide notification-job concurrency serializes mutations on both
branches. `cancel-in-progress: false` protects a running notification job.
GitHub concurrency is not a durable FIFO queue: pending jobs can be replaced.
The helper checks the current branch head before mutations and skips stale
runs; it refuses further writes if the branch advances while processing.
There is still a small check/write race; branch protection, review and access
controls remain necessary. A party who can edit trusted workflow code can
also change this control. No repository protection settings are configured here.

## Findings versus execution failures

`scripts/security_notifications.py` checks artifact inventories/checksums,
schema/job identity, tool pins and the complete commit/run/attempt/event/ref
context. The gate artifact must agree with the actual gate job result.
Producer reports are evaluated through the existing policy functions:

| Evidence | Notification behavior |
| --- | --- |
| Successful Trivy execution, CRITICAL finding with a nonempty reported fixed version, failed gate | Create/update a vulnerability issue. |
| Gitleaks source/history finding with redacted values and a valid findings result, failed gate | Create/update a value-free secret issue. |
| Valid pre-export source-secret finding, failed gate | Create/update a value-free secret issue. |
| Grype findings, other Trivy severities, unfixed CRITICAL findings or informational static findings | No blocking-finding issue. Reports remain available. |
| Scanner crash, timeout, malformed/missing/stale report, checksum mismatch or image mismatch | Record an evidence error, not a vulnerability or clean result. |
| Application/runtime/infrastructure failure without a verified security finding | No vulnerability issue. Original gate failure remains. |

The helper checks producer reports directly because an early export-precheck
error can prevent nested scan details from appearing in the gate summary.
A separately verified finding can still be notified when another control has
an execution error. Evidence errors fail the notification job and remain
visible; they never suppress the original gate failure. A passing gate that
contradicts blocking reports is rejected before issue writes.

## Issue content and deduplication

Issues include the failed control, safe vulnerability/package/version/severity
metadata where applicable, branch, current commit, execution link, artifact
names, remediation advice and a request to assign an accountable owner.
Fixed labels are created if absent: `security`, `securequote-security`,
`scanner:trivy`, `severity:critical` and `secret-detection`, as applicable.
Human-added labels are preserved on updates.

Trivy identity is a SHA256 of branch, control, ecosystem, vulnerability ID and
normalized package name. Installed/fixed versions and run IDs are deliberately
outside that identity, so repeated runs and affected version changes update
the same issue. Duplicate sightings/installed versions are grouped. Different
branches have separate issues. All issue-list pages are read, including closed
issues; a recurrence reopens the matching issue. Existing duplicate managed
issues cause an explicit error requiring human reconciliation.

Secret identity uses branch/control and a hash of rule/file/line metadata.
**No detected value is used in the identity or issue.** Paths, rule text,
source snippets, authors, commit messages and scanner descriptions are omitted
from issues and notification reports. Location changes can produce another
secret issue; this is a known limit of location-based deduplication. Detected
values must already be redacted in the source/history evidence or processing
fails. Public output uses an allowlist and rejects markup, mentions, control
characters and oversized vulnerability fields.

The body contains a versioned machine marker with the identity and safe
remediation metadata. Only labelled, correctly marked issues created by
`github-actions[bot]` are managed; PRs and unrelated/human-created issues are
ignored. The body is bot-managed and refreshed with the latest relevant run.
Put human investigation notes, ownership decisions and approvals in **comments**;
do not put credentials in any issue or comment. A marker is a correlation key,
not a signed approval or tamper-proof audit record.

## Specific remediation matching

Automatic closure is deliberately conservative. For the same branch and
managed Trivy issue, all of these must hold:

1. The subsequent centralized gate actually succeeded and its evidence says PASS.
2. Trivy and the same image's schema-valid SBOM both have verified successful execution.
3. The Trivy report covers the finding's package ecosystem.
4. That vulnerability/package/ecosystem is absent from **all** current findings,
   including lower-severity or now-unfixed sightings.
5. The package is present in the image SBOM and **every** installed version is
   exactly one of the previously reported fixed versions, with no previously
   vulnerable version remaining.

The matching issue is updated with the verifying commit/run/artifacts and closed
as completed. A package removal, a newer version beyond the listed fixes,
unsupported ecosystem, missing coverage or ambiguous inventory requires manual
review; the helper performs no cross-ecosystem version-range comparisons.
Passing a pipeline alone never closes unrelated issues. Secret issues always
require human closure after revocation/rotation and exposure review; a clean
detector cannot prove these actions occurred.

## Evidence, troubleshooting and validation

The always-uploaded `security-notifications-<attempt>` artifact retains:

- `notifications.json`: input assessment, safe normalized identities, evidence
  errors and completed API actions/issue numbers, including partial progress.
- `presentation.json` and `summary.md`: job-specific action list with verified
  context and issue links. Only the explicit evidence finalizer writes the
  GitHub Actions step summary; tests never inherit its command-file destination.
- `status.json` and `checksums.json`: notification processing status, context,
  tool manifest and integrity inventory.

Retention is 30 days, subject to repository settings. Existing security
artifacts retain their own permissions/retention; links do not make them a
private secret store. Original gate reports and decisions are never overwritten.
Setup/download/API failure makes notification processing fail; always steps
attempt to finalize and upload evidence even then. Hard cancellation or runner
loss can still prevent artifact collection.

If no issue appears, check the exact event/repository/ref, the gate artifact,
notification evidence errors and whether a stale run was skipped. For API 403,
check token permissions, repository/organization policies and rate limits.
Issues must be enabled (disabled issues can return HTTP 410). Do not print the
token or raw API response. API errors are not silenced with `continue-on-error`.
The original gate and publication dependency graph are unchanged: notification
success cannot make a failed gate pass; notification failure does not become
an additional authorization condition for an otherwise eligible release.

Tests use synthetic findings and mocked API calls; they create no real issues:

```powershell
.venv\Scripts\python.exe -m pytest tests/test_security_notifications.py -q
.venv\ci-bin\actionlint.exe .github/workflows/devsecops.yml
```

Local tests and Actionlint cannot prove hosted artifact transfer or token/API
permissions. Review a real trusted-branch run before claiming end-to-end success.
No vulnerable dependency is introduced by Phase 4B. The demo branch remains
ineligible for GHCR publication under the existing main-only release condition.

## GitHub Actions and GitLab CI/CD comparison

| Workflow instruction | Purpose | GitLab comparison |
| --- | --- | --- |
| `needs: [security-gate]` | Wait for the independent gate without changing release dependencies. | DAG `needs`; artifact retrieval is configured separately here. |
| `if: !cancelled()` plus result/event/repository/exact-ref conditions | Run after gate success for remediation or failure for findings; exclude untrusted sources. | Failure-aware `rules`/`when: always` plus pipeline-source/branch rules. |
| Job `permissions` | Scope the built-in token to contents-read/issues-write for this job. | Job-token scopes are related; GitLab API capabilities/authentication differ. |
| Job `concurrency` | Serialize repository issue/label writes. | Similar intent to `resource_group`; GitHub pending-job behavior differs. |
| SHA-pinned `uses`, `persist-credentials: false` | Reuse reviewed actions without leaving Git credentials in checkout. | Pinned components/includes and explicit credential handling. |
| Download artifacts, then `run` the helper with token in `env` | Reuse existing evidence; pass data without interpolating it into shell code. | `needs: artifacts`/`dependencies`, `script` and scoped CI variables. |
| `always()` finalization/upload, `timeout-minutes: 10` | Preserve diagnostics on failure and bound job execution. | `after_script`, `artifacts: when: always` and job `timeout` have similar intent. |

Official API/permission references checked for this implementation:
[GITHUB_TOKEN authentication](https://docs.github.com/en/actions/tutorials/authenticate-with-github_token),
[issue endpoints](https://docs.github.com/en/rest/issues/issues?apiVersion=2022-11-28),
[label endpoints](https://docs.github.com/en/rest/issues/labels), and
[job concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency).
