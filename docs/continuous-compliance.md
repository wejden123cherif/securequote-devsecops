# Continuous technical alignment reporting

Run catalog validation with `python -m scripts.validate_governance` and generated
documentation validation with `python -m scripts.governance_docs --check`.
Validation checks unique IDs, roles, policy/risk/exception references, risk score
arithmetic, treatment states, review dates, mapping/evidence definitions and
exception schema. Due risk reviews and expired exceptions are warnings, not
acceptance or renewal; malformed configuration fails the dedicated validation.

`scripts/compliance_report.py` is a read-only projection of current producer
artifacts. It verifies inventories/checksums, exact context/tool manifests and
uses existing report validators through `scripts/reporting.py`. It never scans,
builds, publishes, signs, opens Issues or mutates the mandatory security gate.
Per-control implementation state and execution state are independent. Catalog
presence means neither effective enforcement nor a successful execution.

## Run locally

With the existing dev dependencies installed and actual artifacts downloaded:

```powershell
python -m scripts.validate_governance
python -m scripts.governance_docs --check
python -m scripts.compliance_report --inputs gate-input --output reports/compliance
```

The process context must match the artifacts' commit, run, attempt, event and ref.
Set the corresponding `GITHUB_SHA`, `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`,
`GITHUB_EVENT_NAME`, `GITHUB_REF` in a disposable shell when analyzing a historical
run. Label that analysis historical; it does not prove today's security status.
Do not combine different commits/attempts or reuse old evidence as current.
With no inputs the tool intentionally reports MISSING_EVIDENCE and NOT_RUN,
not PASS. Output is `compliance-report.json`, `compliance-summary.md` and
`checksums.json`. No files outside the explicit output directory are written.
Use `--summary PATH` only for a deliberate summary destination.

## Workflow placement and states

```mermaid
flowchart LR
    A[Application tests] --> G[Mandatory security gate]
    S[Secret scanning] --> G
    T[Static analysis] --> G
    C[Container evidence] --> G
    G --> N[Trusted-push notifications]
    G --> P[Eligible main-only publication]
    A --> R[Read-only governance and compliance reporting]
    S --> R
    T --> R
    C --> R
    G --> R
    N --> R
    P --> R
```

The `governance-compliance` job waits for all seven producer/gate/notification/
release jobs and uses `always()` so ordinary upstream failures do not skip it.
It has only `contents: read`, no persisted checkout credentials, no token passed
to Python, and a ten-minute timeout. It downloads report artifacts, not image
archives. Validation/report/upload are attempted on failures. Runner loss or
dependency/setup failure can still prevent reporting; an artifact upload failure
is visible in the job. The release job does not depend on compliance reporting,
avoiding a circular dependency: this is a downstream audit projection, not an
additional release authorization. Governance validation failures fail its own
job. A report recording a blocking Trivy result does not overwrite that result
or turn the failed gate green. Add this dedicated check to branch protection
manually if desired; no repository settings are changed here.

| Execution state | Meaning |
| --- | --- |
| PASS | Selected evidence validates and selected policy passes; bounded scope only |
| FAIL | A verified control/policy finding fails its requirement |
| ERROR | Evidence is malformed, inconsistent, integrity-invalid or execution failed |
| INFORMATIONAL | Scanner findings are retained without a blocking findings threshold |
| SKIPPED | Actual GitHub job outcome or producer evidence explicitly records skipped |
| NOT_RUN | No runtime adapter exists, or evidence belongs to another context |
| MISSING_EVIDENCE | Expected current artifact/control evidence is unavailable |

Output includes catalog hashes, commit/run/attempt, evidence references, image/
digest when present, allowlisted metrics, selected mappings, outstanding modeled
risks and completeness counts. Evidence timestamps are filesystem observations
at aggregation, not authenticated producer execution times; this limitation is
explicit in each record. Missing metrics stay unavailable, not zero. Trivy and
Grype counts remain separate; CTL-002/003 share one Trivy source and must not be
summed as unique vulnerabilities. Exceptions remain annotations without waivers.

## Live dashboard and bounded history

The [monitoring integration](../monitoring/README.md) reuses the actual existing
Prometheus/Grafana stack. A separate token with repository-scoped read permissions
retrieves exact GitHub CI artifacts. Archive/producer checksums and run/commit/
attempt context are validated before counts and control states are exposed.
Only sanitized aggregates persist; raw findings and credentials do not.

The dashboard compares real builds by scanner/severity, fixes, exception state,
gate and control outcome. It reuses this catalog's selected ISO/DORA mappings.
Missing, expired, skipped, execution-error and informational states stay distinct.
GitHub Deployments supplies CD outcomes; native Falco counters and explicit
timestamped runtime snapshots supply runtime evidence. No CI success is used
to invent Kyverno/Falco execution. Runtime observations expire after 24 hours;
historical CI catalogs may legitimately retain NOT_RUN for runtime controls.

Up to 20 run-attempt snapshots within 30 days are kept on a PVC. The existing
Prometheus retention remains six hours/300MB. This is not a long-term immutable
evidence store; see [retention design](evidence-retention.md). The exporter polls
every five minutes without deployment authority; its results cannot authorize
publication, accept risk or change the mandatory gate. Trivy fixable CRITICAL
findings still block and Grype findings remain informational.

Issue workflow metrics, IaC, an external archive and organization-wide scheduled
reassessment remain outside this MVP. Do not advertise an overall ISO or DORA
compliance percentage. See [live validation](../security/local-validation.md)
and the [demonstration guide](security-monitoring-demo.md).
