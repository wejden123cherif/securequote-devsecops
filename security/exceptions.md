# Vulnerability exception operations

Phase 4A annotates existing Trivy and Grype reports with risk-review records.
It never suppresses findings, grants approval, invokes scanners, rebuilds images,
or alters the vulnerability threshold. Configuration is in
[`exceptions.yml`](exceptions.yml), evaluation in
[`exception_manager.py`](../scripts/exception_manager.py), and governance mapping
in [`docs/compliance.md`](../docs/compliance.md).

## Schema and human responsibilities

The document requires `schema_version: 1` and an `exceptions` list, which may be
empty. Unknown fields, duplicate YAML keys, aliases, custom tags and additional
YAML documents are rejected.

| Required fields | Meaning |
| --- | --- |
| `id` | Unique stable ID; every record sharing a duplicate ID is invalid. |
| `vulnerability_id`, `package`, `installed_version`, `scanner`, `severity` | Exact, case-sensitive scope. Scanner severity is normalized to uppercase. No wildcards, version ranges, advisory aliases or cross-scanner matching. |
| `owner` | Accountable human/team. `UNASSIGNED` candidates cannot become approved records. |
| `approval_status` | `pending`, `approved` or `rejected`. CI never changes this field. |
| `justification` | Applicability and residual-risk assessment requiring human review. |
| `compensating_controls` | Nonempty list of controls for the reviewer to verify. |
| `created_on`, `expires_on` | Quoted `YYYY-MM-DD`; no future creation, expiry strictly after creation. Expiry is effective at 00:00 UTC on that date. |
| `remediation_plan` | Planned correction, reassessment and retirement actions. |

Approved records additionally require `approved_by`, `approved_on` and
`approval_reference`. The approval date must be between creation and assessment.
Reference an actual human decision, for example its reviewed PR. These fields
record a decision; CI cannot authenticate the named approver or establish their
authority. Use independent review and restrict repository access. This phase
does not configure branch protection or an approval identity service. Do not
store confidential assessments or credentials in public records/artifacts.

## Lifecycle and policy

| State, in precedence order | Interpretation |
| --- | --- |
| `invalid` | Required fields, scope, approval metadata, dates or uniqueness failed validation. |
| `expired` | Expiration reached; record cannot count as active. |
| `evaluation-error` | Relevant scanner evidence could not be validated; this is not an unmatched or clean finding. |
| `unmatched` | Successful scan has no exact match. Review changed versions, severity and applicability; absence alone does not prove remediation. |
| `pending` | Exact match exists; human approval is outstanding. |
| `rejected` | Exact match exists; recorded acceptance was rejected. |
| `remediation-review-required` | Approved, unexpired exact match reports a fix; reassess remediation. |
| `active` | Approved, unexpired exact match without a fix reported in these inputs. This is a governance annotation, not a policy waiver. |

A pending record with a reported fix remains pending and sets
`remediation_review_required: true`. Every matched finding retains its fix state
and versions. This conservative implementation flags any reported fix rather
than allowing an approval to permanently disregard one. It has no historical
database of previous fix observations. Missing fix metadata means unknown or
not reported, not proof that no fix exists. Vendor verification is a human task.

Pending, expired, unmatched, rejected and review-required records are visible,
informational governance findings. They do not change release thresholds.
Invalid configuration or incomplete evaluation produces `ERROR` and fails the
evidence gate. Trivy still blocks every fixable CRITICAL finding, including one
with an approved exception. Grype findings remain informational with or without
exceptions. No scanner execution-error handling is weakened.

## Integration and evidence

The container helper assesses exceptions after its controls, including failure
paths, using existing JSON and recorded process exit codes. It writes
`reports/container/exceptions.json` with original commit/run context, image ID,
UTC date, register/input hashes, all normalized findings, match indexes, record
states, validation errors and lifecycle counts. `findings_suppressed` is zero.
Original vulnerability reports are unchanged and retained separately.

The existing always-uploaded `evidence-container-<attempt>` artifact includes
this JSON and its checksum, even after mandatory failures. GitHub's summary
shows scope, owner, approval, expiry, match count, state and fix review once in
the container job's explicit finalizer. Collection and unit tests do not write
ambient GitHub summary files. The gate
recomputes the assessment from the current register and downloaded evidence;
missing, changed or stale exception evidence fails. Assessment-date changes
across UTC midnight/expiry can require a fresh run. Use **Re-run all jobs** to
preserve the existing run-attempt binding.

```bash
python -m pip install -r requirements-dev.txt
python -m scripts.exception_manager --reports reports/container
# Historical replay only; CI and the gate never pass --today.
python -m scripts.exception_manager --reports reports/phase4a-inputs --today 2026-12-28
```

Normal evaluation uses the UTC clock. CLI exit 0 means assessment completed
(PASS/INFORMATIONAL), not image approval. Exit 1 means ERROR. Standalone replay
writes the report; the CI helper includes it in the job checksums afterward.

## Real candidate provenance and verification

Both candidates were read from the existing downloaded
`evidence-container-1 (1).zip`, run `52190005447`, commit
`681bd2703e7fef26ce30f0d7b8d1c6ab7c977fce`, Grype `0.124.0`, image ID
`sha256:c45685f25e3882916daae1e18bae644fc887aef4d234f2a81e1a2fa1d69f8882`.
The input bytes matched that archive's `checksums.json` before replay. This
establishes local consistency, not independent authenticity or current status.

| Pending candidate | Archived Critical finding | Observed package/version | Archived fix data |
| --- | --- | --- | --- |
| SQ-EX-2026-001 | CVE-2026-151128 | perl-base / 5.40.1-6+deb13u1 | `not-fixed`, empty versions |
| SQ-EX-2026-002 | CVE-2026-151129 | perl-base / 5.40.1-6+deb13u1 | `not-fixed`, empty versions |

Grype SHA256: `d71c0b670b8116e28a6f9c0de53eb111cb6900d0c918b823113a3821dd5d8392`.
Trivy SHA256: `7b270c38cac5b67fac31eb8539bc682ca2e3275859bb5f59bf14ee0654dc610b`.

On **2026-12-28**, Debian's trackers list trixie `5.40.1-6+deb13u1` as vulnerable
and sid `5.44.0-4` as fixed for both findings. This does not establish a compatible
trixie package fix. An archived empty version list cannot establish that no fix
exists today. Recheck the current
[CVE-2026-151128 tracker](https://security-tracker.debian.org/tracker/CVE-2026-151128)
and [CVE-2026-151129 tracker](https://security-tracker.debian.org/tracker/CVE-2026-151129)
before approval/remediation decisions; do not blindly mix sid packages into trixie.

Both owners are explicitly UNASSIGNED and approval is pending. The two-week
candidate review window is a demonstration choice, not an approved remediation
SLA. Existing runtime hardening reduces privileges; it does not eliminate these
vulnerabilities. This evaluator does not determine Perl/Module::Load reachability.
