# SecureQuote governance and compliance objectives

This assessment demonstrates **technical alignment with selected requirements**.
It does not establish ISO/IEC 27001 certification or full DORA compliance.
Organisational scope, risk criteria, accountable decisions and independent
assurance remain necessary. Regulatory applicability needs a separate assessment.

## Exception governance objectives

The register makes each proposed acceptance specific, owned, justified,
reviewable and time-bounded. CI checks its relationship to actual scanner
evidence; it never approves risk automatically.

| Selected requirement | Objective and project support | Limitation |
| --- | --- | --- |
| ISO/IEC 27001:2022 Clause 6.1.2 — Information security risk assessment | Exact scope, justification, owner and scan-linked records support consistent identification and review. | Scanner severity does not assess business impact, likelihood or residual risk; organisational assessment criteria are still required. |
| ISO/IEC 27001:2022 Clause 6.1.3 — Information security risk treatment | Compensating controls, remediation plans, approval metadata, expiry and fix review document proposed treatment. | Text fields do not prove authorised risk-owner acceptance, control effectiveness or completion of a Statement of Applicability. |
| Annex A 8.8 — Management of technical vulnerabilities | Scanner evidence, exact matching and reported-fix reassessment support follow-up. | Coverage depends on databases; remediation remains human work. |
| Annex A 5.2 — Information security roles and responsibilities | An owner is required; approved records require an assigned owner and identified approver/reference. | CI cannot establish formal appointments, authority, competence or separation of duties. |
| DORA Article 6 — ICT risk management framework | Versioned records and repeated evaluations support documented risk handling. | This repository is not an enterprise risk framework or independent control function. |
| DORA Article 8 — Identification | Image-bound inventory and package/version-scoped records support component and vulnerability identification. | Enterprise assets, business functions and their dependencies are outside this inventory. |
| DORA Article 9 — Protection and prevention | Hardening, release gates and recorded treatment actions support preventive decisions. | A pipeline does not establish operational resilience or comprehensive organisational protection and patch management. |

References checked on 2026-12-28:
[ISO edition information](https://www.iso.org/standard/27001),
[ISACA Germany implementation guidance](https://isaca.de/images/Publikationen/Leitfaden/ISACA_Implementation_guide_ISOIEC_27001_2022_Englisch_final.pdf)
(risk management and Annex A cross-reference), and
[official DORA text](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX:32022R2554)
(Articles 6, 8 and 9). These are project-level mappings, not an assurance opinion
or reproduction of the standards. Formal assessments require the licensed ISO
standard and current applicable regulatory text.

## How the record supports governance

- **Ownership:** identifies follow-up responsibility; UNASSIGNED candidates cannot be active approvals.
- **Justification:** records proposed acceptance and applicability questions for a human assessment.
- **Approval:** pending/rejected decisions remain explicit. Approved records need actor, date and review reference; CI checks completeness, not actual authority.
- **Expiration:** removes active classification at a defined UTC boundary. Renewal requires human review rather than automatic date extension.
- **Remediation planning:** retains correction/reassessment actions and flags reported fixes or changed package scopes.
- **Automated evidence:** retains exact matches, states, errors, input/register hashes and commit/run/image context.

An active exception is a governance annotation only. **Exceptions cannot
override mandatory Trivy blocking rules:** every CRITICAL finding with a
reported fix still blocks. **Grype findings remain informational.** Missing
reports and scanner execution errors still fail mandatory evidence checks.
Invalid exception configuration or incomplete evaluation also fails; pending,
expired, unmatched and review-required records remain visible informational
governance findings, never automatic release waivers.

## Initial control and evidence mapping

Implemented means repository functionality, not independently audited operating
effectiveness. The project owner reports Phase 3 hosted success. Phase 4A hosted
execution must be verified after a reviewed push; local tests cannot prove it.

| Control | Status | Selected alignment | Generated evidence | Boundary |
| --- | --- | --- | --- | --- |
| Pytest and runtime validation | Implemented | A.8.29; DORA 9 | JUnit XML; health/UID/hardening results in container status JSON | Limited tests, not a resilience or penetration programme. |
| Gitleaks source/history scans | Implemented | A.5.17, A.8.28; DORA 9 | Redacted JSON, counts, exit codes and gate result | Does not rotate credentials or detect every secret. |
| Semgrep and Hadolint | Implemented; findings informational | A.8.28; DORA 9 | Sanitized JSON findings and execution status | Small SAST baseline; execution errors still block. |
| Trivy vulnerability policy | Implemented; mandatory | A.8.8; DORA 8, 9 | Complete JSON, fix/severity counts and independent gate evaluation | Threshold is not complete risk treatment; no exception waiver. |
| Syft inventory and Grype analysis | Implemented; Grype findings informational | A.5.9, A.8.8; DORA 8 | Validated CycloneDX and Grype JSON tied to the image | Image inventory is a subset of enterprise assets. |
| Exception lifecycle | Implemented in Phase 4A; candidate approvals pending | Clauses 6.1.2, 6.1.3; A.5.2, A.8.8; DORA 6, 8, 9 | Versioned register, exceptions JSON, lifecycle summary and gate verification | No automatic/authenticated acceptance; two Perl candidates remain unassigned. |
| Evidence integrity and centralized gate | Implemented | A.8.15, A.5.33; DORA 6 | Per-file checksums, context-bound artifacts, explicit statuses and gate evidence | Checksums are not immutable audit records; normal retention is 30 days. |
| Exact image transfer and keyless verification | Implemented | A.5.21, A.8.32; DORA 9 | Archive checksum, image/config IDs, registry digest, Cosign verification JSON | Does not assess every supplier or enforce deployment verification. |
| Workflow least privilege and restricted publication | Implemented | A.5.15, A.8.3; DORA 9 | Versioned permissions/conditions and job outcomes | Does not configure branch protection or approval identity enforcement. |

## Planned controls and limitations

Later assessment phases plan Issue notifications, a vulnerable dependency
demonstration, Kubernetes, Kyverno, Falco, Terraform and Grafana. None is
implemented in Phase 4A. Planned work is not evidence of an operating control.

Formal risk scoring/acceptance criteria, authenticated approval workflows,
immutable external evidence retention, enterprise asset ownership and assurance
of compensating-control effectiveness remain outside this implementation.
The two real Perl records have a proposed review window, not approved acceptance
or an organisational remediation SLA.

Expiry and fix checks run when CI or the evaluator runs; there is no scheduled
reassessment or notification service. Old artifacts are snapshots, not proof of
today's fix availability or risk state. Errors are never presented as zero
vulnerabilities. Compensating controls are not claimed to eliminate the finding.

See the [exception operations guide](../security/exceptions.md) for schema,
lifecycle precedence, candidate provenance, artifacts and local commands.
