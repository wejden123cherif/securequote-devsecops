# Governance scope and operating model

SecureQuote demonstrates an insurance quotation API and its delivery controls.
The API calculates illustrative premiums; it has no database, authentication,
customer record store or production deployment. Quote request data should not
be logged. A real insurer would need a substantially larger scope, asset
inventory, privacy assessment, service dependencies and legal applicability review.

The boundary is this repository, GitHub-hosted CI, local Docker/Compose and
eligible GHCR/Sigstore delivery. External package/tool publishers and cloud
services are dependencies, not controlled organizations. The 2026-12-29 audit
predated the Kubernetes, Kyverno and local-CD additions. On 2026-12-30 the lab
VM was inspected directly: namespace policies were Ready, the CD journal
reported a healthy verified deployment, and Falco detected three harmless
SecureQuote runtime probes. The existing Prometheus/Grafana stack now receives
a separate read-only security exporter and provisioned dashboard. Historical
CI reports retain their original execution states; runtime observations are
separate, timestamped evidence. Terraform/Checkov and an external immutable
archive remain planned. This bounded technical validation is not an audit of
organizational operating effectiveness.

## Repository audit and evidence provenance

| Capability | Repository observation | Verification boundary |
| --- | --- | --- |
| API and automated tests | FastAPI source, pinned requirements, API/policy tests | Local tests exercise application and policy logic; no production service |
| Hardened image and runtime | Multi-stage digest-pinned Dockerfile, UID/GID 10001, restricted Compose, health/runtime helper | Source inspected; no new Docker build/runtime execution in this governance phase |
| Scanning and gate | Gitleaks, local Semgrep/Hadolint, Trivy, Syft, Grype and independent gate helpers/workflow | Unit fixtures validate policy decisions; no fresh vulnerability database scan here |
| Delivery and notifications | Main-only image transfer/publication, Cosign, trusted-push Issue helper | Existing implementation; no new hosted/API/registry action verified here |
| Exception handling | Two pending Grype Perl candidates and lifecycle evaluation/tests | Original historical context retained; no approval or fresh advisory assertion |
| Local evidence | Existing `reports/application`, `reports/secrets`, `reports/static`, partial `reports/container`, `reports/phase4a-inputs`, demo/reporting-validation directories | Mixed historical/local snapshots, not a complete current hosted run; aggregation must verify context and inventory |
| Governance catalogs and reporting | Added in this phase with local regression tests | New hosted reporting job has not run; see actual validation record |
| Kubernetes, admission and local CD | Namespace manifests, Ready Kyverno policies, protected polling agent and GitHub Deployments outbox | Live lab controller readiness and sanitized successful CD/admission journal observed; not a complete independent policy audit |
| Runtime sensor and dashboard | Pinned Falco modern eBPF sensor/custom rules, read-only artifact exporter and Grafana JSON | Three real namespace-attributed detections; live monitoring validation documented separately |
| IaC and external archive | No corresponding implementation | Planned / NOT_RUN |

Earlier hosted pipeline success is project-owner context, not independently
retrieved evidence for this change. The deliberately pinned demonstration
dependency remains as found. No before/after hosted remediation outcome is
inferred from dependency presence or a passing test suite.

## Objectives and distinctions

Confidentiality means keeping credentials and quotation data out of public
reports. Integrity means preserving code, policy decisions and the association
between scanned and delivered images. Availability means detecting broken API
behavior and constraining runtime resources; this project has no availability
SLA or recovery-time measurement. Authenticity means verifying the expected
workflow identity on an immutable image digest; the later CD agent also requires
Kyverno admission canaries. Current lab observations are bounded evidence, not
proof of continuous enforcement or production availability.

Technical security implements mechanisms. Governance defines who decides,
what is required and when it is reviewed. Risk management connects threats,
assets, impact and treatment. Compliance mapping identifies a defensible
relationship to selected requirements. Auditability supplies traceable evidence;
it is not proof that an organization meets every mapped requirement.

## Sources of truth and decisions

`security/controls.yml` owns policy definitions and selected ISO/DORA mappings.
`security/risk-register.yml` owns educational risk assessments. Existing
`security/exceptions.yml` owns exact finding-specific proposals. Generated tables
in policy, risk, applicability, compliance and README documents are projections:
run `python -m scripts.governance_docs` after changing a catalog, then
`python -m scripts.governance_docs --check`. There is no duplicate dashboard catalog.

Modeled roles are defined in [responsibilities.md](responsibilities.md). The
repository owner currently performs multiple roles. No independent management
body, appointed risk authority or approval has been established by this code.
Policy changes should receive human review with a rationale, affected risks,
tests, exception implications and evidence-retention impact. A proposed
organizational model uses the application owner for policy accountability and
the risk owner for acceptance decisions. This is not an invented approval.
Protect main and require reviews/status checks in repository settings separately;
the workflow cannot prove those settings are configured.

## Risk and vulnerability lifecycle

Identify assets and scenarios, estimate likelihood and impact, link existing
controls, assess residual risk, select treatment, assign an owner and schedule
review. [risk-management.md](risk-management.md) defines the project scoring.
No risk score changes scanner thresholds or authorizes a release.

Detect with source/history and image/SBOM scans; validate execution and evidence;
triage the actual finding; open a deduplicated Issue for eligible blocking
findings; remediate and retest. Trivy fixable CRITICAL findings always block.
Grype findings stay informational; scanner/report errors remain mandatory failures.
Maintain exact scanner/package/version exceptions separately: pending, active,
expired, invalid, unmatched or remediation-review-required. CI checks completeness
and evidence matches, never grants approval. A newly reported fix requires
reassessment. Pending records are not accepted risk; even active records cannot
waive Trivy. See [exception operations](../security/exceptions.md).

## Review and improvement

Proposed cadence: analyst triage on each eligible execution, risk/exception review
weekly and before expiry, policy/control/evidence-access review monthly, and
scope/management review annually or after a material incident/change. These are
human operating proposals, not scheduled CI jobs or regulatory service levels.
Maintain dated review notes and decisions; the initial review date is in each
risk record. Automated validation reports due reviews and expired records.

Plan: select risks, objectives and policies. Do: implement reviewed controls and
treatment. Check: validate tests, scans, gate, evidence completeness and exceptions.
Act: assign corrective work, reassess residual risk and review effectiveness.
This PDCA model supports a conversation about ISO Clauses 4-10: scope (4),
leadership/roles (5), risk planning (6), competence/documentation (7), operation
(8), evaluation (9), improvement (10). Exact clause interpretation requires the
licensed standard. Documents alone do not establish competence, leadership,
independent audit or organizational improvement performance. DORA Articles 5/6
provide governance/risk-framework context; there is no management-body attestation.

## Evidence and audit boundary

The existing gate remains authoritative. A downstream read-only compliance job
consumes current structured evidence after notification/release completion,
without scans, builds or writes to GitHub Issues. Its results are supporting
technical alignment, not an overall compliance percentage. Missing or historical
evidence never becomes PASS. GitHub artifacts retain ordinary evidence for 30
days and the image archive for one day. Checksums detect byte changes but are
not independent authenticity or immutability. See [retention](evidence-retention.md),
[report operation](continuous-compliance.md), [incident response](incident-response.md)
and [selected mapping and references](compliance.md).

The local CD feedback loop is separate from that CI compliance job. The agent
owns namespace-limited rollout verification and a durable GitHub Deployments
outbox; the operator owns credential permissions, installation review, unresolved
reporting errors and evidence retention. Exact run/commit/image/deployment IDs
link CI authorization to observed runtime outcomes and improve accountability.
GitHub status reporting is implemented and mock-tested; live delivery is NOT_RUN
for this change. CI success cannot stand in for rollout/health success, and an API
outage cannot rewrite a local deployment outcome. These are traceability aids,
not independent approval, operating-effectiveness assurance or certification.

## Interview discussion prompts

- Why place reporting after release? It collects later evidence without a circular
  dependency or changing the gate's authority; an unavailable release is explicit.
- What is the difference between risk and vulnerability? A CVE describes a weakness;
  a risk scenario adds assets, likelihood, business impact and accountable treatment.
- Why can an approved exception still block? Approval is governance metadata, while
  fixable-critical Trivy enforcement is a mandatory rule without a waiver path.
- What does a checksum prove? Byte/inventory consistency against a manifest, not
  independent authenticity when both could be replaced.
- Why no compliance percentage? Selected technical observations cannot quantify
  organizational conformity, management oversight or regulatory applicability.
- How would production change this? Appoint real owners/approvers, review scope,
  test recovery/response, enforce deployment policy, protect evidence externally
  and obtain independent assurance before making operational compliance claims.
