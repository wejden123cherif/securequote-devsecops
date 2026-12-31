# Selected ISO 27001 / DORA technical alignment

This is an educational proof of concept, not an ISO-certified organization or
a fully DORA-compliant financial entity. The catalog links technical mechanisms,
modeled risks and evidence to selected requirements; it is not an assurance
opinion, legal applicability assessment or complete ISMS. No management approval
or accepted residual risk is invented. See [governance](governance.md),
[policies](security-policy.md), [risk methodology](risk-management.md),
[responsibilities](responsibilities.md) and the [scoped applicability extract](statement-of-applicability.md).

## Authoritative references and verification boundary

Checked on 2026-12-29: [ISO 27001 edition and overview](https://www.iso.org/standard/27001)
and [ISO 27005 risk-management guidance overview](https://www.iso.org/standard/80585.html).
The second link is **27005**, not the 27001 control catalog. Public ISO pages
confirm editions and general purpose but do not expose all normative clauses or
Annex A text. Exact ISO identifiers/objective correspondence in this catalog is
therefore **provisional: manual verification against the licensed 2022 edition
is required**. No protected ISO text is reproduced. Public OBP access was not
readable with the available browser tool.

The [official DORA regulation](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX:32022R2554)
was accessible as a PDF. Relevant verified locations include Articles 5/6,
8(1)/8(6), 9(1), 10/11, 13, 17-19, 24 and 25(1). Article-only references below
are deliberately broad where a more precise paragraph was not established.
For a real entity, assess current consolidated law, applicable technical
standards, proportionality and organizational scope separately.

## How governance records support the selected objectives

Risk scenarios, justified likelihood/impact estimates and owners support ISO
6.1.2 assessment; proposed treatment, controls and explicit human decisions
support 6.1.3. Periodic reassessment/treatment is modeled for 8.2/8.3, not proven
operational. Ownership/role separation addresses 5.3, A.5.2/A.5.3. Vulnerability
detection, remediation and fix reassessment support A.8.8. Documented evidence
and review address 7.5/9.1 and selected records/logging objectives. These are
project interpretations pending exact ISO-reference review.

Exception ownership assigns follow-up; justification records the reason for a
proposal; approval metadata records a human decision without authenticating
authority; expiry prevents indefinite active classification; remediation plans
and newly available fixes drive reassessment. Automated hashes/context/matches
connect the proposal to evidence. The two Perl candidates remain unassigned and
pending. No current fix availability is inferred from historical advisory text.
The general risk register and finding-specific exception register serve different
purposes and are linked by IDs.

**Exceptions cannot override mandatory Trivy blocking rules. Grype vulnerability
findings remain informational.** Scanner execution/report errors and mandatory
SBOM failures still block. Issue automation supports accountable remediation
tracking, not risk approval or regulatory incident reporting. It omits secret
values and closes only specifically verified remediations. DORA relationships
are supporting technical evidence for governance/risk, identification,
prevention, testing and follow-up; no enterprise control effectiveness is claimed.

## Catalog-derived correspondence matrix

Source: `security/controls.yml`; regenerate with `python -m scripts.governance_docs`.
Implementation status describes repository mechanisms, separately from observed
execution. The static matrix records no new hosted verification; per-run
`compliance-report.json` supplies actual selected evidence and explicit states.
Local tests are recorded separately in [local validation](../security/local-validation.md).

<!-- governance-catalog:start -->

| ID / objective | Risks / policies | Mechanism | ISO (provisional exact references) | DORA | Correspondence | Enforcement | Role | Evidence | Verification | Implementation | Latest observed | Gaps |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CTL-001: Reject source/history secret detections | RISK-001, SEC-001 | Gitleaks redacted source and Git-history scans | A.8.28 | Article 9&#40;1&#41; | Reject source/history secret detections; supporting technical evidence only | blocking | devsecops-engineer | reports/secrets/status.json; reports/secrets/gitleaks-git.json; reports/secrets/gitleaks-dir.json; reports/secrets/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Gitleaks findings block. Execution or report errors block; never expose secret values. |
| CTL-002: Prevent delivery with known fixable critical findings | RISK-002, RISK-003, RISK-004, SEC-002 | Trivy JSON re-evaluated by centralized gate | A.8.8 | Article 9&#40;1&#41;, Article 25&#40;1&#41; | Prevent delivery with known fixable critical findings; supporting technical evidence only | blocking | security-analyst | reports/container/status.json; reports/container/build.json; reports/container/trivy.json; reports/container/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Every CRITICAL Trivy finding with a reported fix blocks, regardless of exception state. |
| CTL-003: Retain unfixed vulnerabilities for human assessment | RISK-003, RISK-004, SEC-003 | Complete Trivy report and fixable/unfixed critical counts | A.8.8, 6.1.2, 6.1.3 | Article 6, Article 8 | Retain unfixed vulnerabilities for human assessment; supporting technical evidence only | informational | risk-owner | reports/container/status.json; reports/container/build.json; reports/container/trivy.json; reports/container/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Unfixed findings remain visible; this control shares Trivy evidence and does not count unique vulnerabilities twice. |
| CTL-004: Maintain an image-linked component inventory | RISK-006, RISK-015, SEC-004 | Syft CycloneDX with offline schema and inventory validation | A.5.9 | Article 8&#40;1&#41;, Article 8&#40;6&#41; | Maintain an image-linked component inventory; supporting technical evidence only | blocking | devsecops-engineer | reports/container/status.json; reports/container/build.json; reports/container/sbom.cdx.json; reports/container/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Missing, malformed or image-mismatched SBOM blocks the gate. |
| CTL-005: Provide independent SBOM vulnerability visibility | RISK-003, RISK-015, SEC-005 | Grype analyzes the existing CycloneDX inventory | A.8.8 | Article 8, Article 25&#40;1&#41; | Provide independent SBOM vulnerability visibility; supporting technical evidence only | informational | security-analyst | reports/container/status.json; reports/container/build.json; reports/container/grype.json; reports/container/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Findings remain INFORMATIONAL; scanner execution/report errors remain mandatory failures. |
| CTL-006: Identify coding and Dockerfile problems | RISK-002, RISK-009, SEC-006 | Semgrep local rules and Hadolint | A.8.28, A.8.29 | Article 25&#40;1&#41; | Identify coding and Dockerfile problems; supporting technical evidence only | mixed | developer | reports/static/status.json; reports/static/semgrep.json; reports/static/hadolint.json; reports/static/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Findings are informational. Execution/report errors block. Small local ruleset is not a comprehensive audit. |
| CTL-007: Reduce privileges and resource exposure | RISK-009, RISK-014, SEC-007 | Compose read-only root, cap&#95;drop ALL, no-new-privileges, UID 10001; runtime validation | A.8.9, A.8.2 | Article 9&#40;1&#41; | Reduce privileges and resource exposure; supporting technical evidence only | blocking | devsecops-engineer | reports/container/status.json; reports/container/build.json; reports/container/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Runtime validation must confirm expected UID and actual health binding; hardening does not prevent every escape. |
| CTL-008: Constrain token authority and credential persistence | RISK-007, RISK-008, SEC-008 | Job permissions and persist-credentials false in versioned workflow | A.8.2, A.5.3 | Article 9 | Constrain token authority and credential persistence; supporting technical evidence only | procedural | devsecops-engineer | .github/workflows/devsecops.yml; repository settings review remains external | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | partial | NOT&#95;RUN: no current hosted execution verified in this change | Only notifications receive issues:write; only eligible release receives packages:write and id-token:write. Branch protection is external. |
| CTL-009: Publish only the approved scanned image | RISK-005, RISK-006, SEC-009 | Trusted main push condition, gate dependency and exact archive/image transfer | A.8.32, A.5.21 | Article 9 | Publish only the approved scanned image; supporting technical evidence only | blocking | devsecops-engineer | reports/release/status.json; reports/release/publication.json; reports/release/cosign-verification.json; reports/release/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Release is main-only, exact repository, successful gate and PASS output. Branches and PRs cannot publish. |
| CTL-010: Bind an immutable image digest to expected workflow identity | RISK-005, RISK-006, SEC-010 | Cosign OIDC keyless signing and identity/issuer verification | A.8.24, A.8.32 | Article 9 | Bind an immutable image digest to expected workflow identity; supporting technical evidence only | blocking | devsecops-engineer | reports/release/status.json; reports/release/publication.json; reports/release/cosign-verification.json; reports/release/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | CI records digest and verification JSON. Local CD and Kyverno independently verify the approved workflow identity; historical CI evidence is not a live admission audit. |
| CTL-011: Keep risk proposals specific, owned and time-bounded | RISK-016, SEC-011 | Exact scanner/package/version register matching, approval completeness, expiry and fix reassessment | 6.1.2, 6.1.3, A.5.2, A.8.8 | Article 6, Article 8 | Keep risk proposals specific, owned and time-bounded; supporting technical evidence only | mixed | risk-owner | reports/container/status.json; reports/container/exceptions.json; reports/container/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | CI never approves risk. Exceptions cannot override mandatory Trivy policy. Pending and expired records remain visible. |
| CTL-012: Create accountable remediation work items | RISK-002, RISK-004, RISK-016, SEC-012 | Trusted push Issue automation, deduplication and exact-fix closure | A.8.8, A.5.2 | Article 6, Article 9 | Create accountable remediation work items; supporting technical evidence only | mixed | security-analyst | reports/notifications/status.json; reports/notifications/notifications.json; reports/notifications/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | No raw secret values or scanner diagnostics. API success never changes gate results. Human ownership and deadlines remain required. |
| CTL-013: Reject unauthorized or nonconforming deployments | RISK-010, SEC-013 | Kyverno namespace policies, signed digest validation and CD admission canaries | A.8.9, A.8.32 | Article 9 | Reject unauthorized or nonconforming deployments; supporting technical evidence only | blocking | infrastructure-administrator | k8s/kyverno/policies/; reports/kyverno-validation/validation.json; reports/runtime-observability/runtime.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Live controller readiness and successful CD canaries observed on the lab VM; not a complete independent admission audit or production operating-effectiveness assessment. |
| CTL-014: Detect suspicious runtime activity | RISK-011, SEC-014 | Falco modern eBPF sensor, reviewed SecureQuote rules and native metrics | A.8.16 | Article 10 | Detect suspicious runtime activity; supporting technical evidence only | informational | security-analyst | k8s/falco/versions.json; k8s/falco/rules/securequote.yaml; reports/falco-live/; reports/runtime-observability/runtime.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Three harmless namespace-attributed detections validated on the lab VM; node-wide elevated observation, bounded custom rules and possible event drops. Human triage and incident response remain procedural; no automatic containment. |
| CTL-015: Prevent insecure infrastructure configuration | RISK-012, SEC-015 | Planned Terraform review and Checkov evidence | A.8.9 | Article 9 | Prevent insecure infrastructure configuration; supporting technical evidence only | planned | infrastructure-administrator | Versioned configuration and human review record &#40;execution evidence unavailable&#41; | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | planned | NOT&#95;RUN: no current hosted execution verified in this change | No Terraform/Checkov implementation found. No cloud resources created. |
| CTL-016: Preserve interpretable execution evidence | RISK-013, SEC-016 | Per-job SHA256 inventories, run/commit/image binding and always-uploaded artifacts | 7.5, A.5.33, A.5.28 | Article 6 | Preserve interpretable execution evidence; supporting technical evidence only | mixed | compliance-officer | reports/gate/status.json; reports/gate/presentation.json; reports/gate/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | partial | NOT&#95;RUN: no current hosted execution verified in this change | GitHub retention is 30 days, image archive 1 day. No external archive, authenticated timestamps or immutable record store. |
| CTL-017: Relate observed controls to risks and selected references | RISK-013, RISK-016, SEC-017 | Catalog validation, post-gate reports and read-only artifact exporter to Grafana | 9.1, A.8.16 | Article 6, Article 13 | Relate observed controls to risks and selected references; supporting technical evidence only | procedural | compliance-officer | reports/compliance/compliance-report.json; reports/governance/validation.json; reports/monitoring-live/validation.json; monitoring/grafana/securequote-dashboard.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | partial | NOT&#95;RUN: no current hosted execution verified in this change | Bounded retained build snapshots and short existing Prometheus retention; missing artifacts are unavailable, runtime evidence expires, and no immutable archive or organizational reassessment/approval process is established by the dashboard. |
| CTL-018: Coordinate containment, recovery and learning | RISK-001, RISK-005, RISK-011, RISK-013, RISK-014, SEC-018 | Documented tabletop runbooks and modeled escalation | A.5.24, A.5.25, A.5.26, A.5.27, A.5.28 | Article 10, Article 11, Article 17, Article 18, Article 19 | Coordinate containment, recovery and learning; supporting technical evidence only | procedural | incident-response-coordinator | docs/incident-response.md; response exercise/case records absent | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | documented | NOT&#95;RUN: no current hosted execution verified in this change | No operational response team, response exercise or regulatory reporting integration is verified. |
| CTL-019: Check validation and deterministic API behavior | RISK-002, RISK-014, SEC-006 | Pytest API/policy tests and pip check with JUnit | A.8.29, A.8.25 | Article 25&#40;1&#41; | Check validation and deterministic API behavior; supporting technical evidence only | blocking | developer | reports/application/status.json; reports/application/junit.xml; reports/application/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Tests are bounded; no availability SLA, resilience or penetration test program. |
| CTL-020: Reject incomplete mandatory evidence or blocking findings | RISK-004, RISK-006, RISK-013, SEC-002 | Independent checksum/context/report revalidation of actual producer results | A.8.29, A.8.32 | Article 9 | Reject incomplete mandatory evidence or blocking findings; supporting technical evidence only | blocking | devsecops-engineer | reports/gate/status.json; reports/gate/presentation.json; reports/gate/checksums.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | implemented | NOT&#95;RUN: no current hosted execution verified in this change | Policy remains authoritative. Compliance reporting has no release-authorizing output. |
| CTL-021: Retain evidence beyond runner/artifact lifetimes | RISK-013, SEC-016 | Planned authenticated S3-compatible archive and verified retrieval | A.5.33, A.5.28 | Article 6 | Retain evidence beyond runner/artifact lifetimes; supporting technical evidence only | planned | compliance-officer | Versioned configuration and human review record &#40;execution evidence unavailable&#41; | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | planned | NOT&#95;RUN: no current hosted execution verified in this change | No endpoint, credential model, archive implementation or retention configuration exists locally. |
| CTL-022: Connect assets, risks, treatment and human responsibility | RISK-007, RISK-016, SEC-011 | Versioned policy catalog, risk register and validation | 5.3, 6.1.2, 6.1.3, 8.2, 8.3 | Article 5, Article 6, Article 8 | Connect assets, risks, treatment and human responsibility; supporting technical evidence only | procedural | risk-owner | security/risk-register.yml; docs/responsibilities.md; reports/governance/validation.json | Revalidate structured producer reports, exact context and SHA256 inventory where available; otherwise human review | documented | NOT&#95;RUN: no current hosted execution verified in this change | Educational modeled roles and scores; no appointed management body, authenticated approval or accepted residual risk. |

<!-- governance-catalog:end -->

## Evidence and remaining gaps

The [reporting architecture](continuous-compliance.md) revalidates current
checksummed producer reports without rebuilding or duplicating scans. Missing,
malformed, skipped and historical evidence are distinct; none is proof of a
clean scan. Reporting cannot change the gate decision or publication permissions.
There is no overall compliance percentage. [Incident procedures](incident-response.md)
are tabletop documentation; confirmed-incident classification and authority
reporting require authorized human review. DORA 12 backup/restoration is a gap,
not inferred from CI cleanup or stored image artifacts.

The catalog now includes the installed Falco sensor and security dashboard.
Three harmless runtime detections were verified on the actual lab VM; Kyverno
readiness and the CD agent's successful admission/rollout/health evidence were
observed. Historical CI execution states remain unchanged, and runtime
observations are separately timestamped. Terraform/Checkov and external
S3-compatible archiving remain planned. [Retention](evidence-retention.md)
documents 30-day report artifacts/one-day image archives and the bounded
dashboard history; SHA256 alone is not authenticity or immutable storage.
No external archive, independent audit, organizational management review or
authenticated risk approval was established by these technical changes.

The installed demo dependency is unchanged. A controlled failure/remediation
claim requires real before/after scan and run references; passing unit tests do
not establish the demonstration outcome or current vulnerability database state.

## Local CD reporting: additional technical alignment

This supplementary mapping does not change the generated control catalog or
claim independent live verification. Exact ISO mappings remain provisional as
explained above; the existing DORA scope/interpretation limits still apply.

| Mechanism | Selected objective supported | Evidence and limitation |
| --- | --- | --- |
| Approved CI run/commit/digest bound to a GitHub Deployment | ISO A.8.32 change management; DORA Article 9 protection/prevention | Run-bound release artifact, Cosign result, deployment payload and local JSON; metadata is not human change approval |
| Rollout, runtime digest and application health required before success | ISO A.8.32 and 9.1 evaluation; DORA Articles 6 and 9 risk management/control | Timestamped runtime/health outcomes and success status; unit tests are mocked, not live availability assurance |
| Protected deployment identity and existing credential with Deployments write only added | ISO A.5.2 responsibilities and A.5.15 access control; DORA Article 9 | Namespace Role/RoleBinding, service sandbox, reviewed token permission; GitHub permission installation still requires operator verification |
| Durable outbox, correlation key, sanitized statuses and separate reporting failures | ISO 7.5 records and A.8.15 logging; DORA Articles 6 and 8 traceability/identification | Protected state, exact deployment ID, CI URL, status timestamps and reporting outcome; local files/GitHub records are mutable, not immutable audit archives |

Ownership remains with the operator for failed releases, rate limits, credential
rotation, ambiguous reporting writes and retention. Reports aid risk assessment
and treatment follow-up (ISO 6.1.2/6.1.3), but do not accept risk or approve
exceptions. Trivy fixable CRITICAL findings remain mandatory blockers; Grype
remains informational and exceptions cannot override the Trivy policy. A GitHub
reporting error neither waives a gate nor triggers a healthy-workload rollback.
Live CD journal evidence now records healthy deployment and delivered GitHub
feedback. This is bounded lab evidence; no certification or full DORA compliance
is claimed.

## Runtime observation and dashboard traceability

| Mechanism | Selected objective supported | Evidence / limitation |
| --- | --- | --- |
| Namespace-attributed Falco alerts and native counters | ISO A.8.16 monitoring; DORA Article 10 detection | Sanitized timestamped live-test alerts and checksums, pinned rules/sensor; no claim of complete detection or an operational incident response team |
| Real build-by-build Trivy/Grype counts and fix/exception visibility | ISO A.8.8 vulnerability management, 6.1.2 assessment and 6.1.3 treatment; DORA Articles 6 and 8 | Exact run/attempt/commit and artifact inventories, separate scanner/policy states; counts support human prioritization, not automatic risk acceptance |
| Control/catalog/evidence correspondence in Grafana | ISO 9.1 evaluation and 7.5 documented information; DORA Articles 6 and 13 | Existing catalog IDs and selected references linked to actual CI evidence; old missing/NOT_RUN states are not promoted to PASS |
| Separate read-only collector and private dashboard access | ISO A.5.2 responsibilities and A.8.2 privilege control; DORA Article 9 | No Kubernetes RBAC/service-account token, separate GitHub credential, private port-forward; administrators still require governance and credential rotation |

The security analyst triages detections and vulnerability findings; the
infrastructure administrator maintains the sensor; the compliance officer
reviews completeness/freshness and limitations. These remain modeled roles,
not independently appointed organizational authorities. Six-hour Prometheus
retention, bounded PVC history, possible event drops and expiring runtime
observations limit assurance. No compliance percentage, ISO certification or
full DORA compliance is implied. Exact ISO references retain the licensed-edition
verification requirement above. Exceptions cannot override mandatory Trivy
blocking rules; Grype findings remain informational.
