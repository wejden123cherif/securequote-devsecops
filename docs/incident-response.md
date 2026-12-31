# Incident response and tabletop runbooks

This is a proposed educational procedure, not a tested incident-response service.
No on-call team, production system, customer impact measurement or regulatory
reporting interface is implemented. A vulnerability finding identifies exposure;
a policy violation fails a requirement; an alert indicates suspicious activity;
a confirmed incident requires investigation establishing actual adverse impact.
Scanner infrastructure errors are operational failures, not invented incidents.

## Process and escalation

Prepare contact/access lists, known-good digest/signature records, response tools
and protected evidence storage before operating production. On detection, the
security analyst records source, UTC time, affected commit/image, confidence and
potential service/data impact in a restricted case record. Use public Issues
only for the existing sanitized finding metadata, never secrets/customer data.
Triage as informational, urgent vulnerability, suspected incident or confirmed
incident. Prioritize impact and active exploitation rather than scanner severity
alone. The incident response coordinator owns escalation, the application owner
owns service decisions, the risk owner assesses residual exposure, and compliance
assesses legal reporting with authorized specialists. These responsibilities
are modeled, not appointed.

Investigate with preserved reports and access logs. Contain narrowly with human
authorization, eradicate the cause, recover from a known-good verified image
where deployment exists, and validate health/integrity before resuming. Preserve
original evidence, record hashes and access/transfer history, and work on copies.
After recovery, record timeline, cause, impact, decisions, corrective owners and
due dates. Retest corrective actions and update risks/policies. No destructive
response or external notification is triggered automatically by this document.

## Practical runbooks

| Trigger | Triage / investigation | Containment and correction | Recovery / evidence |
| --- | --- | --- | --- |
| Secret in Git history | Treat as potentially compromised; determine credential owner, issuance and exposure. Never paste value into an Issue. | Owner revokes/rotates first; investigate use. Remove current exposure and coordinate history cleanup carefully; deleting a file alone does not erase history. | Rescan available history/source, confirm revocation, record redacted findings and decision references. Do not auto-close as fixed based only on deletion. |
| Fixable critical Trivy finding | Confirm scanner execution, image binding, installed/fixed scope and current advisory applicability. Distinguish finding from scan error. | Gate blocks release. Upgrade compatible dependency/base package; no exception waiver. Do not deploy the vulnerable demo image. | Rebuild/rescan through normal pipeline; verify specific finding remediation, passing mandatory gate and eligible digest signature; retain before/after run references. |
| Failed signature verification | Compare immutable digest, expected workflow identity and OIDC issuer; investigate evidence/registry changes. | Withhold downstream use and new deployment; do not disable verification. A pushed image may already exist when signing/verification fails, so inspect recorded progress. | Use previously verified known-good digest only after authorized review; rerun exact verification. Preserve Cosign and publication records without tokens. |
| Kubernetes admission violation (planned) | No controller currently exists. Future triage should record policy/rule, resource identity and admission result. | Reject unauthorized configuration; fix manifest/image provenance rather than removing policy. | Re-evaluate admission before rollout and retain actual controller evidence; CI results cannot substitute for admission results. |
| Falco suspicious shell alert | Lab sensor and three harmless detection tests validated. Correlate namespace/pod, executable, UID and timestamp with authorized maintenance; an alert alone is not compromise. | Authorized IA/IRC decides whether isolation is warranted; no automatic containment, and avoid destroying evidence. | Replace from verified known-good image if needed, rotate affected credentials, investigate persistence; retain sanitized alert/case records. Response exercises remain unverified. |
| Unexpected runtime activity | Review health/availability/logs and exposure; current Compose health checks do not detect all intrusions. | Authorized owner isolates the workload/network and investigates; do not assume a passing health probe proves safety. | Correct cause and verify behavior, image and configuration. Runtime exercise/forensic collection is not implemented. |
| Missing or modified evidence | Verify file inventory/hash and run/attempt/commit context. A missing artifact is not a clean scan. | Block release through existing gate if required evidence is unavailable. Preserve suspect originals; restrict access and investigate changes. | Reproduce controls in a new complete run; retain both runs. A regenerated checksum cannot prove original authenticity. External recovery archive is absent. |

## Regulatory and assurance boundary

Not every CVE, policy violation or alert is a major ICT-related incident.
DORA Articles 17-19 require an applicable entity to assess incident classification
and reporting duties; this project supplies no major-incident classification
engine, reporting thresholds/timers or authority submission. Do not treat GitHub
Issue creation as regulatory reporting. Obtain current applicable rules and legal
review for real operations. This plan supports discussion of detection/response
(DORA 10/11) and ISO A.5.24-A.5.28, with exact ISO verification still required.
No DORA incident reporting, backup restoration exercise or response effectiveness
has been verified. See [compliance references](compliance.md).
