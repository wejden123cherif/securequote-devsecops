# Educational risk assessment

This project uses likelihood × impact, each 1-5, as a repeatable discussion aid.
ISO 27001 and DORA do not mandate this project-specific formula. Scores are
educational estimates, not measured probabilities, actuarial estimates or real
management risk acceptance. CVSS/scanner severity is not business risk.

| Score | Likelihood example | Impact example |
| --- | --- | --- |
| 1 | Rare under the modeled scenario | Negligible local interruption |
| 2 | Unlikely; several prerequisites | Limited rework or short interruption |
| 3 | Plausible under normal mistakes/attacks | Significant service or integrity impact |
| 4 | Likely under exposed conditions | Major service disruption or disclosure |
| 5 | Frequent or expected without intervention | Severe compromise of service or trust |

Categories: 1-4 low, 5-9 moderate, 10-16 high, 17-25 critical. Proposed acceptance
criteria: low needs a recorded owner review; moderate needs explicit risk-owner
decision with review date; high/critical needs treatment and application-owner
escalation before any acceptance proposal. No category is automatically accepted.
Mandatory secret/Trivy/SBOM/execution rules still apply at every score.

An **asset** supports a business function. A **threat** is a possible cause of harm;
a **vulnerability** is a weakness it could exploit. Likelihood estimates scenario
plausibility; impact estimates business harm. Inherent risk is modeled before
the listed controls; residual risk is modeled after existing controls. A planned
control cannot reduce current residual risk. Controls and their effectiveness
must be reviewed; a passing scan cannot prove the modeled reduction.

Treatment can mitigate (reduce exposure), avoid (stop the risky activity),
transfer/share (contractual or insurance allocation, not elimination of
responsibility), or accept (explicit authorized decision about remaining risk).
Ownership means accountability for assessment, treatment and review. Acceptance
requires an identified authority and documented justification; no acceptance
is recorded by this implementation. The risk register's proposed/in-progress
states do not imply an organizational decision.

The register contains 16 scenarios with assets, threats, impacts, inherent and
residual axes/scores, justification, controls, treatment, role, state, review,
policies, exceptions, evidence and mappings. Two existing Perl exception
candidates are linked without changing their pending approval or advisory data.
The installed demonstration dependency is not remediated by governance work.
See [risk-register.yml](../security/risk-register.yml) for full records.

<!-- governance-catalog:start -->

| Risk | Asset / scenario | Inherent | Residual (modeled) | Owner | Treatment / state | Review |
| --- | --- | --- | --- | --- | --- | --- |
| RISK-001 | Source and Git history: A developer commits a real credential; an observer uses it | 20 | 10 | devsecops-engineer | mitigate / in-progress | 2027-01-11 |
| RISK-002 | Python application dependencies: Known vulnerable code is installed in the application image | 16 | 12 | application-owner | mitigate / in-progress | 2027-01-11 |
| RISK-003 | Container operating system: A vulnerable image package is reachable by an attacker | 16 | 12 | infrastructure-administrator | mitigate / in-progress | 2027-01-11 |
| RISK-004 | Release process: A fixable critical finding is released without remediation | 20 | 10 | risk-owner | avoid / in-progress | 2027-01-11 |
| RISK-005 | Registry image: An attacker substitutes an image or its tag | 15 | 10 | application-owner | mitigate / in-progress | 2027-01-11 |
| RISK-006 | Build and supply chain: Dependency, action or tool publisher is compromised | 20 | 15 | devsecops-engineer | mitigate / in-progress | 2027-01-11 |
| RISK-007 | CI tokens and workflow: A modified workflow abuses unnecessary write authority | 16 | 8 | devsecops-engineer | mitigate / in-progress | 2027-01-11 |
| RISK-008 | GitHub-hosted runner: A malicious build step controls the runner and evidence | 15 | 15 | devsecops-engineer | mitigate / in-progress | 2027-01-11 |
| RISK-009 | Container isolation: Application compromise exploits container/host weaknesses | 15 | 10 | infrastructure-administrator | mitigate / in-progress | 2027-01-11 |
| RISK-010 | Future Kubernetes cluster: A user deploys an unsigned or privileged workload | 15 | 15 | infrastructure-administrator | avoid / proposed | 2027-01-11 |
| RISK-011 | Future runtime workloads: An intruder opens a shell or changes workload behavior | 15 | 15 | security-analyst | mitigate / proposed | 2027-01-11 |
| RISK-012 | Future infrastructure configuration: Misconfiguration exposes services or grants excessive privileges | 15 | 15 | infrastructure-administrator | avoid / proposed | 2027-01-11 |
| RISK-013 | Security and audit evidence: Artifact retention expires or reports/checksums are replaced | 16 | 12 | compliance-officer | mitigate / in-progress | 2027-01-11 |
| RISK-014 | Quotation availability: Resource exhaustion, dependency failure or deployment failure interrupts API | 12 | 12 | application-owner | mitigate / in-progress | 2027-01-11 |
| RISK-015 | Third-party dependencies: An upstream release contains malicious logic not described by CVEs | 15 | 15 | devsecops-engineer | mitigate / in-progress | 2027-01-11 |
| RISK-016 | Exception register: A stale proposal is treated as authorized acceptance | 16 | 8 | risk-owner | mitigate / in-progress | 2027-01-11 |

<!-- governance-catalog:end -->

Reassess after a new fix, expired exception, material image/dependency change,
incident, control failure or changed business scope. Review due dates are checked
when validation runs; no scheduled reassessment exists. This supports selected
ISO 6.1.2/6.1.3 and operational reassessment/treatment (8.2/8.3), and DORA 6/8;
exact ISO identifiers require licensed-edition review. See [references](compliance.md).
