# Modeled responsibilities and separation of duties

These are proposed organizational roles, not named/appointed project staff.
The repository owner currently performs several roles; independent approval,
audit and management oversight are limitations. CI records actor metadata but
does not authenticate delegated risk authority.

Developer (DEV) maintains code and remediation. DevSecOps engineer (DSE) maintains
CI, artifact flow and delivery controls. Security analyst (SA) triages findings.
Application owner (AO) owns the service and policy accountability. Risk owner
(RO) owns assessment and explicit acceptance decisions. Infrastructure
administrator (IA) would operate clusters and infrastructure. Incident response
coordinator (IRC) coordinates response. Compliance officer (CO) maintains mapping,
reviews and retention requirements. Auditor (AUD) independently examines evidence.

R = responsible for performing, A = accountable for the decision, C = consulted,
I = informed. Each activity has one modeled accountable role. Planned activities
do not imply these people or operational capabilities exist.

| Activity | DEV | DSE | SA | AO | RO | IA | IRC | CO | AUD |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Security policy definition | C | R | C | A | C | C | C | R | I |
| Vulnerability detection | I | R | A | I | I | C | I | I | I |
| Vulnerability remediation | R | R | C | A | C | C | I | I | I |
| Risk assessment | C | C | R | C | A | C | C | R | I |
| Exception approval | C | C | C | C | A/R | I | I | C | I |
| Exception expiration review | C | C | R | I | A | I | I | C | I |
| CI/CD maintenance | C | A/R | C | I | I | C | I | I | I |
| Image publication | I | R | C | A | I | C | I | I | I |
| Kubernetes deployment (planned) | I | R | C | A | I | R | I | I | I |
| Runtime alert triage (planned) | C | C | A/R | I | I | R | C | I | I |
| Incident response | R | R | R | C | C | R | A | C | I |
| Evidence retention | I | R | C | C | C | R | C | A | I |
| Compliance monitoring | I | R | C | C | C | C | I | A/R | I |
| Security control review | C | R | R | A | C | C | C | R | C |

An engineer should propose and implement a treatment, with a separate authorized
risk owner assessing residual exposure. Reviewers/auditors should not approve
their own evidence as independent assurance. In this individual project, record
that separation is modeled rather than inventing a second approver. The matrix
supports discussion of ISO 5.3, A.5.2/A.5.3 (licensed-reference verification
required) and DORA Article 5; it does not establish a financial entity's
management-body responsibility or independent control functions.
