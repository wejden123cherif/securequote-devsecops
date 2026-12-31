# SecureQuote — DevSecOps & Continuous Compliance

[![CI](https://github.com/wejden123cherif/securequote-devsecops/actions/workflows/devsecops.yml/badge.svg?branch=main)](https://github.com/wejden123cherif/securequote-devsecops/actions/workflows/devsecops.yml)

An individual internship assessment around an online vehicle insurance service,
starting from a delivery process without automated security checks. My objective
was to connect code validation, container security, signed delivery, deployment
and audit evidence in one explainable lifecycle.

The application is a small Python 3.12 / FastAPI API, version **0.1.0**.
**Its pricing is illustrative: it is not a real insurance offer or underwriting
system.** It has no database, authentication or separate frontend. Selected
ISO/IEC 27001:2022 and DORA references provide technical context; this project
does not establish ISO certification or full regulatory compliance.

**Start here:** [requirement status](#requirement-status) ·
[architecture](#architecture) · [quick start](#quick-start) ·
[security rules](#blocking-rules-and-rationale) ·
[compliance mapping](#iso-27001-and-dora-correspondence) ·
[my learning](#my-learning) · [demonstration video](#demonstration-video).

## Requirement status

Live validation refers to preserved **30 December 2026** evidence. The final local
review on **31 December 2026** recorded **550 passing tests**; the latest inspected
main-branch CI evidence is
[run 52825373247](https://github.com/wejden123cherif/securequote-devsecops/actions/runs/52825373247).
That hosted run predates the latest local monitoring additions. See the
[validation record](security/local-validation.md) for boundaries and gaps.

### Mandatory foundation

| Requirement | Implemented solution | Validation status |
| --- | --- | --- |
| Web application and `/health` | FastAPI `/`, `/health`, `/quote`; Swagger/OpenAPI | API tests and live health checks passed |
| Hardened Dockerfile and lightweight pinned base | Multi-stage Python 3.12.16 slim-trixie, tag **and digest** pinned | Build/runtime evidence recorded |
| Non-root execution | UID/GID 10001, root-owned code; restricted Compose/Kubernetes runtime | UID and runtime checks passed |
| No embedded secrets | Build-context allowlist, explicit copies, separate runtime credentials | Source/history and pre-export secret checks; no safety guarantee from one scan |
| Single-command startup | `docker compose up --build --detach --wait` | Compose build/health validation recorded |
| CI on every push and pull request | Eight GitHub-hosted Ubuntu jobs; manual dispatch also available | Workflow inspected; hosted evidence retrieved |
| Gitleaks | Source snapshot and available Git history, redacted reports | Controls passed in inspected run; fake-secret blocking tested locally |
| Trivy | Scan the exact built image and evaluate reported fixability | Control passed in inspected run; threshold/error tests present |
| Syft SBOM | Image-linked CycloneDX JSON and schema validation | SBOM control passed; artifact retained |
| Grype | Analyze that SBOM; preserve informational findings | Report retained; findings do not independently block |
| Automatic security gates | Independent revalidation of jobs, context, checksums and reports | Gate passed in inspected run; negative policy tests present |
| Audit artifacts and readable summaries | JSON, JUnit, SHA256 inventories and GitHub job summaries, including failures | Real successful and failed build evidence retrieved |
| ISO 27001 / DORA correspondence | Versioned control catalog and the table below | Catalog/docs validation passed; mappings are scoped/provisional |
| Least privilege | `contents: read` baseline, no persisted checkout credentials; job-specific write permissions | Workflow/configuration and regression checks; repository protections remain external |

### Optional extensions

| Requirement | Implemented solution | Validation status |
| --- | --- | --- |
| Grafana | Existing Prometheus/Grafana plus read-only artifact exporter | Live: 30 panels, 24/24 queries with data, nine retained builds; six dashboard screenshots included below |
| GitHub Issue notifications | Trusted-push, sanitized, deduplicated findings and exact remediation matching | Implemented and unit-tested; live Issue delivery not independently verified |
| Exception management | Owned, approved, expiring records and fix reassessment | Implemented/tested; existing candidates remain pending, with no automatic approval |
| External evidence archival | Planned S3-compatible retention design | **Not implemented**; local reports/PVC are not external archival |
| GHCR and Cosign | Main-only publication, OIDC keyless signing and identity/issuer verification | Release evidence passed; approved image deployed |
| Semgrep and Hadolint | Reviewed local SAST rules and Dockerfile linting | Controls passed in inspected run; intentionally limited analysis scope |
| Kubernetes | Two restricted replicas, ClusterIP, probes and namespace-scoped CD | Live deployment/health passed on single-node Minikube |
| Kyverno | Five namespace-scoped admission policies, including signatures | CD canaries passed; retrieved server-side dry-run report records **11/11 admission checks passing** |
| Falco | Modern eBPF and three reviewed SecureQuote detection rules | Live: all three harmless probes detected with namespace/pod attribution |
| Terraform security scanning | Planned infrastructure/security assessment | **Not implemented**; no Terraform/Checkov result claimed |

## Architecture

```mermaid
flowchart TB
  Dev["Developer"] --> GitHub["Public GitHub repository"]
  GitHub --> Trigger["Push / pull request / manual dispatch"]

  subgraph CI["GitHub Actions CI — independent producers, then evidence gate"]
    Trigger --> Tests["Application and policy tests"]
    Trigger --> Secrets["Gitleaks: source and Git history"]
    Trigger --> Static["Semgrep and Hadolint"]
    Trigger --> Build["Docker build once + runtime checks"]
    Build --> Trivy["Trivy image scan"]
    Trivy --> Syft["Syft CycloneDX SBOM"]
    Syft --> Grype["Grype SBOM scan + exception assessment"]
    Tests --> Gate["Central security gate"]
    Secrets --> Gate
    Static --> Gate
    Grype --> Gate
    Grype --> Archive["Exact image archive: eligible main push only"]
    Gate -->|"main push + PASS"| Release["GHCR publication + Cosign sign/verify"]
    Archive -.->|"load without rebuilding"| Release
    Gate -->|"trusted push"| Notify["Issue notification / exact remediation check"]
    Tests --> Governance["Governance report: waits for all seven preceding jobs"]
    Secrets --> Governance
    Static --> Governance
    Grype --> Governance
    Gate --> Governance
    Release --> Governance
    Notify --> Governance
    Governance --> Audit["Audit artifacts + readable summaries"]
    Gate -.->|"producer evidence also preserved on failure"| Audit
  end

  subgraph CD["Local pull-based CD — Ubuntu VM"]
    Timer["Systemd timer: check every 60 seconds"] --> Agent["Non-root Python agent"]
    Agent --> Verify["Verify main CI jobs, exact release evidence and Cosign identity"]
    Verify --> Admission["Dedicated Kubernetes RBAC + Kyverno admission"]
    Admission --> Rollout["Rolling deployment, digest/replica/health verification"]
    Rollout --> Feedback["GitHub Deployment status reporting"]
  end
  Release -.->|"release verification artifact + approved digest"| Verify

  subgraph Monitoring["Runtime security and monitoring"]
    Falco["Falco runtime detections"] --> Prometheus["Existing Prometheus"]
    Exporter["Separate read-only evidence exporter"] --> Prometheus
    Prometheus --> Grafana["Grafana security/compliance dashboard"]
  end
  Rollout -.->|"actual container activity"| Falco
  Audit -.->|"validated real CI reports"| Exporter
  Feedback -.->|"deployment outcomes"| Exporter
```

In the [workflow](.github/workflows/devsecops.yml), four producer jobs run
independently; `container-security` builds and scans
sequentially. The gate waits for all four, then eligible release/notification
jobs follow. Governance waits for all seven preceding jobs, including ordinary
failures/skips, and cannot authorize release. Image export requires passing
container checks; publication also requires the central gate.

Pull-based CD keeps public workflow jobs off a runner with private-cluster
access. The VM validates release evidence and deploys an immutable digest;
it never downloads and executes arbitrary repository scripts. The VM, installed
agent and credentials still need protection. CI success, deployment success and
GitHub status delivery are distinct outcomes. See the [CD design](docs/continuous-deployment.md).

## Technologies and repository structure

| Technology | Role |
| --- | --- |
| Python 3.12, FastAPI, Pydantic, Uvicorn | Validated quotation API and deterministic business logic |
| Pytest, HTTPX | API tests and isolated policy/CD regression tests |
| Docker / Compose | Hardened image and local startup |
| GitHub Actions, Python helpers | CI orchestration, policy decisions and evidence processing |
| Gitleaks; Semgrep; Hadolint | Secret detection, limited SAST and Dockerfile analysis |
| Trivy; Syft; Grype | Image vulnerabilities, component inventory and SBOM vulnerability analysis |
| GHCR, Cosign, GitHub OIDC | Immutable image delivery and keyless signing |
| Systemd, Kubernetes client certificate / RBAC | Local polling and restricted automated deployment |
| Minikube, Helm, Kyverno, Falco | Local Kubernetes, admission enforcement and runtime observation |
| Prometheus, Grafana | Metrics and security/control/evidence views |

Pins/checksums are in [security/tools.json](security/tools.json) and the
Kyverno/Falco version records. Only free tools/services are used. Main files:

```text
securequote-devsecops/
├── .github/workflows/devsecops.yml   # CI jobs, permissions and evidence uploads
├── app/                            # main.py, schemas.py, services.py
├── tests/                          # API, policy, evidence, CD and monitoring tests
├── scripts/
│   ├── ci_checks.py                 # Producer execution
│   ├── security_policy.py           # Pure scanner-report validation
│   ├── security_gate.py             # Independent mandatory gate
│   ├── evidence.py                  # Context, checksums and summaries
│   ├── image_delivery.py            # Transfer, publish, sign and verify
│   ├── exception_manager.py
│   ├── security_notifications.py
│   ├── deploy.py                    # Local pull-based CD
│   └── compliance_report.py         # Read-only governance aggregation
├── security/                       # Tool pins, rules, schemas, controls, risks, exceptions
├── deployment/                     # CD RBAC, Systemd units and installation guide
├── k8s/                            # Application namespace, Deployment, Service, NetworkPolicy
│   ├── kyverno/                    # Helm values, five policies and admission tests
│   └── falco/                      # Helm values, rules and live validation helper
├── monitoring/                     # Exporter, rendering/validation helpers, manifests
│   └── grafana/securequote-dashboard.json
├── docs/                           # Architecture, governance, operations and demo guides
├── Dockerfile
├── compose.yaml
├── requirements.txt                # Runtime dependencies
├── requirements-dev.txt            # Development/test dependencies
├── .dockerignore
└── .gitignore
```

## Quick start

### Application and API

Prerequisites: Git, Docker with Linux containers and the Compose plugin. From
a terminal with Docker access:

```bash
git clone https://github.com/wejden123cherif/securequote-devsecops.git
cd securequote-devsecops
docker compose up --build --detach --wait
curl --fail http://127.0.0.1:8001/health
curl --fail http://127.0.0.1:8001/quote \
  -H 'Content-Type: application/json' \
  -d '{"age":30,"vehicle_value":20000,"coverage":"standard"}'
```

Expected responses: `{"status":"healthy"}` and
`{"annual_premium":750.0,"currency":"EUR","coverage":"standard"}`.
Swagger UI: **http://127.0.0.1:8001/docs**; schema: `/openapi.json`.
Compose binds **host 8001 → container 8000**, on localhost only.
Stop this local instance with `docker compose down`.

Pydantic requires age 18–100, a finite positive vehicle value up to EUR
1,000,000 and coverage `basic`, `standard` or `premium`; extra/missing/invalid
fields return HTTP 422. The example premium is
`20,000 × 0.03 × 1.00 × 1.25 = 750`, rounded to cents using Decimal.
The application does not log quotation input values.

### Tests and Python development

Using Python 3.12 on Ubuntu:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest tests/test_app.py -q
python -m pytest -q
python -m pip check
```

On Windows, create the environment with `py -3.12 -m venv .venv` and use
`.\.venv\Scripts\python.exe` instead of the activated `python`. For development
without Docker: `python -m uvicorn app.main:app --reload` listens on port **8000**.

### Pipeline and artifacts

Every push and pull request starts CI automatically. With an authenticated
GitHub CLI, the following commands provide manual dispatch and inspection;
replace `RUN_ID` with the actual number from `gh run list`:

```bash
gh workflow run devsecops.yml --ref main
gh run list --workflow devsecops.yml --limit 5
gh run view RUN_ID --web
gh run view RUN_ID --log-failed
gh run download RUN_ID --dir downloaded-evidence/RUN_ID
```

Manual dispatch runs validation; publication requires an eligible **main push**.
Pull requests and other branches cannot publish. These commands are instructions,
not a claim that another workflow was executed during this review.

### Grafana access

On the Ubuntu VM, keep this running:

```bash
kubectl -n monitoring port-forward --address 127.0.0.1 service/monitoring-grafana 3300:80
```

From Windows, replace `VM_USER@VM_HOST` with your SSH login and keep the tunnel
open in another terminal:

```powershell
ssh -N -L 3300:127.0.0.1:3300 VM_USER@VM_HOST
```

Open **http://127.0.0.1:3300/d/securequote-security** with existing Grafana
credentials. No public NodePort, ingress or credential reset is required.

Detailed guides: [Kubernetes](k8s/README.md), [CD installation](deployment/README.md),
[Kyverno](k8s/kyverno/README.md), [Falco](k8s/falco/README.md),
[monitoring](monitoring/README.md), [pipeline maintenance](security/README.md).

## Blocking rules and rationale

| Control | Tool | Rule | Rationale | Evidence |
| --- | --- | --- | --- | --- |
| Secrets | Gitleaks | Any detected secret blocks | Prevent credential material from entering delivery | Redacted source/history reports and export-source check |
| Image vulnerabilities | Trivy | Any CRITICAL finding with a reported fixed version blocks | Prioritize immediately actionable critical remediation | Image-bound `trivy.json`, fixability counts and gate decision |
| Component inventory | Syft | Generate, validate and preserve an image-linked SBOM | Support component identification and later reassessment | `sbom.cdx.json`, schema/inventory checks |
| Component vulnerabilities | Grype | Findings remain **informational** | Retain a second analysis without adding a separate findings threshold | `grype.json` and severity counts |

These are **findings policies**. Crashes, missing/malformed reports,
checksum/context/image mismatches, failed tests/runtime checks and invalid SBOMs
still fail validation. Semgrep/Hadolint findings are informational; their errors
remain failures. The gate revalidates evidence instead of trusting a green summary.

An unfixed critical finding stays visible for assessment, mitigation and owned
follow-up. [Exceptions](security/exceptions.md) match exact scanner/package/version
scope, require human approval, expire and require reassessment when a fix appears.
**They never suppress findings or override the mandatory Trivy rule.**

## Main security measures

**Container and source.** Both Docker stages use the same pinned slim base;
only runtime wheels are installed. UID/GID 10001, read-only execution, dropped
capabilities and resource bounds reduce privileges. The build allowlist excludes
Git history, reports and private files. Gitleaks tests use unissued fake secrets;
Semgrep/Hadolint add bounded static analysis.

**Supply chain.** Trivy scans the image; Syft inventories it; Grype analyzes
that SBOM. The eligible main release loads the exact archived image without
rebuilding, publishes to GHCR and signs through Cosign/GitHub OIDC. Verification
requires the main-workflow certificate subject and GitHub issuer. Deployment
selects `repository@sha256:digest`, never `latest`. The local image configuration
ID differs from the registry manifest digest used for delivery.

**CI privileges and notifications.** Checkout never persists credentials.
Only notifications receive `issues: write`; only the eligible publisher receives
`packages: write` and `id-token: write`. Notifications run on trusted pushes to
`main` or exactly `demo/trivy-security-gate`, not fork PRs. Issues contain safe
identifiers and remediation guidance, deduplicate by finding/branch and close
only on specific verified remediation. Notification success cannot change a
failed gate. See [notification boundaries](security/notifications.md).

**Deployment and admission.** The non-root Ubuntu service polls approved main
runs, validates repository/workflow/jobs/artifacts and Cosign signatures, rejects
signature artifacts as application images, and skips an already healthy digest.
A dedicated client certificate and namespace Role permit updating only the
existing SecureQuote Deployment, with bounded reads and named-port health proxy
access. Kyverno requires non-root execution, restricted privileges, immutable
approved-registry images and the trusted signature. Digest, ready replicas and
`/health` must pass before deployment success. Failed-release tracking,
concurrency protection and verified rollback are implemented and tested with
mocks; **live rollback has not been demonstrated**.

**Runtime.** The live lab has two healthy application replicas and passed CD
admission/rollout/health observations. The retrieved
[Kyverno admission report](docs/evidence/kyverno-admission-results.json), dated
30 December 2026 at 15:25 UTC, records **11/11 passing server-side dry-run checks**.
The signed, hardened image was accepted; unsafe cases were correctly denied.
These tests exercise admission without creating workloads. Their historical
image digest differs from the later deployed image; deployment evidence is
separate. The report was retrieved and reviewed, not rerun for this README update.
Falco detected the actual no-op shell, unexpected process and denied sensitive
file open. It uses modern eBPF with bounded capabilities, without privileged
mode, but still has elevated node observation. Namespace-scoped rules do not
make the sensor's observation boundary namespace-only. Alerts need human triage.

## Grafana security and compliance dashboard

The exporter reads real GitHub artifacts with a **separate read-only token**,
validates archive/producer checksums and execution context, and exposes sanitized
aggregates to existing Prometheus. It has no deployment authority or Kubernetes
RBAC. CD outcomes come from GitHub Deployments; Falco supplies native rule
counters. Explicit local runtime snapshots are separate and expire after 24 hours.

The dashboard shows severity counts by scanner/build/attempt, fixable and unfixed
criticals, exception lifecycle, control/gate/Cosign status, deployments, ready
replicas, Falco detections and catalog ISO/DORA references. Missing/error/skipped
states stay distinct from a real zero or PASS. Historical reports keep their
original states; a healthy current deployment does not erase a failed CI build.
The live API audit confirmed 30 panels, 24 queries with data, nine real builds,
22 compliance records and continued loading of all 17 other dashboards. This is
API/data validation. The following original screenshots are preserved unchanged
in [docs/screenshots](docs/screenshots), with descriptive filenames.

**Security overview and collection freshness**

![Grafana security overview showing gate, deployment, SBOM and evidence status](docs/screenshots/grafana-security-overview.png)

<details>
<summary>View vulnerability, control, deployment, Falco and compliance screenshots</summary>

**Vulnerability counts across retained builds and exception lifecycle**

![Grafana vulnerability counts, fix availability and exception lifecycle](docs/screenshots/grafana-vulnerabilities-exceptions.png)

**Control decisions, including historical missing/error states**

![Grafana historical security control decisions with missing evidence and gate error](docs/screenshots/grafana-security-controls.png)

**Ready replicas, CD results and Kyverno controller availability**

![Grafana showing two available replicas, deployment success and Falco scrape health](docs/screenshots/grafana-deployment-runtime.png)

**Falco detections and timestamped runtime validation**

![Grafana Falco rule counts, dropped-event counter and runtime validation results](docs/screenshots/grafana-falco-validation.png)

**ISO 27001 / DORA correspondence and evidence links**

![Grafana compliance mapping showing control states and evidence references](docs/screenshots/grafana-compliance-mapping.png)

</details>

<details>
<summary>View Kyverno server-side dry-run admission results</summary>

The two terminal captures show parts of the
[11-check admission report](docs/evidence/kyverno-admission-results.json).
For negative cases, **PASS means the unsafe manifest was rejected**, not admitted.

![Kyverno admission report context and signed-image, root and privilege checks](docs/screenshots/kyverno-admission-results-start.png)

![Kyverno mutable-tag, untrusted-image, missing-signature and init-root checks](docs/screenshots/kyverno-admission-results-end.png)

</details>

Screenshots are point-in-time views, not continuous assurance or proof that every
historical build passed. The [demonstration guide](docs/security-monitoring-demo.md)
provides additional context.

## ISO 27001 and DORA correspondence

This generated extract comes from [the control catalog](security/controls.yml).
Annex A identifiers and related clauses are **provisional technical mappings**;
exact correspondence needs review against the licensed ISO 27001:2022 edition.
Article references do not establish full DORA applicability or compliance.

<!-- governance-catalog:start -->

| Control | ISO/IEC 27001 Annex A / related clauses | DORA | Evidence / boundary |
| --- | --- | --- | --- |
| CTL-001 Secret detection | A.8.28 | Article 9&#40;1&#41; | reports/secrets/status.json; reports/secrets/gitleaks-git.json; reports/secrets/gitleaks-dir.json; reports/secrets/checksums.json; implemented |
| CTL-002 Fixable CRITICAL vulnerabilities | A.8.8 | Article 9&#40;1&#41;, Article 25&#40;1&#41; | reports/container/status.json; reports/container/build.json; reports/container/trivy.json; reports/container/checksums.json; implemented |
| CTL-004 Mandatory SBOM | A.5.9 | Article 8&#40;1&#41;, Article 8&#40;6&#41; | reports/container/status.json; reports/container/build.json; reports/container/sbom.cdx.json; reports/container/checksums.json; implemented |
| CTL-010 Image signing and verification | A.8.24, A.8.32 | Article 9 | reports/release/status.json; reports/release/publication.json; reports/release/cosign-verification.json; reports/release/checksums.json; implemented |
| CTL-011 Vulnerability exceptions | 6.1.2, 6.1.3, A.5.2, A.8.8 | Article 6, Article 8 | reports/container/status.json; reports/container/exceptions.json; reports/container/checksums.json; implemented |
| CTL-012 Security notifications | A.8.8, A.5.2 | Article 6, Article 9 | reports/notifications/status.json; reports/notifications/notifications.json; reports/notifications/checksums.json; implemented |
| CTL-013 Kubernetes admission | A.8.9, A.8.32 | Article 9 | k8s/kyverno/policies/; reports/kyverno-validation/validation.json; reports/runtime-observability/runtime.json; implemented |
| CTL-014 Runtime threat detection | A.8.16 | Article 10 | k8s/falco/versions.json; k8s/falco/rules/securequote.yaml; reports/falco-live/; reports/runtime-observability/runtime.json; implemented |
| CTL-016 Evidence retention and integrity | 7.5, A.5.33, A.5.28 | Article 6 | reports/gate/status.json; reports/gate/presentation.json; reports/gate/checksums.json; partial |
| CTL-017 Continuous compliance reporting | 9.1, A.8.16 | Article 6, Article 13 | reports/compliance/compliance-report.json; reports/governance/validation.json; reports/monitoring-live/validation.json; monitoring/grafana/securequote-dashboard.json; partial |

<!-- governance-catalog:end -->

The [security policy](docs/security-policy.md), [risk register](security/risk-register.yml),
[risk treatment method](docs/risk-management.md) and
[responsibilities](docs/responsibilities.md) connect controls to ownership and
review. Owners/scores are an educational model, not authenticated management
approval. [Incident response](docs/incident-response.md) documents human triage,
containment and recovery decisions; it is not a proven operational response team.
[Continuous reporting](docs/continuous-compliance.md) links observed evidence to
selected objectives without accepting risk or granting release permission.
See [compliance scope and limitations](docs/compliance.md).

## Audit evidence and traceability

GitHub run artifacts contain redacted Gitleaks reports, Trivy JSON, Syft
CycloneDX SBOM, Grype JSON, tests/runtime results, exception decisions, gate
status, Cosign/publication evidence, notifications and governance reports.
Ordinary failure paths still attempt finalization/upload; runner loss or failed
setup/upload can leave missing evidence.

Traceability uses the **commit SHA, workflow run and attempt, image ID, manifest
digest, deployment ID, timestamps and SHA256 inventories**. The gate and CD
validate the relevant associations. A checksum checks bytes; it is not an
authenticated timestamp or immutable audit store. Local CD journal/state,
admission results, Falco alerts and monitoring validation supplement CI evidence.
Generated reports stay ignored; download artifacts or preserve reviewed local
evidence instead of committing credentials or raw scanner output.

Report artifacts request **30 days** retention; transferred image archives
request **one day**. Existing Prometheus retention is **six hours / 300MB**.
The exporter retains at most **20 run-attempt aggregates** within its bounded
30-day window on a 256Mi PVC. Expired artifacts and stale runtime snapshots
remain unavailable. **Automated external archival is not implemented.** See
[retention/access limitations](docs/evidence-retention.md).

## Technical assessment questions


### 1. Why block only critical vulnerabilities that have a fix? What would you do with a critical vulnerability without a fix?

This threshold prioritizes immediately actionable risks without systematically
stopping delivery when an upgrade is unavailable. An unfixed critical issue is
still significant: I would assess exposure and impact, assign an owner, reduce
exposure, apply temporary/compensating controls and increase monitoring. Any
justified risk acceptance would be documented, approved and time-limited, with
continued patch monitoring. An unfixed critical issue must not be ignored.

### 2. Trivy, Syft and Grype: what does each do, and where do they overlap?

Trivy scans the image for known vulnerabilities. Syft inventories its software
components and generates the SBOM used by Grype. Grype matches those components
against vulnerability data. Trivy and Grype overlap in vulnerability detection,
but databases, identification and matching can differ; their counts should not
be added as unique vulnerabilities. Syft supplies inventory rather than the
pipeline's vulnerability decision.

### 3. A critical flaw is disclosed in a widely used library, such as Log4Shell in 2021. How does the SBOM help you determine whether your application is affected?

The SBOM records components and installed versions, including direct/transitive
dependencies where captured. I can search the inventories of released images
and rescan them with updated vulnerability data without rebuilding everything.
Potentially affected versions can then be investigated and remediated. Inventory
alone does not prove exploitability or whether the component is reachable.

## My learning

### What I already knew

I had used Linux administration, Git/GitHub, GitLab CI/CD, Docker/Compose,
containerized applications, Kubernetes fundamentals and Helm. I also knew basic
vulnerability scanning, Prometheus/Grafana and least-privilege principles.
This assessment helped me connect those skills into a delivery lifecycle and
explain the boundaries between its controls.

### What I learned

I had **never worked with Kyverno before this assessment**. I discovered how
Policy-as-Code and admission webhooks reject a nonconforming Deployment before
it changes the cluster. Server-side dry runs and signature admission checks
made me distinguish policy syntax, controller readiness and actual enforcement.

I learned GitHub Actions job dependencies and conditional permissions, Syft
inventory generation, Grype matching, and Cosign's keyless/OIDC identity model.
Understanding image IDs versus manifest digests helped me follow the same
artifact from build to registry and deployment rather than trust a tag.

Pull-based CD introduced me to Systemd oneshot services/timers, dedicated client
certificates and restricted Kubernetes RBAC. The GitHub Deployments API taught
me that successful deployment and successful reporting need separate state and
retries. I also learned how scoped exception records preserve human approval
instead of silently waiving a mandatory gate.

Falco introduced event capture, container metadata and the difference between
runtime detection and image scanning. Building the Grafana evidence adapter
helped me handle missing data, scanner disagreement and build history honestly.
ISO/DORA mapping connected policy, risks, responsibility and traceable evidence;
it did not turn a technical dashboard into certification. I have practical lab
experience with these concepts, not mastery of production operations.

### Difficulties I encountered

| Problem | Investigation and correction | What I learned |
| --- | --- | --- |
| Generated CI reports interfered with a source-secret recheck | Compared scan scope and export evidence; scan a Git source snapshot, excluding generated untracked reports while still scanning every tracked file | Separate source from evidence without hiding tracked secrets |
| Cosign returned `repository@digest` instead of a bare repository | Inspected verified payload shape; accept either exact approved form while keeping digest/identity/issuer checks | Compatibility fixes must preserve the trust boundary |
| Kyverno denial validation | Used server-side dry runs and policy-specific sanitized diagnostics | A rejected request alone does not prove the intended policy rejected it |
| Initially empty GitHub token file | Checked private-file contents/permissions locally and provisioned a valid credential without printing it | A configured path is not proof of a usable credential; scope and rotation matter |
| Healthy Pods but failing Service health verification | Compared Service port names and RBAC denials; use `securequote:http` and the exact proxy resource name, with bounded transient retries | Pod readiness and authorized Service access are different checks |
| Deployment succeeded while GitHub reporting was pending | Read the local journal and later `DELIVERED` result; retain a separate reporting outbox/retry state | A reporting outage must not undo a healthy deployment |
| Falco attribution and monitoring ingestion | Validated CRI metadata/process tracking, safe workload probes, source counts and checksum inventories; corrected exporter directory permissions and Windows line endings | A ready sensor or valid dashboard query is insufficient without real attributed events and trustworthy data |

### What I want to explore during the internship

I want to deepen Kubernetes security and Kyverno, production GitOps and supply
chain trust, credential rotation/secrets management, runtime detection and
incident response. Cloud security and Infrastructure-as-Code are next steps
rather than completed bonuses here. I also want to understand continuous
compliance and how ISO 27001/DORA responsibilities, reviews and risk decisions
operate in a real organization.

## Use of AI

I used **ChatGPT** to understand unfamiliar concepts, plan the work in stages,
discuss architecture/security alternatives, interpret logs, prepare implementation
prompts and clarify governance requirements.

I used **OpenAI Codex** to generate and modify code, GitHub Actions workflows,
Python helpers, Kubernetes manifests, Kyverno policies, Falco/Grafana configuration,
tests and documentation, and to investigate compatibility errors. I did not
write all the code manually.

The work was reviewed progressively and tested locally, in GitHub Actions and
on Ubuntu/Minikube within the evidence boundaries described above. Some operations
are mocked or still pending; I do not treat generated code as proof of correctness.
My objective is to understand the implementation and prepare to explain and
modify it independently during the interview.

## Demonstration video

The demonstration will show a pipeline blocked by a security rule, analysis of
the result, the correction and a subsequent successful execution.

**Maximum duration: five minutes.**

**Video link:** [Watch the SecureQuote demonstration](https://canva.link/ot2r3f7gxvoyl46)

## Limitations and next steps

- Single-node Minikube is a lab: two replicas do not provide node-level high
  availability. Production availability, disaster recovery and live rollback
  remain to validate.
- Tokens and Kubernetes client certificates expire; rotation is manual.
  Repository protections, approval authority and administrator access require
  separate review. NetworkPolicy enforcement was not verified with kindnet.
- Some historical artifacts lack newer metadata; missing/error/NOT_RUN states
  remain visible. Short retention, mutable local storage, Falco event loss and
  expiring runtime observations limit assurance.
- External archival and Terraform security scanning remain unimplemented.
  Live GitHub Issue delivery has not been independently verified; notification
  behavior is covered by automated tests.
- The [Trivy demo guide](docs/trivy-security-gate-demo.md) describes historical
  preparation; the current dependency pin is `langchain-core==0.3.81`. A matching
  hosted **blocking finding → remediation → passing run** must be preserved if
  using that demonstration. The required video can show another security rule;
  an unrelated failed run is not proof that Trivy blocked a vulnerability.
- Formal ISO certification, full DORA compliance and organization-wide operating
  effectiveness are outside this technical assessment.
