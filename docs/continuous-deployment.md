# CI and local pull-based continuous deployment

GitHub Actions remains **CI and signed image delivery**. Its existing tests,
Gitleaks/Trivy blocking rules, mandatory SBOM, informational Grype findings,
exception rules, publication conditions and permissions are unchanged. Ubuntu
performs **CD** as a dedicated non-root Systemd service, triggered every 60
seconds by a local timer. There is no self-hosted runner, private deployment
repository, inbound deployment webhook or GitHub-hosted access to Minikube.

```mermaid
flowchart LR
    CI[GitHub-hosted CI and mandatory gate] --> A[Run-bound release artifact]
    CI --> I[GHCR application manifest and Cosign signature]
    T[Ubuntu Systemd timer] --> D[Protected local Python agent]
    A --> D
    I --> D
    D --> K[Existing namespace-scoped Kubernetes identity]
    K --> Y[Required live Kyverno admission checks]
    Y --> R[Existing Deployment update and rollout verification]
    R --> E[Local structured deployment evidence]
```

## Selection and trust boundaries

The installed public repository/workflow **numeric IDs** are human-reviewed pins.
The agent checks their names, workflow path and active state through the GitHub
API, then considers only completed successful **push** runs on main for the
current main HEAD. It verifies commit/run/attempt and eight expected successful
job results from this repository's workflow. PR, fork, manual, failed, pending,
old-head, renamed/replaced-workflow and incomplete executions cannot authorize CD.
The default maximum CI creation age is seven days; changing that policy requires
a reviewed local code update. This is technical release eligibility, not an
invented management approval or risk acceptance.

The exact `release-verification-ATTEMPT` artifact must have matching run/repository/
commit metadata, unexpired availability and a valid GitHub archive digest.
Bounded in-memory ZIP processing rejects paths, symlinks, duplicates and executable
files. Internal checksums and release/status/Cosign evidence must agree. Nothing
downloaded is executed or used as an application command, policy or manifest.

Only `ghcr.io/wejden123cherif/securequote-devsecops@sha256:<64 lowercase hex>` is
accepted. Tags, `.sig`/`.att` names and wrong repositories are rejected. The agent
retrieves the public OCI/Docker manifest, hashes its actual bytes, requires image
config/layer media types and the CI-approved config ID, and rejects artifactType,
subject/referrer and signature-layer manifests. An image index is not accepted:
the existing publisher verifies a single image manifest's config ID. There is
no timestamp/tag-based image discovery and no rebuild on the VM.

Cosign verifies the selected immutable digest against exactly:

- Subject: `https://github.com/wejden123cherif/securequote-devsecops/.github/workflows/devsecops.yml@refs/heads/main`
- Issuer: `https://token.actions.githubusercontent.com`

Verification exit status and payload digest/repository are checked. No insecure,
identity-wildcard or verification-bypass flags are used. GitHub credentials are
read-only, file-provisioned, and never forwarded to artifact object storage or
GHCR. Public GHCR uses anonymous pull tokens. Failed network/API/verification
checks do not become an approved or clean release.

Cosign's verified payload may identify `critical.identity.docker-reference` as
either the exact approved repository or the exact approved immutable image
reference. Both are supported; every signature must still match the approved
manifest digest, and the image argument must pass the existing repository/digest
validation. The operator observed the full-reference form with Cosign 3.1.7 on
Ubuntu. The former bare-repository-only check rejected that form after successful
cryptographic verification; the compatibility fix changes only payload matching,
not signer trust, verification commands or release eligibility.

## Local authority and admission

`/opt/securequote-cd` contains administrator-reviewed root-owned code, venv,
tools and a Deployment template. The non-root agent cannot update these files;
the Systemd sandbox also makes the filesystem read-only except for private state.
The code audits installation ownership/write permissions. Routine CD does not
git-pull code, render a downloaded workflow, run repository hooks or execute any
artifact contents. Updating agent logic/manifests/tools requires explicit operator
review with the timer disabled.

The standalone kubeconfig contains one TLS-verified cluster/context and a
separately issued client certificate; exec plugins, admin/multiple identities,
insecure TLS and external credential-file references are rejected. Actual API
`whoami` must equal `securequote-deployer`, without `system:masters` membership.
The namespace Role permits only updating/watching the named Deployment and
reading scoped rollout/health data. No Secret reads, Pod exec, resource creation,
cluster-admin, policy/webhook changes or Docker socket are required.

The agent does not install/read/change cluster-wide admission policies. It
requires live Kyverno-specific denial of five noncompliant **dry-run updates**,
and acceptance of the approved hardened update. Audit acceptance, RBAC errors,
PodSecurity-only denials and unavailable webhooks do not satisfy that contract.
This observes the applicable admission behavior; it is not a comprehensive audit
of every Kyverno rule/controller setting, including all init/ephemeral variants.
Those policies must be installed and tested separately before CD is enabled.
The implementation and approval-based installation procedure are now available in
[k8s/kyverno](../k8s/kyverno/README.md); no live enforcement is implied by these files.
The namespace's initial Service/NetworkPolicy/Deployment remain administrator
bootstrap. Falco/monitoring are independent and untouched.

## Update, concurrency and recovery

The agent substitutes the approved digest into a trusted local template in
memory. It preserves the committed placeholder and adds commit/run/attempt
annotations to the update. The existing resourceVersion provides optimistic
concurrency: no force apply or overwrite-on-conflict. A Linux nonblocking flock
serializes timer/manual runs; Systemd also avoids reactivating an active oneshot.

Before mutation, current main/run eligibility is checked again. A durable state
record stores the newest attempted run/attempt and pending deployment intent.
Run ordering uses workflow run numbers/attempts, never image timestamps. Source
history must advance from the last successful commit. A repeated digest is
skipped only after verifying the live workload's readiness, ownership, hardening,
actual running digest and health. It is not skipped merely because a state file
says it succeeded.

Successful rollout requires two updated/ready/available replicas, observed
generation, two owned ready Pods of the Deployment's ReplicaSets, exact
container image references and observable approved runtime manifest IDs. The
ClusterIP Service must select the expected labels on port 8000 and `/health`
must return `{"status":"healthy"}` through the API Service proxy. A second
generation/UID check detects updates during validation. A runtime exposing only
config IDs is insufficient and fails closed. This is not proof of CNI enforcement,
external availability or true high availability on one Minikube node.

Failed live updates remain failed. Automatic rollback is restricted to the
previous locally successful release still associated with the pre-update image;
CI/artifact/application-manifest/signature/admission checks are repeated. External
UID/spec/provenance drift stops rollback. The newer attempted release's high-water
mark remains after rollback. An unknown bootstrap image is not an approved
rollback target. Missing/expired previous artifacts or signatures require human
recovery rather than an unsafe fallback. Interrupted intent is recovered before
new work; a failed release requires review/explicit retry or a newer eligible run.

## Evidence, governance and limitations

Timestamped private JSON records identify repository/workflow, CI run/attempt,
commit, image/config/archive digests, signature result, deployment/health/rollout
status and rollback outcome. Local state is atomically written and fsynced before
live mutation; evidence and journals are not immutable/signed external archives.
Retention, disk monitoring, credential rotation and failure alert routing require
operator procedures. Root or the deployment-account compromise remains a trust
boundary; permission to update a Deployment is meaningful authority over its
pod template. No namespace RBAC claim implies complete isolation from every
possible workload or cluster attack.

These mechanisms support the existing project's selected change-management,
least-privilege, evidence and signature objectives (including provisional ISO
A.8.32/A.8.24/A.5.28 and DORA 6/9 correspondence). Exact ISO mappings still require
licensed-edition verification; no certification or full DORA compliance is
claimed. See [existing mapping](compliance.md). No operating-effectiveness status
has been promoted merely because code or a unit template now exists.

**Actual environment:** Windows development machine. Ubuntu, Kubernetes 1.37,
containerd, kernel, Prometheus/Grafana and controller installation are user-reported
and unverified remotely. Kyverno policy/configuration files are now prepared in
`k8s/kyverno`; their live installation/enforcement is not verified. No Falco
implementation was found locally.
CI release artifacts and signatures have not been exercised through this agent
against live GitHub/GHCR. A separate read-only public GitHub metadata request
confirmed the run-path format; that is not a complete release approval or deployment.
Local tests use explicitly synthetic evidence and mocked
network/commands; Linux locking and Systemd runtime behavior need VM validation.

Use [installation and staged approval instructions](../deployment/README.md).
Before enabling the timer: review code/configuration, validate actual RBAC and
admission, run check-only, approve and inspect one manual deployment, then approve
automatic activation. Do not register a runner as part of this architecture.

Primary references: [GitHub run API](https://docs.github.com/en/rest/actions/workflow-runs),
[attempt-specific jobs](https://docs.github.com/en/rest/actions/workflow-jobs),
[artifacts](https://docs.github.com/en/rest/actions/artifacts),
[Systemd 255 credentials/sandbox](https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html),
[timer behavior](https://www.freedesktop.org/software/systemd/man/255/systemd.timer.html),
[Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).
