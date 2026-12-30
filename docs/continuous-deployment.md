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
    E --> O[Durable reporting outbox]
    O --> G[GitHub Deployments: minikube]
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
identity-wildcard or verification-bypass flags are used. The existing file-provisioned
GitHub credential has Actions/Contents/Metadata read and Deployments read/write;
no Contents write is required. It is never forwarded to artifact object storage or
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
Service reads are restricted to `services/securequote`; proxy GETs are separately
restricted to `services/proxy` with resource name `securequote:http`. Before release
selection or any update, the dedicated identity must pass exact `auth can-i`
checks for those two grants. Neither bare proxy access nor other services/ports
are authorized. Kubernetes RBAC restricts the proxy resource, not its URL suffix;
the agent requests only `/health`.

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
ClusterIP Service must select the expected labels and expose its `http` TCP port
8000 targeting 8000. `/health` must return exactly `{"status":"healthy"}` through
`/api/v1/namespaces/securequote/services/securequote:http/proxy/health`. A second
generation/UID check detects updates during validation. A runtime exposing only
config IDs is insufficient and fails closed. This is not proof of CNI enforcement,
external availability or true high availability on one Minikube node.

Only proxy requests returning Kubernetes `ServiceUnavailable` are retried, at most
four attempts with 1/2/4-second delays. Each has a 5-second kubectl request timeout
and a 10-second process limit (40 seconds of process budgets plus 7 seconds of
delays). Forbidden/Unauthorized, other errors, invalid JSON or an unhealthy body
fail immediately. Replica, ownership, hardening, digest and Service mismatches
are not retried or waived. Exhaustion remains a failed deployment and uses the
original failed-release tracking and freshly verified rollback path. Healthy
Pods/EndpointSlices alone do not replace the required application response.

Failed live updates remain failed. Automatic rollback is restricted to the
previous locally successful release still associated with the pre-update image;
CI/artifact/application-manifest/signature/admission checks are repeated. External
UID/spec/provenance drift stops rollback. The newer attempted release's high-water
mark remains after rollback. An unknown bootstrap image is not an approved
rollback target. Missing/expired previous artifacts or signatures require human
recovery rather than an unsafe fallback. Interrupted intent is recovered before
new work; a failed release requires review/explicit retry or a newer eligible run.

## Evidence, governance and limitations

### GitHub feedback loop

CI success authorizes consideration of a release; it does not prove Minikube
deployment success. The local agent creates a GitHub Deployment for the exact
approved commit SHA in environment `minikube`, with auto-merge disabled. It uses
an empty `required_contexts` list because eligibility is already enforced using
the exact eight attempt-specific Actions jobs, rather than legacy commit-status
contexts. No CI gate or publication restriction is removed.

`pending` means an approved release is being prepared; `in_progress` follows
successful admission checks and precedes the final main/run recheck and update.
`success` is queued only after mandatory rollout, two ready replicas, actual
runtime digest and exact named-proxy health verification. An already matching
image can go from pending to success after the same mandatory runtime checks,
without a write. `failure` records a failed update even if verified rollback
succeeds; `error` records a pre-update validation/execution interruption after
reporting has begun. Failures before full release approval remain local errors,
not GitHub records claiming an approved release. Crash recovery revalidates the
release and live workload before success. An explicitly reviewed failed-release
retry reuses its record and appends a new lifecycle.

The protected `state.json` now includes `github_deployments`: a correlation key
over pinned repository/workflow IDs, CI run/attempt, commit and immutable image;
the GitHub deployment ID; creation intent; timestamped status events; delivery
state; and sanitized reporting errors. Existing state migrates lazily without
resetting high-water, failed/pending markers or successful-release history. Local
evidence includes deployment IDs and a **separate** reporting outcome. Deployment
outcome is never changed by an API outage; healthy applications are neither
redeployed nor rolled back solely for reporting. Reports describe observations
at their timestamps, not a continuous availability guarantee.

Only allowlisted commit/run/image/timestamp/outcome metadata and the public Actions
URL leave the VM. No internal environment URL, kubeconfig, credentials, raw logs
or command errors are sent. The existing Systemd credential is reused; no unit,
new secret, inbound endpoint, runner or cloud deployment service is needed.
GitHub deployment interfaces receive these records; they do **not** add jobs to
an already completed Actions workflow. `auto_inactive: false` avoids implicitly
changing other deployment records.

Reporting intent is saved before POST under the existing exclusive lock. Successful
IDs/statuses are remembered across timer polls; an uncertain response is reconciled
against the exact remote payload/status marker before any repeat write. GitHub
documents no atomic idempotency key for these endpoints. Therefore an uncertain
POST with no visible match is held for review, rather than blindly retried. This
also covers a crash after saving intent but before sending. Do not clear state
to resolve it. Definite HTTP rejection can be retried on later polls; rate-limit
Retry-After/reset cooldowns are persisted. Each tick gives reporting a 60-second
budget checked between requests; one bounded in-flight read may finish after it.
Pending events carry forward. API pagination is bounded and reporting never
replaces mandatory deployment checks. Multiple independently installed agents
sharing an environment are unsupported; keep the single protected state/lock.

Check-only runs perform no GitHub writes, outbox flushes or deployment-state
updates. Their only output is local validation evidence; they still use the
existing server-side admission **dry-runs**, which do not persist Kubernetes
changes. They cannot prove the credential's write permission or live reporting.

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
The operator reports live release/signature/admission and rollout success before
the named-proxy failure. Those reports are not independent validation of this
change. GitHub Deployment creation/status reporting has not been exercised live
by this implementation. A separate read-only public GitHub metadata request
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
[Deployments API](https://docs.github.com/en/rest/deployments/deployments?apiVersion=2026-03-10),
[deployment statuses](https://docs.github.com/en/rest/deployments/statuses?apiVersion=2026-03-10),
[Systemd 255 credentials/sandbox](https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html),
[timer behavior](https://www.freedesktop.org/software/systemd/man/255/systemd.timer.html),
[Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).
