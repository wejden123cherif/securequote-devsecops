# SecureQuote Kyverno admission

Run Ubuntu commands from the repository root. These files are prepared for review;
**nothing has been installed or enforced in the cluster**. GitHub Actions CI,
its gates, publication/signing and the Python/Systemd pull-based CD architecture
are unchanged. No runner, CNI changes or monitoring components are introduced.

## Verified versions and remaining compatibility checks

Verified upstream metadata on **2026-12-30**:

| Component | Selection and evidence |
| --- | --- |
| Helm chart | **3.10.0**; official archive checksum verified; pin in `versions.json`. |
| Kyverno controller / CLI | **1.20.0**; matching checksum-verified Windows CLI executed locally. |
| Kubernetes | This Kyverno line supports **1.34–1.37**; target **1.37.0** is user-reported, not observed on the VM. |
| Cosign | Existing publisher pin **3.1.7** in `security/tools.json`; Kyverno's pinned source uses `cosign/v3` **3.1.3**. |

The supported versions and shared Cosign v3 implementation support this selection.
They do **not** prove compatibility with a particular published signature: the live
signed-image test below remains mandatory. No real application digest is invented.
Do not alter CI signing flags or bypass verification to work around a failed test.
Pins support reproducibility, not a claim of vulnerability-free dependencies.

Kyverno 1.20 no longer executes legacy `kyverno.io/ClusterPolicy`/`Policy` rules.
This phase uses **`policies.kyverno.io/v1`** namespaced CEL APIs. Do not upgrade an
existing Kyverno installation or acknowledge legacy-policy deactivation implicitly.
Inventory and review any existing installation separately.

Sources: [support matrix](https://kyverno.io/docs/installation/releases/),
[chart index](https://kyverno.github.io/kyverno/index.yaml),
[release notes](https://github.com/kyverno/kyverno/releases/tag/v1.20.0),
[pinned dependencies](https://github.com/kyverno/kyverno/blob/v1.20.0/go.mod),
[CEL policies](https://kyverno.io/docs/policy-types/validating-policy/),
[image verification](https://kyverno.io/docs/policy-types/image-validating-policy/).

## Files and security controls

| File | Purpose |
| --- | --- |
| `versions.json` | Verified chart/CLI checksums and compatibility sources. |
| `values.yaml` | One admission replica, workload webhooks restricted to `securequote`, no extra background/cleanup/reporting/Grafana controllers. |
| `policies/require-non-root.yaml` | Effective UID must be explicitly positive and `runAsNonRoot` true; container overrides cannot bypass this. |
| `policies/disallow-privileged.yaml` | No privileged mode/escalation; drop ALL capabilities, add none; effective RuntimeDefault seccomp. |
| `policies/require-image-digest.yaml` | Require a lowercase 64-character SHA-256 digest; reject mutable tags and `tag@digest` ambiguity. |
| `policies/restrict-registries.yaml` | Exact SecureQuote GHCR repository, including repository boundary; the companion digest policy rejects its tags. |
| `policies/verify-image-signature.yaml` | Keyless signature verification with exact workflow subject/issuer, transparency log/SCT verification and no tag mutation. |
| `tests/positive.yaml`, `tests/negative.yaml` | Full Deployment fixtures for server dry runs only. Never create negative workloads. |
| `tests/offline/` | Structural Kyverno CLI tests, synthetic zero digests and offline namespace context. Never apply these fixtures. |
| `tests/admission.py` | Cosign verification followed by live acceptance/rejection dry runs against the existing Deployment. |

All five policies use namespaced APIs in `securequote`, an additional namespace-name
selector, **Deny + failurePolicy Fail**, and explicit CREATE/UPDATE matching for
Pods, `pods/ephemeralcontainers`, Deployments, ReplicaSets, StatefulSets, DaemonSets,
ReplicationControllers, Jobs and CronJobs. Expressions select the corresponding
pod spec and check ordinary, init and ephemeral containers. Workload labels cannot
opt out. Existing running pods are not evicted or retroactively remediated.

The exact signing identity is:

```text
Subject: https://github.com/wejden123cherif/securequote-devsecops/.github/workflows/devsecops.yml@refs/heads/main
Issuer:  https://token.actions.githubusercontent.com
```

No identity wildcard, insecure verification flag, embedded registry credential or
admission exception is provided. Public GHCR is used. Signature matching skips
malformed/foreign references to avoid registry lookups preempting the structural
denials. **Both mandatory structural policies deny those skipped references**;
every image that can pass them is signature-checked. Removing a companion policy
breaks this contract. Vulnerability exceptions do not create admission waivers.

The unchanged CD agent requires a nonzero exit containing all of `admission webhook`,
`kyverno`, `denied the request` and the exact policy name. Messages include their
policy names. Native ValidatingAdmissionPolicy generation is disabled so admission
remains attributable to Kyverno. Actual denial formatting must be tested live.
The pinned [validation handler](https://github.com/kyverno/kyverno/blob/v1.20.0/pkg/webhooks/resource/vpol/handler.go)
and [image handler](https://github.com/kyverno/kyverno/blob/v1.20.0/pkg/webhooks/resource/ivpol/handler.go)
include policy names in both failed-validation and evaluation-error responses.
The signature canary uses a deliberately nonexistent all-zero digest: its rejection
proves fail-closed verification failure, not inspection of a real unsigned image.
No untrusted image is built, published or executed in this phase.

## 1. Read-only Ubuntu preflight

Prerequisites: trusted checkout, project Python 3.12 environment/dev dependencies,
Helm, compatible kubectl and the existing pinned Cosign binary. Verify the actual
server/Cosign versions and context before installation:

```bash
export SQ_CONTEXT=minikube  # Confirm the real context; substitute if needed.
kubectl config get-contexts
kubectl --context="$SQ_CONTEXT" version -o yaml
minikube status
kubectl --context="$SQ_CONTEXT" get nodes -o wide
kubectl --context="$SQ_CONTEXT" get namespaces
kubectl --context="$SQ_CONTEXT" get pods -A
kubectl --context="$SQ_CONTEXT" -n securequote get deployment,service,networkpolicy
helm list -A
helm version --short
cosign version
kubectl --context="$SQ_CONTEXT" get crd | grep -E 'kyverno|policies.kyverno' || true
```

Stop this fresh-install procedure if Kyverno already exists; inspect ownership,
versions and policies first. Do not restart Minikube or alter VulnBank, monitoring,
Falco, system workloads or the CNI. Reserve 100m CPU/256Mi RAM for admission plus
init-container needs and existing workloads. One replica on one node is **not high
availability**: controller failure must block SecureQuote admissions, not fail open.

Kyverno requires DNS, API-server access and HTTPS to GHCR/blob storage and Sigstore
trust/log endpoints, including TUF/Rekor. Existing application egress denial does
not select Kyverno's namespace. Check VM firewall, network restrictions and clock
synchronization; this phase does not change existing network controls.

## 2. Download and validate locally; no cluster writes

Linux **x86_64** example; other architectures need their separately verified asset.
Run commands one at a time and stop on any failure. Keep downloads in ignored paths.

```bash
test "$(uname -m)" = x86_64
mkdir -p .ci-tools/kyverno reports/kyverno-validation
curl --fail --location --proto '=https' --tlsv1.2 \
  https://kyverno.github.io/kyverno/kyverno-3.10.0.tgz \
  --output .ci-tools/kyverno/kyverno-3.10.0.tgz
printf '%s  %s\n' \
  55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301 \
  .ci-tools/kyverno/kyverno-3.10.0.tgz | sha256sum --check --strict
curl --fail --location --proto '=https' --tlsv1.2 \
  https://github.com/kyverno/kyverno/releases/download/v1.20.0/kyverno-cli_v1.20.0_linux_x86_64.tar.gz \
  --output .ci-tools/kyverno/cli.tar.gz
printf '%s  %s\n' \
  06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2 \
  .ci-tools/kyverno/cli.tar.gz | sha256sum --check --strict
tar -xzf .ci-tools/kyverno/cli.tar.gz -C .ci-tools/kyverno kyverno
.ci-tools/kyverno/kyverno version
.ci-tools/kyverno/kyverno test k8s/kyverno/tests/offline --require-tests --remove-color
helm lint .ci-tools/kyverno/kyverno-3.10.0.tgz \
  --kube-version 1.37.0 -f k8s/kyverno/values.yaml
helm template kyverno .ci-tools/kyverno/kyverno-3.10.0.tgz \
  -n kyverno --kube-version 1.37.0 --include-crds -f k8s/kyverno/values.yaml \
  > reports/kyverno-validation/rendered.yaml
python -m pytest tests/test_kyverno.py tests/test_deployment.py -q
```

Review the rendered CRDs, RBAC, hooks, images, resources and namespace selection.
The official chart uses controller release tags; chart/CLI archive pins do not
mean every controller image is digest-pinned. Installation creates cluster-scoped
CRDs/RBAC/webhooks and needs administrator review, although workload enforcement
is namespace-scoped. It grants nothing new to the CD deployment identity.

## 3. Installation and enforcement — separate approval checkpoints

**Approval is required before these commands.** This is a fresh install only.
Keep CD disabled and do not overwrite an existing namespace/release.

```bash
helm install kyverno .ci-tools/kyverno/kyverno-3.10.0.tgz \
  --kube-context "$SQ_CONTEXT" -n kyverno --create-namespace \
  -f k8s/kyverno/values.yaml --wait --timeout 5m
kubectl --context="$SQ_CONTEXT" -n kyverno rollout status \
  deployment/kyverno-admission-controller --timeout=180s
kubectl --context="$SQ_CONTEXT" wait --for=condition=Established --timeout=60s \
  crd/namespacedvalidatingpolicies.policies.kyverno.io \
  crd/namespacedimagevalidatingpolicies.policies.kyverno.io
kubectl --context="$SQ_CONTEXT" apply --dry-run=server --validate=strict \
  -f k8s/kyverno/policies/
```

**Review/approve enabling enforcement in `securequote` separately**, then:

```bash
kubectl --context="$SQ_CONTEXT" apply --validate=strict -f k8s/kyverno/policies/
kubectl --context="$SQ_CONTEXT" -n securequote wait \
  --for='jsonpath={.status.conditionStatus.ready}=true' --timeout=120s \
  namespacedvalidatingpolicies.policies.kyverno.io/require-non-root \
  namespacedvalidatingpolicies.policies.kyverno.io/disallow-privileged \
  namespacedvalidatingpolicies.policies.kyverno.io/require-image-digest \
  namespacedvalidatingpolicies.policies.kyverno.io/restrict-registries
kubectl --context="$SQ_CONTEXT" -n securequote wait \
  --for='jsonpath={.status.conditionStatus.ready}=true' --timeout=120s \
  namespacedimagevalidatingpolicy.policies.kyverno.io/verify-image-signature
kubectl --context="$SQ_CONTEXT" get validatingwebhookconfigurations,mutatingwebhookconfigurations \
  -o yaml > reports/kyverno-validation/live-webhooks.yaml
```

Inspect actual **workload** webhooks: Kyverno service identity, `failurePolicy: Fail`,
`sideEffects: None` or `NoneOnDryRun`, covered Pods/Deployments and namespace selector
matching `securequote` only. Policy-management webhooks have different rules. Check
endpoint readiness, API-server reachability and CA bundles. Missing readiness,
incorrect selection or fail-open behavior must stop CD. Creating policies is not
proof of enforcement; do not enable the timer yet.
The JSONPath uses the actual 1.20 CRD's nested readiness field, rather than
assuming the older `.status.conditions` layout.

## 4. Live signed-image and negative dry runs

Select the exact application digest from a successful main-branch run's verified
release artifact, following [release evidence instructions](../README.md). Never
select `latest`, a timestamp or a signature artifact. An existing
`securequote/securequote` Deployment is required to exercise CD's UPDATE path.
If absent, bootstrap it separately using reviewed signed manifests.

```bash
# Replace using verified release evidence before running; this placeholder is rejected.
export SQ_IMAGE='ghcr.io/wejden123cherif/securequote-devsecops@sha256:REPLACE_WITH_APPROVED_DIGEST'
export SQ_KUBECONFIG="$HOME/.kube/config"
python -m k8s.kyverno.tests.admission \
  --image "$SQ_IMAGE" --kubeconfig "$SQ_KUBECONFIG" --context "$SQ_CONTEXT" \
  > reports/kyverno-validation/live-admission.json
```

The helper verifies Cosign's exact subject/issuer and payload digest, reads the
existing Deployment, preserves its identity/resourceVersion and submits **one
positive and ten negative server-side dry-run replacements**. It accepts only
signed hardened-image success and policy-specific Kyverno denials. It never runs
a real apply/create/replace or changes the source manifests. JSON is live evidence
only when the command exits 0. No secret values or raw command output enter it.

The helper does not establish CI release eligibility by itself. Run the unchanged
CD agent's reviewed **check-only** procedure under its dedicated identity in
[deployment/README.md](../../deployment/README.md) before seeking timer approval.
RBAC errors, generic webhook outages and PodSecurity denials do not prove Kyverno
enforcement and cannot satisfy the agent's canaries.

## Diagnostic codes

The admission helper exits **1** on failure and returns JSON with `status`,
an allowlisted `error` code and a fixed explanatory `message`. A failed negative
test can additionally include its known `policy` name. Raw exceptions, command
arguments, stdout/stderr, kubeconfig paths and credentials are not reflected in
failure reports. Unknown exceptions use `ADMISSION_VALIDATION_FAILED`.

| Code | Meaning / next check |
| --- | --- |
| `INVALID_APPLICATION_IMAGE` / `SIGNATURE_ARTIFACT_REJECTED` | Use the exact approved application digest reference from release evidence. |
| `SIGNATURE_VERIFICATION_FAILED` | Cosign returned failure; inspect signer identity/issuer, signature availability, trust and connectivity locally. |
| `SIGNATURE_PAYLOAD_INVALID_JSON` | Cosign exited successfully but its output was invalid JSON or contained duplicate keys. |
| `SIGNATURE_PAYLOAD_MISMATCH` | Verified output was empty/malformed or did not bind every entry to the approved repository/digest. |
| `SECUREQUOTE_DEPLOYMENT_READ_FAILED` / `DEPLOYMENT_RESPONSE_INVALID_JSON` | Check the trusted context, RBAC, connectivity and API response. |
| `EXPECTED_EXISTING_SECUREQUOTE_DEPLOYMENT` | The existing named Deployment and resourceVersion are required. |
| `SIGNED_HARDENED_IMAGE_REJECTED` | The positive dry run failed; inspect policy readiness and admission logs. |
| `EXPECTED_KYVERNO_DENIAL_NOT_PROVEN` | The negative dry run lacked the required policy-specific Kyverno denial. Generic RBAC/webhook errors do not count. |
| `COMMAND_TIMEOUT` / `COMMAND_UNAVAILABLE` / `COMMAND_RESPONSE_TOO_LARGE` | Check trusted local tools, connectivity and command limits. |
| `ADMISSION_FIXTURE_UNAVAILABLE` / `ADMISSION_FIXTURE_INVALID` | Inspect the reviewed local fixture files. |
| `ADMISSION_VALIDATION_FAILED` | Unexpected failure; investigate locally without publishing exception/credential data. |

The operator reported Cosign **3.1.7** returning the full immutable reference in
`critical.identity.docker-reference` after successful Ubuntu signature verification.
The shared validator now accepts that exact form or the bare approved repository,
while enforcing the exact manifest digest and approved image reference. Certificate
subject/issuer, cryptographic verification and Kyverno checks are unchanged. This
fix does not establish successful live admission; rerun the dry-run helper after
reviewing the corrected checkout.

## Troubleshooting, maintenance and validation boundaries

```bash
kubectl --context="$SQ_CONTEXT" -n kyverno get pods,endpointslices
kubectl --context="$SQ_CONTEXT" -n kyverno logs deployment/kyverno-admission-controller --tail=100
kubectl --context="$SQ_CONTEXT" -n securequote get \
  namespacedvalidatingpolicies,namespacedimagevalidatingpolicies -o yaml
```

Review logs locally; do not publish credentials or unrelated workload data.
Investigate digest/repository, identity, signature format/referrers, trust metadata,
network access and clock failures. Do not switch to Audit/Ignore, remove mandatory
policies or add insecure verification flags to make tests pass. A stronger existing
admission control may reject first; investigate without disabling it.

Disable automatic CD before maintenance. Removing policies, uninstalling Kyverno or
changing webhooks disables a security boundary and requires a separate approved
maintenance plan. Do not delete CRDs/namespaces or modify existing workloads as cleanup.

Offline CLI tests exercise **structural rules**, including namespace exclusion,
init/ephemeral containers and overrides. Pytest mocks the live helper; Helm uses
a supplied Kubernetes version string. Neither proves real signature verification,
API-server admission, webhook outage behavior, Linux CLI execution, VM capacity or
CNI enforcement. Live checks and CD check-only remain required on Ubuntu after
approval. No VM installation, policy enforcement, deployment or timer activation
has been performed. Ignored local results are under `reports/kyverno-validation/`.

Local authoring checks on **2026-12-30**: **395 Pytest tests passed** (including
16 new policy/helper contract tests), **108 structural Kyverno CLI checks passed**,
five policies passed the pinned chart's CRD schemas, and 46 Kubernetes documents
passed the official v1.37.0 reference schemas. Helm 4.3.3 lint/render, Actionlint
1.7.12, Bash syntax, dependency and governance-document checks passed. Existing
security evidence and simulated CI command destinations stayed unchanged. These
results are static/mocked checks, not live signature or admission evidence.
