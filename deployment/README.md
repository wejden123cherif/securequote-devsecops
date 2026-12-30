# Local pull-based CD: installation and operation

The Ubuntu VM polls GitHub; GitHub Actions never receives VM credentials or
executes jobs on it. No runner or private deployment repository is required.
See [architecture and trust model](../docs/continuous-deployment.md).

The required admission policies, pinned Helm values and dry-run validation guide
are in [k8s/kyverno](../k8s/kyverno/README.md). Install and validate them separately
after approval; authoring policy files alone does not satisfy the CD preflight.

**Nothing has been installed or enabled.** Authoring/tests ran on Windows, not
the VM. The Ubuntu 24.04/Kubernetes 1.37/containerd/kernel/monitoring details are
user-reported, not remotely verified. The repository contains initial Kubernetes
manifests and the separately prepared Kyverno phase. No Falco implementation was
found locally; live installation/compatibility of either controller is unverified.
Existing VM workloads must remain untouched.

## Files and bootstrap boundary

| File | Responsibility |
| --- | --- |
| `scripts/deploy.py` | One bounded poll, API/evidence/image/signature checks, admission, rollout, health, state and verified rollback. |
| `rbac.yaml` | Namespace-only Role and binding to certificate identity `securequote-deployer`. Administrator bootstrap, never applied by the agent. |
| `securequote-cd.service` | Non-root oneshot, root-owned code, credentials loaded by Systemd, strict filesystem sandbox and resource/time limits. Numeric ID placeholders must be rendered. |
| `securequote-cd.timer` | Check every 60 seconds while idle; no overlapping active service instances. |
| `tests/test_deployment.py` | Synthetic fixtures and mocked HTTP/Kubernetes/Cosign; no actual deployment. |

Routine CD updates **only the existing Deployment**. An administrator must first
create the namespace, Service, NetworkPolicy and a hardened initial Deployment
using [k8s/README.md](../k8s/README.md). No create/delete/patch permissions, namespace
creation, RBAC maintenance, Secret access, exec, Docker socket or controller
installation is granted to the agent. It reads Pods/ReplicaSets and accesses only
the `securequote` Service health proxy. Namespace read access can reveal workload
metadata; keep unrelated workloads outside this namespace.

## 1. Read-only VM preflight and approval

On the actual VM, inspect existing configuration before making changes:

```bash
uname -a
minikube status
kubectl version
kubectl get nodes -o wide
kubectl -n securequote get deployment,service,networkpolicy
kubectl -n kyverno get deployments
systemctl status securequote-cd.timer securequote-cd.service
```

Use the correct administrator context explicitly if it is not the current one.
Do not restart Minikube, replace the CNI, reinstall monitoring or alter other
namespaces. Existing Falco remains separate runtime detection; CD neither installs
nor claims it. CNI enforcement is still a separate validation requirement.

Required Kyverno contract: applicable Deny/Fail policies named `require-non-root`,
`disallow-privileged`, `require-image-digest`, `restrict-registries`, and
`verify-image-signature`, with actual fail-closed webhook behavior and trusted
SecureQuote signer/issuer. The names must occur in Kyverno's denial response.
The agent tests all five using **server-side dry-run updates** and requires the
approved manifest to pass. If another admission layer rejects first, or actual
policy names/API behavior differ, it stops for review. Do not disable a stronger
control to make these tests pass; adapt the reviewed contract deliberately.
The signature canary uses a nonexistent digest and proves denial on verification
failure, not execution/inspection of a real unsigned image.

**Approval checkpoint:** review these files and proposed Ubuntu commands before
creating accounts, changing live RBAC or installing persistent units. The commands
below are instructions only and have not been executed by this implementation.

## 2. Dedicated Kubernetes credentials: administrator action after approval

Apply only the namespaced bootstrap Role/RoleBinding to the existing namespace:

```bash
kubectl --context=YOUR_ADMIN_CONTEXT -n securequote get role/securequote-deployer rolebinding/securequote-deployer
# If either already exists, inspect ownership before proceeding; do not overwrite unrelated access.
kubectl --context=YOUR_ADMIN_CONTEXT apply --dry-run=server -f deployment/rbac.yaml
kubectl --context=YOUR_ADMIN_CONTEXT apply -f deployment/rbac.yaml
```

Have the administrator issue a separately protected client certificate with
`CN=securequote-deployer`, **no `system:masters` organization/group**, and a
bounded expiry. Use the approved certificate issuance/CSR process; the agent
does not create or approve CSRs. Configure a new, self-contained kubeconfig with
embedded CA/certificate/key. Never copy an administrator's client identity.
Example, using already issued protected files and the actual node API address:

```bash
export MINIKUBE_API_URL="$(kubectl --context=YOUR_ADMIN_CONTEXT config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
export CD_CONFIG=/secure/provisioned/securequote-cd.kubeconfig
kubectl --kubeconfig="$CD_CONFIG" config set-cluster minikube \
  --server="$MINIKUBE_API_URL" --certificate-authority=/secure/provisioned/ca.crt --embed-certs=true
kubectl --kubeconfig="$CD_CONFIG" config set-credentials securequote-deployer \
  --client-certificate=/secure/provisioned/deployer.crt \
  --client-key=/secure/provisioned/deployer.key --embed-certs=true
kubectl --kubeconfig="$CD_CONFIG" config set-context securequote-cd \
  --cluster=minikube --user=securequote-deployer --namespace=securequote
kubectl --kubeconfig="$CD_CONFIG" config use-context securequote-cd
kubectl --kubeconfig="$CD_CONFIG" auth whoami
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i update deployment/securequote
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i create deployments
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i get secrets
kubectl --kubeconfig="$CD_CONFIG" -n monitoring auth can-i get pods
kubectl --kubeconfig="$CD_CONFIG" auth can-i update clusterpolicies.kyverno.io
```

Only the Deployment update should return yes among the access tests above. Stop
on unexpected grants. `auth whoami` must identify `securequote-deployer`; the
agent checks this too. Kubernetes' default authenticated self-review/discovery
permissions are required, not newly granted cluster permissions. Check expiry
and rotate credentials before it. Do not use `insecure-skip-tls-verify`, admin
certificates, static cluster-admin tokens or kubeconfig exec plugins.

## 3. Protect code, tools and GitHub credentials

Use an explicitly reviewed checkout/commit, not an automatically pulled main
checkout. The service never updates its code or downloads scripts/manifests.
Prerequisites: Ubuntu Python 3.12 with venv support, compatible standalone kubectl,
and the reviewed Cosign binary. Verify tool provenance/checksums; reuse the Cosign
pin/checksum in `security/tools.json`. Do not copy a snap launcher as a standalone
kubectl binary. `/secure/verified-tools/` below denotes provisioned verified files.

Create a repository-scoped GitHub credential with **Actions: read**, **Contents:
read** and metadata read only. A GitHub App installation token with external
rotation is an alternative; no token issuance/rotation service is implemented.
The CI `GITHUB_TOKEN` is not available to this VM service. Provision the credential
as a protected file outside Git and terminal history; never pass its value on a
command line. GHCR is public and uses anonymous pull authorization, so no registry
credential is installed. API rate limits/artifact downloads may require the
read-only GitHub credential even for the public repository.

After approval, on the VM:

```bash
sudo useradd --system --user-group --home-dir /var/lib/securequote-cd \
  --shell /usr/sbin/nologin securequote-cd
sudo install -d -o root -g root -m 0755 /opt/securequote-cd/bin /opt/securequote-cd/k8s
sudo install -d -o root -g root -m 0700 /etc/securequote-cd
sudo install -d -o securequote-cd -g securequote-cd -m 0700 /var/lib/securequote-cd
sudo python3 -m venv /opt/securequote-cd/venv
sudo /opt/securequote-cd/venv/bin/python -m pip install --no-cache-dir --only-binary=:all: PyYAML==6.0.5
sudo install -o root -g root -m 0644 scripts/deploy.py /opt/securequote-cd/deploy.py
sudo install -o root -g root -m 0644 k8s/deployment.yaml /opt/securequote-cd/k8s/deployment.yaml
sudo install -o root -g root -m 0755 /secure/verified-tools/kubectl /opt/securequote-cd/bin/kubectl
sudo install -o root -g root -m 0755 /secure/verified-tools/cosign /opt/securequote-cd/bin/cosign
sudo install -o root -g root -m 0600 "$CD_CONFIG" /etc/securequote-cd/kubeconfig
sudo install -o root -g root -m 0600 /secure/provisioned/github-token /etc/securequote-cd/github-token
```

Inspect existing users/paths first; do not overwrite an unrelated installation.
PyYAML reuses the existing project pin. No runtime FastAPI/scanner environment is
needed. The code, tools, venv, manifests and their ancestors must remain root-owned
and not writable by group/others; the agent checks that boundary. The account has
no login shell, sudo grant or Docker group membership. Only its state directory
is writable. Systemd loads credential files into its private credential directory;
the unit contains paths, never token/key values. State/journal administrators
still have sensitive operational access; this is not a defense against root.

## 4. Pin API identities and install units with the timer disabled

Using an administrator/operator's authenticated GitHub CLI **for read-only
metadata**, resolve and verify both numeric IDs; do not invent values:

```bash
export SQ_REPO_ID="$(gh api repos/wejden123cherif/securequote-devsecops --jq .id)"
export SQ_WORKFLOW_ID="$(gh api repos/wejden123cherif/securequote-devsecops/actions/workflows/devsecops.yml --jq .id)"
python3 - <<'PY'
import os, re
from pathlib import Path
unit = Path('deployment/securequote-cd.service').read_text()
for marker, variable in [('REPOSITORY', 'SQ_REPO_ID'), ('WORKFLOW', 'SQ_WORKFLOW_ID')]:
    value = os.environ[variable]
    if not re.fullmatch(r'[1-9][0-9]*', value): raise SystemExit('Invalid numeric identity')
    unit = unit.replace('REPLACE_WITH_' + marker + '_ID', value)
out = Path('reports/cd-install'); out.mkdir(parents=True, exist_ok=True)
(out/'securequote-cd.service').write_text(unit)
command = next(line for line in unit.splitlines() if line.startswith('ExecStart='))
(out/'check-only.conf').write_text('[Service]\nExecStart=\n' + command + ' --check-only\n')
PY
sudo install -o root -g root -m 0644 reports/cd-install/securequote-cd.service /etc/systemd/system/securequote-cd.service
sudo install -o root -g root -m 0644 deployment/securequote-cd.timer /etc/systemd/system/securequote-cd.timer
sudo systemd-analyze verify /etc/systemd/system/securequote-cd.service /etc/systemd/system/securequote-cd.timer
sudo systemctl daemon-reload
```

These are immutable public identity pins, not credentials. Review them against
the expected repository and workflow path; an unexpected rename/ID/path fails
closed. Do not enable the timer yet.

## 5. Manual nonmutating check, then reviewed first deployment

Install a temporary runtime-only override for the first check, preserving the
service sandbox and private credential handling:

```bash
sudo install -d -m 0755 /run/systemd/system/securequote-cd.service.d
sudo install -o root -g root -m 0644 reports/cd-install/check-only.conf \
  /run/systemd/system/securequote-cd.service.d/10-check-only.conf
sudo systemctl daemon-reload
sudo systemctl start securequote-cd.service
sudo journalctl -u securequote-cd.service --since '10 minutes ago' --no-pager
```

Require `READY_FOR_REVIEW` with the expected run/commit/digest. `NO_ELIGIBLE_RELEASE`
means no current-head successful push release, not deployment readiness. Missing
Kyverno or rejected canaries stops here. Do not enable a controller or bypass a
policy merely to make this agent pass.

**Review/approval checkpoint before a live update:** remove only the temporary
override, then run one authorized deployment and inspect its evidence:

```bash
sudo rm /run/systemd/system/securequote-cd.service.d/10-check-only.conf
sudo systemctl daemon-reload
sudo systemctl start securequote-cd.service
sudo journalctl -u securequote-cd.service --since '10 minutes ago' --no-pager
sudo ls -l /var/lib/securequote-cd/evidence
```

Require `DEPLOYED`/`ALREADY_DEPLOYED`, verified digest, two ready owned replicas
and healthy Service response. Only **after reviewing that real result and
approving automatic deployment**:

```bash
sudo systemctl enable --now securequote-cd.timer
systemctl list-timers securequote-cd.timer
```

The timer polls every 60 seconds when the service is not already active. An
inactive-based 60-second fallback re-arms after long runs. Long runs do not
overlap; Linux nonblocking flock also excludes manual concurrent
invocations. HTTP reads retry at most three times with bounded backoff; later
timer activations retry preflight/network errors. A failed live release is
recorded and requires review rather than repeated automatic mutation.

## Operations, rollback and disabling

Evidence: `/var/lib/securequote-cd/state.json` and timestamped JSON under
`evidence/`, plus sanitized journal output. Records contain CI identity,
artifact/digest association, signature result, status, health/rollout and rollback
outcomes; no tokens, certificate keys, signed download URLs or raw command logs.
Set a reviewed retention/export policy and disk limits externally; no immutable
archive or automatic evidence-deletion job is installed. Monitor service failures,
disk space and credential expiry. No alert notification integration is claimed.

On failed rollout, only a previously successful locally recorded release can be
rolled back, after fresh CI/artifact/manifest/Cosign/admission verification. A
changed live Deployment, expired/missing evidence or failed verification stops
rollback for human review. The newest attempted run's high-water mark remains,
preventing a later poll from downgrading to an older release. Interrupted intent
is recovered before considering new work. First deployment has no automatic
trusted rollback target. Do not substitute `kubectl rollout undo` without
verifying the target release. A safe planned rollback is normally a reviewed
main revert with a **new passing CI push run**.

For an explicitly reviewed retry of a failed run, stop the timer, create the
same runtime override as above with `--retry-failed` instead of `--check-only`,
start once, inspect results, then remove that exact override before re-enabling.
Do not delete/edit the state or lower its high-water mark to force a downgrade.

```bash
sudo systemctl disable --now securequote-cd.timer
# If a deployment is active, normally let it finish; stopping may leave pending intent.
sudo systemctl status securequote-cd.service
```

Troubleshooting: check error codes and the matching run/artifact rather than
printing credential files or signed URLs. `REQUIRED_JOB_FAILED`, stale/main-head
errors and missing artifacts require a new eligible/reviewed run. Signature/OCI
errors must never be bypassed. Admission errors require the administrator to
check actual policy names/Enforce behavior. Runtime-digest errors may mean the
runtime exposes only a config ID: that is not proof of the approved manifest
digest, so deployment fails for investigation. Health proxy access depends on
the VM API/networking; do not add broad exec or cluster-admin permissions.

## Cosign payload compatibility

During Ubuntu validation, the operator reported that **Cosign 3.1.7** successfully
verified the approved image but returned its full `repository@sha256:digest` in
`critical.identity.docker-reference`. The original local payload check accepted
only the bare repository, so it rejected otherwise verified output before CD
could continue. This was a local output-compatibility bug, not evidence that
cryptographic verification or Kyverno admission had failed.

`validate_signature_payload()` now accepts **only** the exact approved repository
or the exact approved immutable image reference. It first validates the approved
image reference and still requires an exact `critical.image.docker-manifest-digest`
match in **every** signature entry. Empty or malformed structures fail with a
controlled error. Certificate subject, OIDC issuer, Cosign execution/exit checks,
release evidence association and all deployment/security gates are unchanged.

The same validator checks archived release evidence, fresh agent verification and
the manual admission helper. Regression tests cover both representations through
these paths, wrong repositories/digests and malformed payloads. The helper now
distinguishes verification failure from `SIGNATURE_PAYLOAD_INVALID_JSON` and
`SIGNATURE_PAYLOAD_MISMATCH`, using sanitized allowlisted diagnostics. See the
[admission diagnostic reference](../k8s/kyverno/README.md#diagnostic-codes).

Changing the checkout does not update the protected installed
`/opt/securequote-cd/deploy.py`. Updating that reviewed copy, running check-only and
re-enabling a timer require the existing operator/approval procedure; preserve
state and credentials. No installed copy, service or cluster was changed here.
The operator's successful Cosign verification has not been independently replayed
by these local mocked tests, nor does it establish a successful deployment.

Local regression validation on **2026-12-30**: **449 tests passed** (54 added
cases/parameter combinations), including a focused **142-test** CD/admission run.
Actionlint, dependency consistency and governance-document checks passed. See
[validation evidence](../security/local-validation.md#cosign-payload-compatibility-fix--2026-12-30)
for the boundary between local tests and the operator-reported live observation.

## Uninstall after review

Disable the timer and let active work finish first. Remove only the installed
unit files and temporary override created above, then reload Systemd. Remove
`deployment/rbac.yaml` with the administrator context **only if these are the
dedicated binding/Role from this installation**. This removes agent access, not
the application. Revoke the GitHub credential through its issuer. Removing this
RoleBinding removes application authorization; a Kubernetes client certificate
can remain valid until expiry because per-certificate revocation is not supported.
Use short-lived certificates and an administrator-approved lifecycle; deleting
a key file alone does not revoke the certificate. See [Kubernetes authentication](https://kubernetes.io/docs/reference/access-authn-authz/authentication/).

```bash
sudo systemctl disable --now securequote-cd.timer
sudo systemctl stop securequote-cd.service
sudo rm /etc/systemd/system/securequote-cd.timer /etc/systemd/system/securequote-cd.service
sudo systemctl daemon-reload
kubectl --context=YOUR_ADMIN_CONTEXT delete -f deployment/rbac.yaml
```

Archive required evidence before an administrator removes the dedicated code,
credential/state directories and OS account. No broad recursive deletion or
namespace/workload deletion is part of this procedure.

## Validation boundary

Tests and static unit/RBAC checks are local only. No actual GitHub release was
selected, image verified, Kyverno/Falco installed, VM accessed, unit enabled,
RBAC applied, rollout executed or rollback performed during implementation.
Native Systemd and Linux flock integration require validation on the VM after
approval; a mocked Windows test is not operating evidence.

Local validation on **2026-12-30**: **379 tests passed** (72 CD cases), no failures,
errors or skips. Both RBAC documents passed official Kubernetes v1.35 reference
schema checks; this is not validation against the reported VM's v1.37 API.
Actionlint 1.7.12, `pip check`, generated governance-table checks, guide Bash/Python
syntax and whitespace checks passed. Simulated CI command files and existing
security reports stayed unchanged. Detailed ignored evidence is under
`reports/deployment-validation/`; no native Systemd/VM validation is claimed.
