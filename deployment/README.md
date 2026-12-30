# Local pull-based CD: installation and operation

The Ubuntu VM polls GitHub; GitHub Actions never receives VM credentials or
executes jobs on it. No runner or private deployment repository is required.
See [architecture and trust model](../docs/continuous-deployment.md).

The required admission policies, pinned Helm values and dry-run validation guide
are in [k8s/kyverno](../k8s/kyverno/README.md). Install and validate them separately
after approval; authoring policy files alone does not satisfy the CD preflight.

**No installation or live change was performed by this implementation.** The
operator reports 11 passing Kyverno tests, successful release/signature checks,
an updated Deployment and two ready replicas, followed by proxy health failure.
These Ubuntu/Minikube results have not been independently replayed here. Source
and tests were inspected on Windows. No Falco implementation was found locally.
Existing VM workloads must remain untouched.

## Files and bootstrap boundary

| File | Responsibility |
| --- | --- |
| `scripts/deploy.py` | One bounded poll, release/security/runtime checks, verified rollback and durable GitHub Deployments reporting. |
| `rbac.yaml` | Namespace-only Role and binding to certificate identity `securequote-deployer`. Administrator bootstrap, never applied by the agent. |
| `securequote-cd.service` | Non-root oneshot, root-owned code, credentials loaded by Systemd, strict filesystem sandbox and resource/time limits. Numeric ID placeholders must be rendered. |
| `securequote-cd.timer` | Check every 60 seconds while idle; no overlapping active service instances. |
| `tests/test_deployment.py` | Synthetic fixtures and mocked HTTP/Kubernetes/Cosign; no actual deployment. |

Routine CD updates **only the existing Deployment**. An administrator must first
create the namespace, Service, NetworkPolicy and a hardened initial Deployment
using [k8s/README.md](../k8s/README.md). No create/delete/patch permissions, namespace
creation, RBAC maintenance, Secret access, exec, Docker socket or controller
installation is granted to the agent. It reads Pods/ReplicaSets and accesses only
the `securequote` Service and `securequote:http` Service proxy. Namespace read
access can reveal workload metadata; keep unrelated workloads outside this namespace.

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
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i get services/securequote
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i get services/securequote:http --subresource=proxy
# These proxy targets and the following operations must remain unauthorized.
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i get services/securequote --subresource=proxy
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i get services/other:http --subresource=proxy
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i create deployments
kubectl --kubeconfig="$CD_CONFIG" -n securequote auth can-i get secrets
kubectl --kubeconfig="$CD_CONFIG" -n monitoring auth can-i get pods
kubectl --kubeconfig="$CD_CONFIG" auth can-i update clusterpolicies.kyverno.io
```

Only the Deployment update, named Service read and `securequote:http` proxy read
should return yes among the access tests above; the remaining tests must say no.
The bare Service and its port-qualified proxy are distinct RBAC resource names,
so their `get` grants are separate. Stop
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

Use the existing repository-scoped credential with **Actions: read**, **Contents:
read**, **Metadata: read**, and **Deployments: read and write**. The last permission
is new: it reports CD outcomes; it grants no Contents write or Issues write.
Do not create a second agent credential. A GitHub App installation token with external
rotation is an alternative; no token issuance/rotation service is implemented.
The CI `GITHUB_TOKEN` is not available to this VM service. Provision the credential
as a protected file outside Git and terminal history; never pass its value on a
command line. GHCR is public and uses anonymous pull authorization, so no registry
credential is installed. API rate limits/artifact downloads may require the
GitHub credential even for the public repository.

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
invocations. GitHub/registry HTTP reads retry at most three times with bounded backoff; later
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

## Named Service proxy health correction

The operator reported an approved deployment with two ready Pods and ready
EndpointSlice addresses, but the unqualified proxy returned `ServiceUnavailable`.
The Service exposes the named port **`http`**. The explicit proxy request then
returned Forbidden because the old combined RBAC rule allowed only the bare
resource name. These are distinct routing and authorization problems; readiness
alone does not prove application health.

The agent now verifies the `http` TCP port on 8000 and requests exactly:

```text
/api/v1/namespaces/securequote/services/securequote:http/proxy/health
```

RBAC grants `get` separately on `services` named `securequote` and `services/proxy`
named `securequote:http`. No wildcard, extra service/port, EndpointSlice access or
cluster role is granted. Kubernetes RBAC limits the proxy resource, not its URL
suffix; the agent requests only `/health`. Its identity preflight checks both exact
permissions before release selection, recovery or deployment can proceed.
See [Service proxy URL formats](https://kubernetes.io/docs/tasks/access-application-cluster/access-cluster-services/#manually-constructing-apiserver-proxy-urls)
and [authorization subresource checks](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/).

Only nonzero proxy responses containing Kubernetes `(ServiceUnavailable)` are
retried: **four attempts**, with **1/2/4-second** delays, 5-second request timeouts
and 10-second process limits. Those process budgets total 40 seconds plus 7 seconds
of delays, excluding process cleanup/scheduling overhead. Forbidden/Unauthorized,
other request errors, malformed JSON and anything other than the exact healthy
body fail immediately. There is no fallback to the bare proxy, Pod exec, public
port or skipped health check. Replica, image digest, ownership, hardening and
final Deployment UID/generation checks remain mandatory.

Sanitized error codes distinguish `SERVICE_READ_AUTHORIZATION_REQUIRED`,
`SERVICE_PROXY_AUTHORIZATION_REQUIRED`, `HEALTH_PROXY_FORBIDDEN`,
`HEALTH_PROXY_UNAUTHORIZED`, `HEALTH_PROXY_REQUEST_FAILED`,
`HEALTH_PROXY_UNAVAILABLE` (retry exhaustion) and `HEALTH_CHECK_FAILED`.
Raw command responses are not copied into deployment evidence. Health failure
still records the failed release and permits only the original freshly approved,
signature/admission-verified rollback target.

### Update the installed agent and reviewed RBAC on Ubuntu

**Operator approval is required before executing these changes.** Run from the
reviewed checkout with the corrected files, one command at a time. These commands
have not been executed here. Keep the timer disabled throughout the update/review.

```bash
export SQ_ADMIN_CONTEXT=minikube  # Confirm the actual administrator context first.
sudo systemctl disable --now securequote-cd.timer
systemctl show securequote-cd.service --property=ActiveState --property=SubState
```

If the service is active/activating/deactivating, **wait for it to finish before
continuing**; do not interrupt an in-flight rollout. Inspect existing drop-ins and
confirm ownership of the installed files and named Role/RoleBinding. Do not
overwrite an unrelated installation.

```bash
mkdir -p reports/cd-health-fix
kubectl --context="$SQ_ADMIN_CONTEXT" -n securequote \
  get role/securequote-deployer rolebinding/securequote-deployer -o yaml \
  > reports/cd-health-fix/rbac-before.yaml
kubectl --context="$SQ_ADMIN_CONTEXT" apply --dry-run=server --validate=strict \
  -f deployment/rbac.yaml
kubectl --context="$SQ_ADMIN_CONTEXT" apply --validate=strict -f deployment/rbac.yaml
sudo install -o root -g root -m 0644 scripts/deploy.py /opt/securequote-cd/deploy.py
sha256sum scripts/deploy.py
sudo sha256sum /opt/securequote-cd/deploy.py
```

Require matching source/installed checksums. Credentials, state, manifests, service
definitions and other workloads are unchanged by these commands. The following
operator commands use sudo only to read the protected kubeconfig; API requests
still authenticate as the deployment certificate identity, **not** as the cluster
administrator. Require `securequote-deployer`, then yes/yes/no and the exact
`{"status":"healthy"}` response. A denied `can-i` intentionally exits nonzero.

```bash
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote auth whoami
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote auth can-i get services/securequote
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote auth can-i get services/securequote:http --subresource=proxy
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote auth can-i get services/other:http --subresource=proxy
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote get \
  --raw='/api/v1/namespaces/securequote/services/securequote:http/proxy/health' --request-timeout=5s
```

Review the existing deployment evidence before retrying. **Do not delete/edit
`state.json`, failed/pending markers or the high-water mark.** Use the check-only
runtime override procedure above. If the same release is recorded as failed,
an explicitly reviewed retry requires `--check-only --retry-failed` for that
nonmutating check. Check-only preserves the failed marker and validates the
original CI/Cosign/Kyverno gates plus authorization; the separate proxy command
above tests application health.

After approving one live agent run, use the documented runtime override with
`--retry-failed` only. An already deployed matching digest is accepted only after
full runtime and named-proxy health verification; it can then report
`ALREADY_DEPLOYED`. Remove only that temporary override after the run, reload
Systemd, inspect evidence and request separate timer re-enablement approval.
First deployments/rollbacks still follow the existing gates; do not force a tag,
clear state or manually undo to an unverified image. Local tests cannot establish
that these instructions succeeded on the VM.

Local validation on **2026-12-30**: **472 tests passed** (23 additional cases),
including **165 focused CD/admission tests**. Both RBAC documents passed the
official Kubernetes v1.37.0 reference schema, and the guide passed syntax checks.
See [local evidence](../security/local-validation.md#named-service-proxy-health-fix--2026-12-30).

## Final integration upgrade and feedback verification

These are **operator commands for an approved maintenance window**, not commands
executed by this implementation. They supersede the earlier health-only upgrade
sequence. First review the [reporting lifecycle and limitations](../docs/continuous-deployment.md#github-feedback-loop).
The reviewed changes must already be available on origin/main. Keep the existing
certificate, credential files, installed numeric pins and all deployment state.
No unit/template/tool/dependency change is needed for this upgrade.

1. On Ubuntu, stop the timer and wait for the oneshot to finish. Confirm no other
   operator is running the agent. Do not kill an active rollout.

```bash
sudo systemctl disable --now securequote-cd.timer
systemctl show securequote-cd.service --property=ActiveState --property=SubState
cd ~/projects/securequote-devsecops
git status --short
```

2. Require a clean checkout, review incoming changes, and pull without creating a
   local merge. Stop if Git reports divergence or unexpected files.

```bash
git switch main
git fetch origin main
git log --oneline HEAD..origin/main
git diff HEAD..origin/main -- scripts/deploy.py deployment/rbac.yaml
git pull --ff-only origin main
```

3. Confirm the administrator context and ownership of the existing named Role and
   binding. Back up only those resources; apply the reviewed restriction.

```bash
export SQ_ADMIN_CONTEXT=minikube
kubectl config get-contexts "$SQ_ADMIN_CONTEXT"
mkdir -p reports/cd-upgrade
kubectl --context="$SQ_ADMIN_CONTEXT" -n securequote \
  get role/securequote-deployer rolebinding/securequote-deployer -o yaml \
  > reports/cd-upgrade/rbac-before.yaml
kubectl --context="$SQ_ADMIN_CONTEXT" apply --dry-run=server --validate=strict -f deployment/rbac.yaml
kubectl --context="$SQ_ADMIN_CONTEXT" apply --validate=strict -f deployment/rbac.yaml
```

4. Give the **existing** repository-scoped fine-grained token Deployments
   read/write in GitHub settings, retaining Actions/Contents/Metadata read. If
   GitHub requires rotation, provision the replacement through the existing
   protected file procedure; never print it, put it in an argument, Git or unit.
   Reinstall the reviewed code and compare both checksums.

```bash
sudo install -o root -g root -m 0644 scripts/deploy.py /opt/securequote-cd/deploy.py
sha256sum scripts/deploy.py
sudo sha256sum /opt/securequote-cd/deploy.py
```

5. The installed unit remains unchanged. Review existing drop-ins with
   `systemctl cat securequote-cd.service`; do not overwrite unrelated overrides.
   A temporary runtime override is needed only for the check-only/reviewed retry
   below. It preserves the unit's sandbox and LoadCredential handling.

6. Test the actual deployment certificate identity. Sudo here reads the protected
   kubeconfig; Kubernetes still sees `securequote-deployer`. Expect that identity,
   yes/yes/no, and exactly `{"status":"healthy"}`. A negative can-i exits nonzero.

```bash
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote auth whoami
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote auth can-i get services/securequote
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote auth can-i get services/securequote:http --subresource=proxy
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote auth can-i get services/other:http --subresource=proxy
sudo /opt/securequote-cd/bin/kubectl --kubeconfig=/etc/securequote-cd/kubeconfig \
  --context=securequote-cd -n securequote get \
  --raw='/api/v1/namespaces/securequote/services/securequote:http/proxy/health' --request-timeout=5s
```

7. Generate overrides from the **installed pinned** ExecStart, not unrendered
   repository placeholders. Inspect state privately first. If it contains a
   pending deployment, stop here for the existing recovery procedure: check-only
   intentionally refuses recovery. Set `SQ_REVIEWED_RETRY=1` only after reviewing
   the failure for this same release; otherwise leave it zero.

```bash
export SQ_REVIEWED_RETRY=0
python3 - <<'PY'
import os
from pathlib import Path
unit = Path('/etc/systemd/system/securequote-cd.service').read_text()
commands = [line for line in unit.splitlines() if line.startswith('ExecStart=')]
if len(commands) != 1 or 'REPLACE_WITH_' in commands[0]:
    raise SystemExit('Review installed unit and numeric identity pins')
command = commands[0]
if not command.startswith('ExecStart=/opt/securequote-cd/venv/bin/python -I -B /opt/securequote-cd/deploy.py '):
    raise SystemExit('Unexpected installed command; review manually')
if '--check-only' in command or '--retry-failed' in command:
    raise SystemExit('Review existing command overrides first')
retry = os.environ['SQ_REVIEWED_RETRY']
if retry not in {'0', '1'}: raise SystemExit('Invalid retry selection')
suffix = ' --retry-failed' if retry == '1' else ''
out = Path('reports/cd-upgrade'); out.mkdir(parents=True, exist_ok=True)
(out/'check-only.conf').write_text('[Service]\nExecStart=\n' + command + ' --check-only' + suffix + '\n')
(out/'live.conf').write_text('[Service]\nExecStart=\n' + command + suffix + '\n')
PY
sudo install -d -m 0755 /run/systemd/system/securequote-cd.service.d
sudo install -o root -g root -m 0644 reports/cd-upgrade/check-only.conf \
  /run/systemd/system/securequote-cd.service.d/20-upgrade-review.conf
sudo systemctl daemon-reload
sudo systemctl start securequote-cd.service
sudo journalctl -u securequote-cd.service --since '10 minutes ago' --no-pager
```

Require READY_FOR_REVIEW for the expected run/commit/digest. Check-only creates
local evidence but no GitHub Deployment, no outbox delivery and no persisted
Kubernetes changes. A reporting write permission cannot be validated by this mode.

8. After reviewing that result and approving one real run, replace only this
   temporary override. A matching healthy digest returns ALREADY_DEPLOYED; a new
   eligible digest must pass the complete rollout/runtime/health checks. Failed
   CI or a main HEAD without a successful release is not eligible.

```bash
sudo install -o root -g root -m 0644 reports/cd-upgrade/live.conf \
  /run/systemd/system/securequote-cd.service.d/20-upgrade-review.conf
sudo systemctl daemon-reload
sudo systemctl start securequote-cd.service
sudo journalctl -u securequote-cd.service --since '10 minutes ago' --no-pager
sudo python3 - <<'PY'
import json
from pathlib import Path
paths = sorted(Path('/var/lib/securequote-cd/evidence').glob('*.json'))
if not paths: raise SystemExit('No deployment evidence')
record = json.loads(paths[-1].read_text())
print(json.dumps({k: record.get(k) for k in ('timestamp', 'status', 'release', 'health', 'github_deployments')}, indent=2))
PY
```

9. Using the operator's already authenticated `gh` for **read-only** inspection,
   select the deployment ID from that evidence, not merely the newest timestamp.
   Compare its SHA, minikube environment, run/digest payload and terminal state.
   No agent credential is printed or copied into the shell.

```bash
read -r -p 'Deployment ID from local evidence: ' SQ_DEPLOYMENT_ID
[[ "$SQ_DEPLOYMENT_ID" =~ ^[1-9][0-9]*$ ]] || { echo 'Invalid deployment ID'; exit 1; }
gh api "repos/wejden123cherif/securequote-devsecops/deployments/$SQ_DEPLOYMENT_ID" \
  --jq '{id,sha,environment,payload}'
gh api "repos/wejden123cherif/securequote-devsecops/deployments/$SQ_DEPLOYMENT_ID/statuses?per_page=100" \
  --jq '.[0] | {state,description,log_url,created_at}'
```

Require local rollout/health PASS **and** GitHub success. If reporting is PENDING,
inspect its sanitized error separately: permission/rate/network failures do not
mean a healthy rollout failed. Subsequent manual/timer polls retry definite
rejections and reconcile uncertain requests without rewriting a healthy workload.
`REPORT_CREATE_UNCERTAIN_REQUIRES_REVIEW` / `REPORT_STATUS_UNCERTAIN_REQUIRES_REVIEW`
hold ambiguous writes until their exact remote record becomes visible. If none
appears, preserve state/evidence and stop for operator review; no unsafe reset or
blind retry override is provided. A deleted remote record or payload mismatch
also requires review. Do not delete/edit state.json or fabricate a success.

10. Remove only the temporary upgrade override. After separately approving
    automatic operation, enable the timer and inspect its first cycles.

```bash
sudo rm /run/systemd/system/securequote-cd.service.d/20-upgrade-review.conf
sudo systemctl daemon-reload
sudo systemctl enable --now securequote-cd.timer
systemctl list-timers securequote-cd.timer
sudo journalctl -u securequote-cd.service --since '5 minutes ago' --no-pager
```

11. From Windows, make a reviewed harmless application version change to produce
    different image content. An empty commit may reuse the same digest and
    correctly produce ALREADY_DEPLOYED, rather than a new rollout.

```powershell
git status --short
git switch main
git pull --ff-only origin main
git switch -c demo/cd-feedback-validation
code app/__init__.py
# Update only the existing application version, review, and save.
.\.venv\Scripts\python.exe -m pytest -q
git diff --check
git diff -- app/__init__.py
git add app/__init__.py
git commit -m "Demonstrate verified automatic CD feedback"
git push -u origin demo/cd-feedback-validation
gh pr create --base main --title "Demonstrate CD feedback" --body "Reviewed application version change to validate signed-image pull-based CD."
```

Review/merge through the normal main-branch process after checks pass; no force
push or bypass. After the **main push** workflow succeeds and publishes/signs,
allow the next idle timer cycle (nominally 60 seconds), then repeat Ubuntu evidence,
runtime/health and exact GitHub deployment-ID checks above. The new SHA/run/digest
must agree. A failed gate must produce no eligible new deployment. Deployment
interfaces display CD status; the completed Actions run gains no extra job.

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
