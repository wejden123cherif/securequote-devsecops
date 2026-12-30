# SecureQuote: first Minikube deployment

Manual deployment to the existing Ubuntu VM's single-node Minikube only. Run
commands from the repository root. Nothing here builds an image, installs a CNI,
configures a runner, changes CI or deploys automatically.

The separate [Kyverno phase](kyverno/README.md) adds reviewed namespace-scoped
admission controls and signed-image dry-run tests. Follow its approval checkpoints
before installing a controller or enabling enforcement.

## Files and design

| File | Purpose |
| --- | --- |
| `namespace.yaml` | Creates the dedicated `securequote` namespace; stop if it already exists under another owner. |
| `deployment.yaml` | Two digest-pinned replicas; consistent selectors, rolling updates, probes, resources and security contexts. It is a template until rendered. |
| `service.yaml` | ClusterIP on TCP 8000, selecting the API pods and forwarding to container port 8000. No NodePort, LoadBalancer or Ingress. |
| `networkpolicy.yaml` | Selects only SecureQuote API pods. Allows TCP 8000 from same-namespace pods labeled `securequote-client=true`; denies other pod ingress and all initiated egress. |

Verified in source: Uvicorn binds `0.0.0.0:8000`; `/health` returns
`{"status":"healthy"}`; the image runs as UID/GID 10001. The API is stateless,
has no database or external API calls, logs to stdout, and needs no writable
directory. The image disables bytecode writes; no temporary volume is added.

Pod settings enforce non-root UID/GID 10001, RuntimeDefault seccomp, no host
network/PID/IPC namespaces and no automatic service-account token mount. Container
settings prohibit privilege escalation/privileged mode, drop ALL capabilities
and make the root filesystem read-only. There are no host ports, hostPath,
credentials, RBAC grants or storage volumes. No dedicated ServiceAccount is
needed: the default account's token is not mounted.

Each replica requests 100m CPU/128Mi RAM and is limited to 500m/256Mi. Initial
values require observation on the VM, not a capacity guarantee. Rollout permits
one surge pod and zero unavailable pods: reserve room for **three** pods
(300m CPU/384Mi requested, up to 1500m/768Mi limits) plus Minikube/system workloads.
Two replicas on **one node are not true high availability**: node/VM/control-plane
failure affects both. No anti-affinity rule prevents their co-location.

Readiness starts after 3 seconds and removes unhealthy pods from service
endpoints; liveness starts after 15 seconds and restarts persistently unhealthy
containers. Both GET `/health` on 8000 with a 2-second timeout. Five seconds of
readiness stability precedes rollout progress. Tune delays if measured startup
is slower. Kubernetes uses these probes, not the Dockerfile HEALTHCHECK.

## 1. Inspect the existing VM cluster

Requires configured kubectl, Python 3, and an approved GHCR image pullable by
the Minikube node. Use a kubectl version compatible with the server. Substitute
the real context/profile names if they differ; do not create/restart the cluster.

```bash
export KUBE_CONTEXT=minikube
k() { kubectl --context="$KUBE_CONTEXT" "$@"; }
minikube status -p minikube
k version
k get nodes -o wide
k -n kube-system get daemonsets
k get namespace securequote
```

The last command must show **NotFound** for a first installation. If the namespace
exists, stop and inspect ownership; do not relabel/delete it or apply these
resources over unrelated workloads. Stop on connectivity/authorization failures.
Inspect the installed CNI and its policy configuration without changing it.
Policy object acceptance alone does not prove enforcement. If the plugin lacks
NetworkPolicy support, record the gap; do not replace the CNI on this cluster.

## 2. Select an approved release and render

No usable local verified release digest was found when these files were created.
`REPLACE_WITH_APPROVED_DIGEST` is deliberately **not a deployable digest**. Never
use `latest`, an unreviewed tag, the Dockerfile base-image digest, a local config
ID or a vulnerable demonstration build. Use the immutable GHCR manifest digest
from an eligible successful main release, with passing mandatory gate and
`SIGNED_AND_VERIFIED` release evidence. Human release approval remains necessary.

Download that run's `release-verification-ATTEMPT` artifact through GitHub's UI
and extract it, or use the existing GitHub CLI if installed/authenticated:

```bash
export RUN_ID='REPLACE_WITH_APPROVED_MAIN_RUN_ID'
export RUN_ATTEMPT='REPLACE_WITH_RUN_ATTEMPT'
export RELEASE_DIR="reports/k8s-release/$RUN_ID/$RUN_ATTEMPT"
gh run download "$RUN_ID" --repo wejden123cherif/securequote-devsecops \
  --name "release-verification-$RUN_ATTEMPT" --dir "$RELEASE_DIR"
```

After reviewing the run/gate, verify the evidence inventory and render into ignored
`reports/`, leaving the committed template unchanged. This uses the repository's
existing checksum helper; no new Python dependencies are needed for rendering.

```bash
python3 - <<'PY'
import json, os, re
from pathlib import Path
from scripts.evidence import verify_checksums
folder = Path(os.environ['RELEASE_DIR'])
verify_checksums(folder)
read = lambda name: json.loads((folder / name).read_text())
status, release = read('status.json'), read('publication.json')
assert status['job'] == 'release' and status['decision'] == 'PASS'
control = status['controls']['publish-sign-verify']
assert control['status'] == 'PASS' and release['state'] == 'SIGNED_AND_VERIFIED'
assert status['context'] == release['context']
assert release['context']['event'] == 'push'
assert release['context']['ref'] == 'refs/heads/main'
assert release['context']['run_id'] == os.environ['RUN_ID']
assert release['context']['run_attempt'] == os.environ['RUN_ATTEMPT']
assert control['image_id'] == release['image_id']
assert all(release[k] == 'PASS' for k in
           ('publication_status', 'signing_status', 'verification_status'))
assert read('cosign-verification.json')
image = release['digest_reference']
prefix = 'ghcr.io/wejden123cherif/securequote-devsecops@sha256:'
assert re.fullmatch(re.escape(prefix) + '[0-9a-f]{64}', image)
template = Path('k8s/deployment.yaml').read_text()
assert template.count('REPLACE_WITH_APPROVED_DIGEST') == 1
output = Path('reports/k8s/deployment.yaml')
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(template.replace('REPLACE_WITH_APPROVED_DIGEST', image.split(':')[-1]))
print('Rendered approved candidate:', image)
PY
export APP_IMAGE="$(python3 -c 'import json,os; from pathlib import Path; print(json.loads((Path(os.environ["RELEASE_DIR"])/"publication.json").read_text())["digest_reference"])')"
```

Checksums verify bytes against a manifest, not independent authenticity. With the
existing approved Cosign CLI, verify the registry digest before deployment:

```bash
cosign verify --certificate-identity \
  'https://github.com/wejden123cherif/securequote-devsecops/.github/workflows/devsecops.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "$APP_IMAGE"
```

Stop if evidence is missing, verification fails or release approval is unclear.
Pullability/package visibility and node architecture are unverified here. If GHCR
is private, arrange an authorized namespaced pull credential and a reviewed
`imagePullSecrets` reference separately; no token/Secret is embedded or created
by these manifests. Do not make the package public merely to fix a pull failure.

## 3. Validate and apply manually

Server dry-run checks the actual VM API/admission rules but cannot prove image
pulls, scheduling, probe behavior or NetworkPolicy enforcement. It was not run
during authoring. The namespace must exist before dry-running its child objects.

```bash
k apply --dry-run=server --validate=strict -f k8s/namespace.yaml
# Proceed only after confirming the namespace is new and this phase is approved.
k apply -f k8s/namespace.yaml
k apply --dry-run=server --validate=strict \
  -f k8s/networkpolicy.yaml -f k8s/service.yaml -f reports/k8s/deployment.yaml
# Review dry-run output; create policy before starting application pods.
k apply -f k8s/networkpolicy.yaml
k apply -f k8s/service.yaml
k apply -f reports/k8s/deployment.yaml
k -n securequote rollout status deployment/securequote --timeout=180s
k -n securequote get pods,service,endpointslices -o wide
```

Do not use `kubectl apply -f k8s/`: it includes the unresolved template.
Image pulls happen through the node runtime, not pod egress. Health probes from
the resident node and responses to permitted requests are compatible with the
policy model; verify probes on the actual CNI. Namespace isolation/labels are
not authentication: users allowed to create/label pods can acquire the client
label. Other matching policies are additive and can broaden access.

## 4. Local access, UID/GID and logs

```bash
k -n securequote port-forward --address 127.0.0.1 service/securequote 8001:8000
```

In another terminal **on the Ubuntu VM**:

```bash
curl --fail --show-error http://127.0.0.1:8001/health
# Expected: {"status":"healthy"}
curl --fail --show-error http://127.0.0.1:8001/
```

Port-forward selects one backend pod, not a load-balancing/NetworkPolicy test.
Stop it with Ctrl+C; reconnect after its selected pod restarts. For workstation
access use an SSH localhost tunnel to the VM, keeping both listeners local.

```bash
for pod in $(k -n securequote get pods -l app.kubernetes.io/name=securequote -o name); do
  k -n securequote exec "$pod" -- python -c \
    'import os; print("UID/GID", os.getuid(), os.getgid()); assert os.getuid() == os.getgid() == 10001'
done
k -n securequote logs -l app.kubernetes.io/name=securequote --all-containers=true --tail=100 --prefix
k -n securequote describe deployment securequote
```

## 5. Test policy enforcement, if supported

These optional manual tests create one temporary pod **only in securequote**,
using the same approved image/Python. Its different labels keep it outside the
API policy. Strategic overrides retain kubectl's generated container image and
command while adding hardening. No separate test image or registry build.

```bash
k -n securequote run sq-network-test --image="$APP_IMAGE" --restart=Never \
  --labels=securequote-client=true --override-type=strategic \
  --overrides='{
    "apiVersion":"v1",
    "spec":{
      "automountServiceAccountToken":false,
      "securityContext":{"runAsNonRoot":true,"runAsUser":10001,"runAsGroup":10001,"seccompProfile":{"type":"RuntimeDefault"}},
      "containers":[{
        "name":"sq-network-test",
        "securityContext":{"allowPrivilegeEscalation":false,"privileged":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},
        "resources":{"requests":{"cpu":"10m","memory":"32Mi"},"limits":{"cpu":"100m","memory":"64Mi"}}
      }]
    }
  }' \
  --command -- python -m http.server 8000 --bind 0.0.0.0
k -n securequote wait --for=condition=Ready pod/sq-network-test --timeout=120s
APP_POD="$(k -n securequote get pods -l app.kubernetes.io/name=securequote -o jsonpath='{.items[0].metadata.name}')"
POD_IP="$(k -n securequote get pod "$APP_POD" -o jsonpath='{.status.podIP}')"
CLIENT_IP="$(k -n securequote get pod sq-network-test -o jsonpath='{.status.podIP}')"
HTTP_CHECK='import sys,urllib.request; print(urllib.request.urlopen(sys.argv[1],timeout=3).status)'
k -n securequote exec sq-network-test -- python -c "$HTTP_CHECK" "http://$POD_IP:8000/health"
# Expect 200. Remove permission, allow CNI propagation, then make a NEW request:
k -n securequote label pod sq-network-test securequote-client-
k -n securequote exec sq-network-test -- python -c "$HTTP_CHECK" "http://$POD_IP:8000/health"
# Expect a timeout/denial. Restore and confirm 200 again:
k -n securequote label pod sq-network-test securequote-client=true
k -n securequote exec sq-network-test -- python -c "$HTTP_CHECK" "http://$POD_IP:8000/health"
# Confirm the test server works, then test API-initiated egress to that server:
k -n securequote exec sq-network-test -- python -c "$HTTP_CHECK" http://127.0.0.1:8000/
k -n securequote exec "$APP_POD" -- python -c "$HTTP_CHECK" "http://$CLIENT_IP:8000/"
# Expect egress timeout/denial. Remove ONLY this temporary pod:
k -n securequote delete pod sq-network-test
```

Record actual positive and negative results. Failed image pulls, unhealthy pods,
RBAC errors or a non-listening test server do not prove policy enforcement.
Allow time for CNI propagation; use fresh connections. No application DNS rule
is needed: the app initiates no calls, and tests use pod IPs. Do not claim
node-origin/host traffic isolation or use port-forward as proof of segmentation.
The IP-based example assumes IPv4; enclose IPv6 addresses in URL brackets if
your Minikube network uses IPv6. Test pods have no Service or public listener.

## Troubleshooting, rollback and cleanup

- `ImagePullBackOff`: check the rendered GHCR manifest digest, visibility,
  architecture and **node** registry connectivity; never substitute `latest`.
- `Pending`/stalled rollout: inspect pod events and node allocation. Surge needs
  a third slot; do not remove security settings to force scheduling.
- `CrashLoopBackOff`/probe failures: `k -n securequote describe pod POD` and
  `k -n securequote logs POD --previous`; check image, path, port and memory.
- Missing endpoints: check readiness and the Service/Deployment label selectors.
- Unexpected network access: inspect the actual CNI and all namespace policies;
  do not fix it by replacing the cluster network in this phase.

```bash
k -n securequote get events --sort-by=.metadata.creationTimestamp
k -n securequote rollout history deployment/securequote
# Later upgrades only: review and verify the previous approved digest first.
k -n securequote rollout undo deployment/securequote --to-revision=PREVIOUS_APPROVED_REVISION
k -n securequote rollout status deployment/securequote --timeout=180s
# Cleanup only these resources; deliberately preserve the namespace:
k delete -f reports/k8s/deployment.yaml -f k8s/service.yaml -f k8s/networkpolicy.yaml --ignore-not-found
```

First installation has no previous revision to roll back to. Retain prior
approved rendered manifests/release evidence; history is limited to three old
ReplicaSets. Never delete the namespace until a human confirms nothing else
uses it. Do not use `minikube delete`, restart the cluster or delete other workloads.

## Validation and later phases

Authoring-time validation and remaining unverified items are reported below.
Kyverno admission/signature files are now prepared in [kyverno/](kyverno/README.md),
and local pull-based CD in [deployment/](../deployment/README.md), with separate
installation/approval requirements. Live enforcement/deployment is unverified.
Falco runtime detection and monitoring remain separate phases; manual Cosign
verification is not an admission controller. Existing governance
catalogs remain unchanged and do not attest that this workload is deployed.

Local checks on 2026-12-29: all four YAML documents passed strict validation
against the official Kubernetes v1.35.0 OpenAPI definitions using the existing
Python YAML/JSON Schema tools. Namespace/label/selector/port/probe/security and
resource consistency checks passed; unknown-field rejection was checked too.
Schema source: [official v1.35.0 OpenAPI](https://raw.githubusercontent.com/kubernetes/kubernetes/v1.35.0/api/openapi-spec/swagger.json).
The existing application suite passed **43 tests**. Evidence is ignored under
`reports/k8s-validation/`; no application, CI, scanner or governance files changed.
This reference-schema check is not validation against your unknown VM version.
No cluster API, server dry-run, image pull, rollout, probe, signature verification
or NetworkPolicy enforcement test was executed. The digest remains unresolved.
Guide Bash/embedded Python syntax and test-pod override JSON were checked.
Native `kubectl run --dry-run=client` could not finish without API discovery,
using an isolated loopback-only config rather than the user's cluster context;
the actual test-pod command/strategic merge still needs validation on the VM.

References: [Kubernetes security contexts](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/),
[probes](https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/),
[NetworkPolicy semantics](https://kubernetes.io/docs/concepts/services-networking/network-policies/),
[Minikube CNI limitations](https://minikube.sigs.k8s.io/docs/handbook/network_policy/),
[localhost port-forwarding](https://kubernetes.io/docs/tasks/access-application-cluster/port-forward-access-application-cluster/).
