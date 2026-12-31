# Falco runtime detection

This lab sensor observes system calls; Trivy checks an image for known
vulnerabilities, while Kyverno admits or rejects Kubernetes resources. Falco
detects activity after a container starts. An alert is a triage signal, not
proof of compromise, and never changes the CI gate or automatically remediates.

## Reviewed configuration

On 2026-12-30 the Ubuntu VM reported kernel `6.8.0-155-generic`, readable BTF,
containerd `2.3.4`, and Minikube Kubernetes `v1.37.0`. Chart **9.2.2**, Falco
**0.45.2**, falcoctl **0.14.3** and container plugin **0.7.6** were inspected
and installed. `versions.json` records the actual chart archive SHA256.
Version tags are pinned; component image tags are not immutable digest pins.
The plugin installer verified its Sigstore signature during live startup.

`values.yaml` selects modern eBPF, without a kernel-module build or privileged
mode. The sensor still requires UID 0, BPF, PERFMON, SYS_RESOURCE and SYS_PTRACE,
host `/proc`, `/etc`, `/sys/kernel`, and the containerd runtime socket provided
by the chart. The socket is powerful: these are elevated node permissions,
not the SecureQuote application's restricted security profile. The chart also
uses an unconfined AppArmor annotation for the sensor. There is no new host PID
setting, application permission, cluster-wide role or change to Kyverno.

Observation covers the node, including unrelated containers. The **custom
alert conditions** select `k8s.ns.name = securequote`; this does not isolate the
sensor's observation boundary. Do not copy application secrets into commands.
Only these reviewed rules load; upstream rule following, Falcosidekick and
automatic response actions are disabled. Output omits command arguments and
environment variables. JSON alerts contain workload identity, executable, UID,
result and a fixed sensitive-file path, never file contents.

The container plugin uses its CRI engine against containerd. The explicit
process lifecycle syscall set preserves process/cgroup state with this small
custom-only ruleset. During live troubleshooting, the earlier reduced event
set produced no workload detections; keeping clone/fork/exec/close/procexit
tracking resolved it without expanding privileges or weakening rule scope.

## Installation on Ubuntu

Run from the reviewed repository with Helm and administrative kubectl access.
These commands create only the Falco release/namespace. Do not reinstall the
existing monitoring stack or run them against another cluster accidentally.

```bash
kubectl config current-context
kubectl get nodes -o wide
helm list -A
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update falcosecurity
mkdir -p reports/falco-install
helm pull falcosecurity/falco --version 9.2.2 --destination reports/falco-install
echo 'b8a1aa984c3d513ab1639be760e6a07a9eb203d4da77a45a1512d382b6d3687d  reports/falco-install/falco-9.2.2.tgz' | sha256sum --check
helm lint reports/falco-install/falco-9.2.2.tgz -f k8s/falco/values.yaml \
  --set-file 'customRules.securequote\.yaml=k8s/falco/rules/securequote.yaml'
helm template falco reports/falco-install/falco-9.2.2.tgz -n falco \
  -f k8s/falco/values.yaml \
  --set-file 'customRules.securequote\.yaml=k8s/falco/rules/securequote.yaml' \
  > reports/falco-install/rendered.yaml
kubectl create namespace falco --dry-run=client -o yaml | kubectl apply -f -
kubectl apply --dry-run=server --validate=strict -f reports/falco-install/rendered.yaml
helm upgrade --install falco reports/falco-install/falco-9.2.2.tgz -n falco \
  -f k8s/falco/values.yaml \
  --set-file 'customRules.securequote\.yaml=k8s/falco/rules/securequote.yaml' \
  --wait --timeout 8m
kubectl -n falco rollout status daemonset/falco --timeout=120s
```

Always supply `--set-file`: the values file intentionally contains no inline
custom rules. Requests are 100m CPU/256Mi, limits 500m/512Mi for the sensor;
the short-lived plugin installer has separate bounded resources. Plugin
download/signature verification took several minutes on this VM; inspect the
init-container logs before treating a short Helm timeout as engine failure.

## Safe live validation and evidence

```bash
python3 k8s/falco/validate.py
kubectl -n falco get daemonset,pods
kubectl -n falco logs daemonset/falco -c falco --since=5m
kubectl get --raw /api/v1/namespaces/falco/services/falco-metrics:metrics/proxy/metrics
```

The helper validates installed rule syntax, executes a no-op shell and `id -u`
inside one real SecureQuote pod, and attempts an **open only** of `/etc/shadow`.
The non-root application must receive PermissionError; no bytes are read and
no files are modified. It requires all three matching alerts with the exact
namespace/pod and a healthy application before reporting PASS. Run it explicitly,
not periodically: intentional probes themselves generate alerts.

Sanitized alerts and SHA256 inventories go to ignored, timestamped
`reports/falco-live/`. The successful 2026-12-30 test is distinct from earlier
failed diagnostics; do not present failed reports as successful evidence.
Native Prometheus metrics include `falcosecurity_falco_rules_matches_total`
(rule name and numeric priority), event/drop counters, and scrape health.
Counters reset on restart. A ready sensor or UP target alone is not evidence
of detection; event drops and metadata gaps limit coverage.

If alerts are absent, inspect init status, loaded rules, CRI socket, namespace
metadata and process tracking. Never remove the namespace condition to make a
host-side kubectl event look like a SecureQuote detection. Do not add privileged
mode, host PID access or extra host mounts without a separate review.

Removal, if explicitly intended: `helm uninstall falco -n falco`. This stops
runtime observation. Preserve reports first; leave other releases/namespaces
untouched. This guide does not automate removal.

Upstream references: [kernel event sources](https://falco.org/docs/concepts/event-sources/kernel/),
[metrics](https://falco.org/docs/concepts/metrics/),
[container metadata troubleshooting](https://falco.org/docs/troubleshooting/missing-fields/).
