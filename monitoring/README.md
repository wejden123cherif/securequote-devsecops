# SecureQuote security and compliance dashboard

This integration reuses the existing Prometheus/Grafana installation. It adds
one read-only exporter and a unique dashboard; it does not modify the API,
CI gates, signed-image publication, CD agent or existing monitoring release.

## Data flow and trust boundaries

`exporter/collector.py` uses GET requests to the fixed GitHub repository and
workflow, verifies their numeric IDs, then reads completed **main push** runs,
including failures. It downloads the exact attempt's report artifacts, checks
the API archive digest, safe ZIP paths and every producer SHA256 inventory,
and binds reports to commit/run/attempt. Downloaded code is never executed.
Artifact-storage redirects receive no GitHub Authorization header.
The existing combined governance artifact also contains an ancillary
`governance/validation.json` without a producer checksum inventory. That exact
file is discarded, never consumed as evidence; the checksummed compliance
report is validated normally. Other uncovered files are rejected. The complete
archive still has to match its authenticated GitHub API SHA256 digest.

Trivy, Grype, Gitleaks, Semgrep and Hadolint counts/statuses reuse existing
policy functions. Trivy fixable CRITICAL findings remain blocking; Grype
findings remain informational. Scanner/report errors remain ERROR. Exceptions
are annotations and never waive Trivy. Syft and Cosign panels describe validated
**recorded CI evidence**, not a fresh SBOM audit or cryptographic verification
by this exporter. The CD agent performs deployment-time signature verification.

Only sanitized counts, control states, catalog IDs, provenance and deployment
metadata persist. No secret values, raw findings, signed download URLs or
credentials enter metrics/cache/logs. `security/controls.yml` supplies the
existing ISO/DORA mapping; there is no duplicate compliance catalog or overall
compliance percentage. Old CI artifacts keep their historical catalog states.

Collection runs every 300 seconds, independently of scraping. It examines up
to 30 recent completed runs, up to three attempts per run, and retains at most
20 run-attempt aggregates within 30 days. Artifact counts/download sizes and
series cardinality are bounded. Expired/missing evidence remains unavailable.
Rate-limit errors honor cooldowns; an outage retains cached observations and
reports collection failure/freshness instead of replacing findings with zero.
Initial collection can take several minutes; check collection status first.

The 256Mi PVC retains aggregates across pod restarts. The existing Prometheus
retention is **6 hours / 300MB** and is unchanged. Build comparisons are instant
snapshots of retained real builds, not invented past Prometheus samples.
This is a bounded lab history, not an immutable or long-term archive.

GitHub Deployments records supply the latest local agent outcome. Separately,
`capture_runtime.py` explicitly sanitizes local CD journal and Falco live-test
reports into timestamped runtime evidence. These observations expire after
24 hours and are not inferred from CI success. Recapture after an authorized
runtime test or deployment; the exporter has no journal/Kubernetes permissions.

## Files and deployment permissions

| File | Purpose |
| --- | --- |
| `exporter/collector.py` | Standard-library GET client, artifact validation, bounded cache and metrics server |
| `exporter/Dockerfile` | Small local image from the existing digest-pinned Python base; no added dependencies |
| `prometheus/resources.yaml` | Own namespace, hardened exporter, PVC, ClusterIP, ServiceMonitor and NetworkPolicy |
| `render.py` | Render config/catalog/dashboard and minimal build context without changing originals |
| `install_credential.py` | Install only the separate read-only credential from a private file via stdin |
| `capture_runtime.py` | Explicit operator capture of sanitized runtime evidence |
| `validate.py` | Read-only live API/PromQL checks and source-count comparison; requires operator kubectl exec access |
| `grafana/securequote-dashboard.json` | Provisioned dashboard UID `securequote-security`, datasource UID `prometheus` |

The exporter runs as 10001, drops all capabilities, has a read-only root,
RuntimeDefault seccomp, no privilege escalation, no service-account token and
**no Kubernetes RBAC**. Only its state PVC is writable. Requests are 50m/64Mi,
limits 300m/256Mi. Credential/config volumes are read-only. A local content-based
image tag and `imagePullPolicy: Never` suit this single-node lab; this exporter
image is not published or covered by the application's signed release chain.
Moving beyond this lab requires a separately reviewed image delivery process.

The NetworkPolicy describes monitoring ingress, DNS and public HTTPS egress.
The observed CNI is kindnet; NetworkPolicy enforcement was **not verified**.
Do not claim the policy supplies effective network isolation or change CNI as
part of this task. Kubernetes Secrets are access-controlled, not inherently
encrypted at rest. An administrator can access them; limit administrative access.

## Ubuntu installation / update

Run from a reviewed checkout with Python 3.12, existing development dependencies,
kubectl and Minikube. Confirm the intended context first. Do not apply the
unrendered resources file with its placeholder image.

```bash
kubectl config current-context
helm list -A
python3 monitoring/capture_runtime.py
python3 monitoring/render.py
IMAGE=$(cat reports/monitoring-rendered/image.txt)
minikube image build -t "$IMAGE" reports/monitoring-rendered/build
kubectl create namespace securequote-observability --dry-run=client -o yaml | kubectl apply -f -
kubectl apply --dry-run=server --validate=strict -f reports/monitoring-rendered/resources.yaml
kubectl apply --validate=strict -f reports/monitoring-rendered/resources.yaml
kubectl -n securequote-observability rollout status deployment/security-exporter --timeout=180s
```

Use a **separate repository-scoped fine-grained token** with Actions, Contents,
Metadata and Deployments **read only**. Never reuse the CD token, which can
write deployment statuses. Put only the new token in
`/home/wejden/securequote-metrics-token`, owned by wejden, mode 600, outside Git.
Do not pass its value as a command argument or paste it into chat.

```bash
chmod 600 /home/wejden/securequote-metrics-token
python3 monitoring/install_credential.py --token-file /home/wejden/securequote-metrics-token
```

The helper validates ownership/path/permissions and submits the Secret through
stdin without printing contents. The optional Secret lets the exporter start
before credentials arrive: this yields CREDENTIAL_UNAVAILABLE, not clean scans.
Kubelet volume updates are eventually consistent; allow a collection cycle.
Token rotation uses the same helper. The collector reads the file each request.
The GitHub token's configured permission scope remains an operator responsibility.

## Access Grafana privately

On Ubuntu, leave this terminal open:

```bash
kubectl -n monitoring port-forward --address 127.0.0.1 service/monitoring-grafana 3300:80
```

On Windows PowerShell, leave a second terminal open:

```powershell
ssh -N -L 3300:127.0.0.1:3300 wejden@192.168.12.131
```

Open **http://127.0.0.1:3300/d/securequote-security** using existing Grafana
credentials. Do not reset credentials or expose a public NodePort/Ingress.
Keep both terminals running; stop with Ctrl+C. If port 3300 is occupied, choose
the same alternate port in both commands and the browser URL.

## Reading and validating the dashboard

The dashboard contains overview, vulnerability comparisons, control status,
Kubernetes/runtime, and governance sections. Select scanner, severity and build
at the top. Table rows retain build and attempt; Trivy/Grype counts must never
be summed as unique vulnerabilities. Falco priorities are numeric upstream
priorities (WARNING=4, NOTICE=5 in these rules).

Dashboard revision 2 applies PASS/FAIL/status text only to the `Value` column in
status tables. Build and attempt identifiers retain their original values; an
attempt of `1` must not be displayed as PASS. The preserved screenshots show
revision 1. This presentation correction has been validated locally and has not
been applied to the live Grafana installation. Refresh the rendered resources
using the reviewed update procedure above when ready to update the lab.

| State metric | Meaning |
| --- | --- |
| 1 / PASS | Evidence validates and the selected policy passed |
| 0 / FAIL | Verified finding fails the selected requirement |
| 2 / INFORMATIONAL | Findings retained without a blocking threshold |
| -1 / ERROR | Execution, integrity or report validation failed |
| -2 / SKIPPED | Evidence explicitly records skipped execution |
| -3 / MISSING_EVIDENCE | Expected artifact is absent/expired |
| -4 / NOT_RUN | No corresponding executed control evidence |

Absent vulnerability series means unavailable data; a present series with zero
means an actual validated report counted zero. UP measures scraping, not security
or GitHub connectivity. Check `securequote_collection_success`,
`securequote_collection_error` and
`securequote_collection_last_success_timestamp_seconds` before interpreting data.
Other metric families: `securequote_build_info`, `securequote_control_state`,
`securequote_vulnerabilities`, `securequote_trivy_critical`, `securequote_secrets`,
`securequote_exceptions`, `securequote_cd_status`,
`securequote_compliance_control_state` and `securequote_runtime_control_state`.

```bash
kubectl -n securequote-observability get pods,pvc,servicemonitor
kubectl get --raw /api/v1/namespaces/securequote-observability/services/security-exporter:metrics/proxy/metrics
kubectl -n securequote get deployment,pods
kubectl -n falco get daemonset,pods,servicemonitor
python3 monitoring/validate.py
```

The explicit validator uses existing Grafana credentials only inside its
existing sidecar for read-only API calls; they are never printed or copied out.
It checks dashboard loading, all panel PromQL queries, other existing dashboard
loading, both scrape targets, actual metrics and source counts for newest/oldest
retained builds. It writes sanitized evidence/checksums to
`reports/monitoring-live/`. A source-audit error or missing live data reports
FAIL rather than an invented success. API validation is separate from visual
browser inspection and screenshots.

In Grafana Explore select Prometheus and query
`up{namespace=~"falco|securequote-observability"}`, then
`securequote_vulnerabilities{scanner="trivy",severity="CRITICAL"}` and
`falcosecurity_falco_rules_matches_total{rule_name=~"SecureQuote.*"}`.
Follow a run's supporting-evidence link and compare its original scanner JSON
and checksums; never substitute test fixtures. Use
[the demonstration guide](../docs/security-monitoring-demo.md) and
[actual validation results](../security/local-validation.md).

For errors, inspect the sanitized collection code, token expiry/permissions,
artifact retention, exact workflow IDs, target discovery and PVC status. Do not
dump Secrets, raw scanner reports or HTTP Authorization headers. Pod health can
remain green while collection fails; that is deliberate and visible separately.
Stopping collection is reversible with
`kubectl -n securequote-observability scale deployment/security-exporter --replicas=0`.
Do not delete the namespace/PVC without an explicit retention/removal decision;
neither operation is part of routine updates.
