# Runtime and security dashboard demonstration

Use the real lab, not unit-test fixtures. Record UTC timestamps and the selected
CI run/attempt. Keep credentials, browser developer tools, token files and raw
secret scanner output out of screenshots. This is technical alignment evidence,
not certification or proof of continuous operational effectiveness.

1. On Ubuntu, show `kubectl -n falco get daemonset,pods -o wide` and
   `helm list -n falco`. Capture the ready sensor and pinned versions.
2. Run `python3 k8s/falco/validate.py` from the repository. Require PASS with
   all three detections. Open the printed timestamped `validation.json` and
   `checksums.json` under `reports/falco-live/`. Capture the sanitized rule,
   namespace, real pod, UID and time. No-op shell, `id`, and a denied open do
   not establish compromise. Never present earlier failed diagnostics as PASS.
3. Run `python3 monitoring/capture_runtime.py`, then
   `python3 monitoring/render.py` and apply the rendered resources as described
   in [monitoring installation](../monitoring/README.md). This refreshes explicit
   runtime observations; it does not deploy the application or rerun scans.
4. Open the private Grafana tunnel using the two commands in that guide. Go to
   **Dashboards → SecureQuote — DevSecOps Security & Compliance**, or directly
   to `http://127.0.0.1:3300/d/securequote-security`.
5. Capture section A with collection success and freshness. Missing evidence,
   ERROR and FAIL must stay visible. A passing CD result describes the deployed
   approved release; it cannot erase a failed newer CI run.
6. In section B select Trivy, all builds and CRITICAL/HIGH. Capture build and
   attempt columns with actual counts. Switch to Grype and capture its separate
   informational observations. Follow the run link in section E and compare
   source reports. Do not claim historical remediation unless real before/after
   artifacts demonstrate it; expired artifacts are unavailable evidence.
7. Capture section C: tests, Gitleaks, Semgrep/Hadolint, Trivy, Syft/SBOM,
   Grype, exceptions, gate and Cosign. Explain that Grype findings are
   informational, scanner errors remain errors, and exceptions cannot waive a
   fixable CRITICAL Trivy finding.
8. Capture section D: two ready replicas, restarts, latest CD image/outcome,
   Falco rule counts/priority and the timestamped runtime-validation table.
   Counters reset on sensor restart; scrape health alone is insufficient.
   Two replicas on one Minikube node do not provide node-level high availability.
9. Capture section E: existing control ID/name, actual artifact execution state,
   selected ISO/DORA reference and evidence link. Historical CI may still say
   NOT_RUN for runtime adapters; the separate runtime table supplies bounded
   live evidence. Never replace it with an invented compliance percentage.

Useful final commands:

```bash
kubectl -n securequote get deployment,pods
kubectl -n falco get daemonset,pods,servicemonitor
kubectl -n securequote-observability get deployment,pods,pvc,servicemonitor
helm list -A
```

Preserve ignored reports privately with their SHA256 inventories. Review any
sample before publishing it. Screenshots supplement structured reports; they
are not substitutes for source artifacts or an immutable evidence archive.
