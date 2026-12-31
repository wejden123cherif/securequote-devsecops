# Evidence retention and integrity

Repository audit on 2026-12-29 found GitHub artifacts and local SHA256 manifests,
but **no S3-compatible archive implementation**. Consequently no storage endpoint,
identity, versioning, object lock, encryption or external retention is claimed
configured. This phase does not introduce a server, cloud resource or storage
credential. External archiving is catalog control CTL-021: planned / NOT_RUN.

## Implemented collection and retention

Ordinary application, secret/static/container, gate, notification and release
evidence has a requested 30-day GitHub artifact retention. The validated image
archive has one-day retention. The new governance/compliance artifact requests
30 days. Repository/account settings, quotas, deletion, cancellation and runner
loss can shorten availability; `always()` attempts collection, not guaranteed
delivery after hard termination. Local `reports/` is ignored and has no automated
retention schedule. Review artifacts/access monthly and before assessment review.
These are project settings, not regulatory retention requirements.

Classification: code/catalogs are repository-visible; redacted findings and
summary metadata are shareable only under repository visibility policy; full
vulnerability inventories and diagnostic logs may reveal architecture and need
access review. Credentials, detected secret values, customer data, Docker auth,
image archives and unnecessary logs are excluded from a future compliance
archive. Current container diagnostics are retained in CI; review them before
sharing externally. No collector should copy raw secret scanner output into
public reports. Public compliance output uses allowlisted counts/identifiers,
not source snippets, matched values or arbitrary diagnostics.

Each producer writes `checksums.json` with SHA256 and an exact inventory. The gate
and compliance aggregator verify it before use and bind reports to commit, run,
attempt, tool manifest and image where applicable. This detects accidental byte
changes or inventory mismatch, **not authenticity** against an attacker who can
replace both data and checksum. Reports/contexts are not independently signed
audit records. Cosign image signatures authenticate image identity, not every
scanner report or retention decision.

Local CD adds protected `/var/lib/securequote-cd/state.json` and timestamped
`evidence/*.json`, including CI run/commit/image, GitHub deployment ID, lifecycle
and separate reporting outcome. The outbox retains IDs and exact delivery markers
for deduplication and interruption recovery. Do not prune/reset it to force a
deployment or retry. No automatic state/evidence rotation is implemented; the
operator must monitor disk use and review a retention/backup procedure that
preserves deduplication/high-water/failed-release history. GitHub deployment
payloads/statuses contain only approved public metadata. They are mutable hosted
records, not an immutable external archive; keep required evidence under reviewed
retention rather than relying solely on the deployment UI. GitHub documents
[90-day retention of previous deployment statuses](https://docs.github.com/en/rest/deployments/statuses?apiVersion=2026-03-10#data-retention),
with the current status retained. No project-specific regulatory retention period
is inferred from that platform behavior.

## Retrieval and verification

Download a specific run into a new ignored directory with an authorized GitHub
identity, using `gh run download RUN_ID --dir downloaded-evidence/RUN_ID`.
Do not mix attempts. Verify an artifact folder before interpreting it:

```powershell
python -c "from pathlib import Path; from scripts.evidence import verify_checksums; verify_checksums(Path('downloaded-evidence/RUN_ID/evidence-container-1'))"
```

Replace placeholders with real identifiers. Verify context inside `status.json`
against the intended commit/run/attempt. Original image archive integrity uses
`image.tar.sha256` and archive metadata; do not load/publish an untrusted image
just to inspect a report. If evidence fails verification, preserve originals,
record the failure and follow [incident response](incident-response.md). Never
relabel a failed verification as clean or silently replace the original manifest.

The compliance aggregator consumes these downloaded artifact directories, writes
its own manifest, and does not alter the producer reports. Historical evidence
can be retained for analysis but is explicitly excluded from current PASS results.

## Bounded monitoring history

The later monitoring integration keeps at most 20 sanitized run-attempt
aggregates from a bounded 30-day window on a 256Mi PVC. Existing Prometheus
retention remains six hours/300MB; older build comparisons come from real
artifact snapshots, not historical sample backfilling. Runtime live-test reports
and checksums stay under ignored `reports/`; dashboard runtime observations
expire after 24 hours. These mutable local stores are not the external archive
described below. Review retention, access and backup separately before
production use; no regulatory retention period is inferred.

## Planned external archival contract

Before implementation select an authenticated TLS S3-compatible service and
review reachability from hosted runners. Prefer a trusted outbound retrieval
worker when the store is private; do not expose an unauthenticated local service
or weaken runner isolation for connectivity. Use distinct least-privilege writer,
reader and retention-administrator identities; avoid long-lived credentials where
OIDC federation is available. Store only a reviewed allowlist of structured,
sanitized reports with a manifest, using:

`repository/workflow/commit/run_id/run_attempt/evidence_type/filename`

Record upload/retrieval verification as separate evidence with immutable source
identifiers. Preserve failed and successful runs. Choose justified retention and
deletion rules with the responsible officer; do not invent legal periods. Enable
versioning/retention only if the selected service supports it, then test and
document actual settings. Until verified, do not claim immutable/tamper-proof
storage. Failed archival should be explicit ERROR and retried by the trusted
worker; no archive result may override the mandatory gate.

An authorized retention administrator would review legal holds, delete only
expired objects and their eligible versions under a reviewed scope, retain a
deletion decision record and test retrieval regularly. None of this external
workflow is operational today; there is no actual archive to validate locally.
