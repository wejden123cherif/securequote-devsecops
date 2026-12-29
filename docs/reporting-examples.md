# Synthetic job-summary examples

These are **SYNTHETIC EXAMPLES**, rendered from fixture models by the production
renderer. No CVE, scan, component count, API failure or workflow execution below
is real evidence. No Issue URL or fabricated Issue number is supplied.
The separate compliance report uses actual producer reports when available.

---

**SYNTHETIC EXAMPLE — not a workflow result.**

## SecureQuote — Application tests

Commit: synthetic-example · Run: synthetic-example · Attempt: 1
Branch/ref: synthetic-example

### Control results

| Control | Execution / validation | Policy decision | Details |
| --- | --- | --- | --- |
| dependencies | PASS | PASS | — |
| tests | PASS | PASS | 2 passed; 0 failed; 0 errors; 1 skipped |

### Evidence

JUnit: junit.xml; passed/failed/error/skipped counts come from that report.

Full execution metadata and identifiers are preserved in JSON evidence.

**Job decision: PASS**

---

**SYNTHETIC EXAMPLE — not a workflow result.**

## SecureQuote — Container security

Commit: synthetic-example · Run: synthetic-example · Attempt: 1
Branch/ref: synthetic-example

### Control results

| Control | Execution / validation | Policy decision | Details |
| --- | --- | --- | --- |
| runtime | PASS | PASS | UID 10001; Health binding 127.0.0.1:8001 |
| trivy | PASS | FAIL | 1 fixable critical; 1 unfixed critical |
| sbom | PASS | PASS | 4 SBOM components |
| grype | PASS | INFORMATIONAL | — |

### Blocking findings

| Control | Vulnerability | Package | Installed | Fixed | Severity |
| --- | --- | --- | --- | --- | --- |
| trivy | CVE-TEST | example | 1.0 | 2.0 | CRITICAL |

### Failed or incomplete controls

| Control | Classification |
| --- | --- |
| trivy | Policy / validation violation |

Trivy blocks fixable CRITICAL findings; unfixed CRITICAL findings remain visible. Grype findings are informational; execution errors and SBOM failures remain mandatory failures.

### Evidence

Raw reports: build.json, trivy.json, sbom.cdx.json, grype.json, exceptions.json.

Full execution metadata and identifiers are preserved in JSON evidence.

**Job decision: FAIL**

---

**SYNTHETIC EXAMPLE — not a workflow result.**

## SecureQuote — Security notifications

Commit: synthetic-example · Run: synthetic-example · Attempt: 1
Branch/ref: synthetic-example

### Control results

| Control | Execution / validation | Policy decision | Details |
| --- | --- | --- | --- |
| github-issues | ERROR | ERROR | — |

### Failed or incomplete controls

| Control | Classification |
| --- | --- |
| github-issues | Execution / evidence error |

### Issue actions

No issue mutations recorded; this does not mean the security gate passed.

Notification error: GitHub API HTTP 403.

Notification processing never changes the mandatory gate decision.

### Evidence

Notification details: notifications.json.

Full execution metadata and identifiers are preserved in JSON evidence.

**Job decision: FAIL**

