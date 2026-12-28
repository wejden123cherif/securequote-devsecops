# Controlled Trivy gate demonstration

Branch: `demo/trivy-security-gate`. No commit, push, deployment, publication or
exploit execution is part of local preparation. Keep this demonstration branch
isolated; do not merge an intentionally vulnerable pin into main.

## Candidate and proposed dependency change

| Item | Verified advisory/package information |
| --- | --- |
| Package | `langchain-core` |
| Vulnerable candidate | `0.3.80` |
| Target CVE | `CVE-2025-68664` |
| Publisher severity | Critical; this is not a substitute for the actual Trivy result. |
| Patched comparison | `0.3.81` (the publisher also lists `1.2.5` for the 1.x release line). |
| Python compatibility | Both releases declare Python `>=3.9,<4` and provide universal Python wheels; actual builds succeeded on Python 3.12.16. |

The vulnerability concerns serialization of untrusted dictionaries that may be
interpreted as LangChain objects during deserialization, potentially exposing
secrets or enabling unsafe object behavior. SecureQuote does not use this
library's APIs; the exercise tests installed-dependency detection, not reachable
exploitation. No models, corpora, external AI API or exploit payload is used.

Sources verified on 2026-12-28:
[publisher advisory](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm),
[vulnerable release](https://pypi.org/project/langchain-core/0.3.80/),
[patched release](https://pypi.org/project/langchain-core/0.3.81/).

The demo-only addition is now present in `requirements.txt` on the local
`demo/trivy-security-gate` working tree (checked 2026-12-29):

```diff
 fastapi==0.168.5
 uvicorn==0.58.0
 pydantic==2.14.4
+langchain-core==0.3.80
```

The later remediation change would upgrade that one line to `0.3.81`. It has not
been applied as a remediation commit. This is a target-CVE comparison, not a
recommendation to use an old patched release in production or a claim that it
has no other vulnerabilities. Complete scanner output must remain visible.

`h11` was rejected as a candidate because a vulnerable pin conflicts with the
installed HTTPcore requirement `h11>=0.16`. No existing dependency, scanner,
exception, application or policy setting was weakened to accommodate this demo.

## Actual local compatibility checks

Both images were built from isolated temporary contexts containing unchanged
copies of the existing hardened Dockerfile, `.dockerignore` and application
files. Each context adds only the relevant package pin to the runtime requirements.
The two Dockerfile copies match the repository SHA256:
`d891c1d58cf00a766136c21fd2c2a29ea5601667197a1890d0f9fc3a48c4c251`.

| Local image | Image ID | Build | Test suite |
| --- | --- | --- | --- |
| `securequote-demo/trivy-gate:vulnerable` | `sha256:c8460e4d9bcdcec8a0036f1ec3b513e906e8aae8829b76e02d0fa0f095937ee8` | PASS, existing wheels-only Dockerfile | 167 passed with 0.3.80 in a separate Python 3.12 test environment |
| `securequote-demo/trivy-gate:fixed-comparison` | `sha256:469c7abc5db0388c6a35227dc49e5e5bd91368307e80d99d9ad95758877a2eef` | PASS, same Dockerfile | 167 passed with 0.3.81 in that validation environment |

`pip check` passed for both test configurations. The fixed comparison had one
Pytest cache write-permission warning, with no test failures. Runtime metadata
checks confirmed Python 3.12.16, candidate 0.3.80 and successful application
import. The metadata container had networking disabled, a read-only filesystem,
no published ports and no running API server. The normal project virtual
environment and normal application image tag were not replaced.

On 2026-12-29, the existing isolated test environment was updated from the
patched comparison back to `langchain-core==0.3.80` using the current
`requirements-dev.txt`. `pip check` passed, and the complete current suite
passed: **232 tests in 14.06 seconds**, including notification tests. JUnit is
at `reports/demo-trivy-security-gate/junit-current-vulnerable.xml`. Actionlint
1.7.12 and `git diff --check` also passed. This verifies current test/dependency
compatibility; it does not establish Trivy severity or a hosted gate result.

## Trivy verification status

The installed Linux Trivy reports version `0.77.0`, matching `security/tools.json`.
The first default database download failed with a connection reset from
`mirror.gcr.io/aquasec/trivy-db:2`. An optional official Windows release download
also timed out. No clean scan or vulnerability classification can be inferred
from either error.

A bounded retry with the same pinned Linux scanner and default database source
also failed: the database download reached its 240-second process deadline
(exit code 124). Both candidate scans are recorded as `NOT_EXECUTED` because
there was no usable vulnerability database. No local Trivy severity or fix
result has been verified.

See the actual outcome in the ignored
`reports/demo-trivy-security-gate/local-trivy-status.json`. The prepared image
archives are a local transport adaptation; the committed workflow continues
to scan its Docker image ID. Missing scan reports mean unverified results,
never zero findings.

## Expected GitHub Actions behavior and review

After reviewing the current pin and intentionally pushing only this demo branch:

1. Existing dependency installation and application/policy tests should pass,
   based on the local compatibility results.
2. Inspect the complete Trivy JSON for `PkgName: langchain-core`, installed
   version `0.3.80`, target CVE, `Severity: CRITICAL` and a nonempty `FixedVersion`.
   Record the actual database metadata and scanner version. If these fields
   differ, the candidate is not yet suitable for the required demonstration.
3. `trivy_policy` must return `FAIL` with `fixable_critical >= 1`. The container
   control records the failure while retaining Syft, Grype and exception evidence.
4. The centralized gate fails. Existing branch conditions prevent image export,
   GHCR publication and signing. Exceptions cannot override Trivy.
5. Only after review, a separate remediation commit can upgrade the candidate.
   Verify that the target finding disappears and the actual mandatory gate
   passes; unrelated fixable critical findings would still block it.

Local evidence is under ignored `reports/demo-trivy-security-gate/`: package
metadata, image IDs, dependency install reports, JUnit XML, and scanner status or
JSON reports when available. Temporary contexts, archives and the separate test
environment are under ignored `.ci-tools/trivy-demo/`. No scanner JSON is edited,
no findings are suppressed, and no scan result is fabricated.
