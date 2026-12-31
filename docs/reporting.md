# CI reporting and evidence isolation

## Confirmed cause

The application helper launched Pytest with its inherited environment. There
was no shared isolation fixture. Individual tests cleared `GITHUB_OUTPUT` in
some places, but usually left `GITHUB_STEP_SUMMARY` present. Consequently:

- `collect_exception_evidence()` appended synthetic exception assessments to
  the application step's real summary whenever tests called it.
- Notification `main()` appended a synthetic action list; `Evidence.finish()`
  then appended another generic summary, including simulated API failures.
- `Evidence.finish()` and `security_gate.evaluate_job()` could write outputs
  through the inherited `GITHUB_OUTPUT` destination.
- The generic `evidence.summary()` dumped dictionaries and collapsed input
  validation, scanner execution and security policy into one ambiguous status.

The reported observations from run `52405671662` are consistent with these
confirmed code paths. This correction does not claim that its hosted logs or
artifacts were downloaded locally. The reported 232 tests, one fixable critical,
2,877 SBOM components and two pending records describe that earlier run, not a
new execution of this correction.

## Architecture

Collection and security decisions stay in the existing helpers. Collectors
write their explicitly supplied evidence directory and return structured
results. They do not render or publish job summaries. `Evidence.finish()`
retains the existing status, checksums, exit code and required job outputs;
it no longer publishes Markdown.

`scripts/reporting.py` collects a presentation from explicit file paths using
the existing report validators. Its rendering functions are deterministic and
have no filesystem writes, environment command-file access, network or process
operations. Raw scanner descriptions, secret locations and detected values
are never selected for presentation. HTML, Markdown delimiters, links and
mentions in selected metadata are escaped.

Every job has one finalization step: `python -m scripts.evidence JOB`.
This is the only place that maps `GITHUB_STEP_SUMMARY` to a destination.
`finalize()` itself requires an explicit `summary_path` to publish. It writes
`presentation.json` and `summary.md` in the job artifact, refreshes checksums,
and replaces the step's summary content instead of appending sections.
Repeated finalization is idempotent. Gate finalization now follows the same
always-run pattern as the other jobs. Permissions, triggers, artifact names,
retention and publication conditions remain unchanged.

A missing status produces explicit failure evidence. Malformed status bytes
are retained for investigation; the presentation reports ERROR. A reporting
failure does not manufacture clean security evidence or change the recorded
gate decision. The finalization step fails if presentation evidence is invalid.
An original failed gate remains failed even if presentation generation succeeds.

## Status meanings and content

| Field / section | Meaning |
| --- | --- |
| Execution / validation | Process completed with the expected code and its report validated; ERROR includes unavailable or malformed evidence. SKIPPED means not executed. |
| Policy decision | Existing threshold applied to validated findings. Trivy execution PASS and policy FAIL can both be correct. |
| Application | Real dependency status and JUnit-derived passed, failed, error and skipped counts; no exception/notification rendering. |
| Secrets | Source/history results and redacted counts; no values, paths or snippets. Findings remain blocking. |
| Static analysis | Separate execution status and informational findings for Semgrep/Hadolint. |
| Container | Image/tag, build/runtime/UID, severity counts, fixable/unfixed criticals, actual validated blocker identifiers and versions, mandatory SBOM and informational Grype findings. |
| Gate | Mandatory control results, violations versus execution errors, immutable source context and validated blocker details from the same producer artifact. |
| Notifications | Only that job's context-matched notification report, safe triggering metadata, issue actions/links and controlled error categories. |
| Release | Recorded registry/digest, publication/signing/verification progress and expected identity/issuer. Incomplete signing or verification is never called successful. |

The exception table appears once, in the container summary. Compact lifecycle
counts include pending, active, expired, invalid, rejected, unmatched, review
required, evaluation errors and suppressed findings. Complete justification,
controls, hashes and matching details remain in `exceptions.json`. Its legacy
input `status: PASS` continues to mean successful validation; additive
`execution_status` and `policy_decision` fields remove the ambiguity.
Pending exceptions are not approvals, no findings are suppressed, Trivy
blocking is unchanged and Grype findings remain informational.

Full commit/image identifiers remain in JSON. Markdown shortens them for
readability. Each job has a compact reviewed-tool table and artifact references.
Tool pins identify configuration; they do not prove that a tool executed.

## Test isolation

There are two layers:

1. The application helper gives its Pytest child an environment without GitHub
   command files, privileged tokens or common service credentials. Per-case
   synthetic files live under a temporary `.ci-tools/` directory, not the real
   uploaded application evidence directory.
2. `tests/conftest.py` applies to direct local Pytest runs too. It strips the
   same variables, redirects default report roots to the case's temporary
   directory, blocks writes outside that directory, blocks unmocked HTTP/socket
   connections and rejects external processes. Existing scratch Git tests may
   use only local init/add/list/revision operations. Windows asyncio's stdlib
   loopback socketpair is permitted; arbitrary localhost clients are not.

Tests of REST error handling supply fake openers; notification orchestration
uses fake API clients. Docker, scanner, registry and Cosign operations must be
mocked. These are safeguards against accidental unit-test side effects, not an
operating-system sandbox for malicious test code. Repository review remains
necessary. The application API tests use in-process HTTPX ASGI transport.

## Evidence compatibility and limits

`status.json` retains schema version 1 and existing control identifiers and
decisions. `presentation.json` is a separate versioned projection with full
execution context, stable control IDs, execution/policy fields, evidence
references and validated blocking findings. It is suitable for future
consumers, including the downstream technical alignment report. A separate
[read-only monitoring adapter](../monitoring/README.md) now validates actual
artifacts and provisions a dashboard into the existing Grafana installation.
Notification action records add safe control/finding identifiers. Publication
evidence adds explicit progress statuses; publication eligibility is unchanged.

Integrity inventories include the new files. Gate validation, mandatory scanner
error handling, exception matching and upload-on-failure behavior remain.
Checksums are not signed audit records, database coverage is imperfect, and
retention/cancellation/runner loss still constrain evidence. No ISO certification
or full DORA compliance is claimed. Historical summaries were produced by old
code; this correction does not rewrite them. A reviewed new commit/run is needed
to see the correction in GitHub Actions.

See [synthetic examples](reporting-examples.md) for actual renderer output with
clearly labelled fixtures, [compliance mapping](compliance.md) for selected
governance objectives and [validation record](../security/local-validation.md)
for actual local checks. Hosted notification/API/signing execution remains a
separate verification task.
