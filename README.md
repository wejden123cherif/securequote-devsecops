# SecureQuote

A small Python 3.12 / FastAPI vehicle insurance quotation API for a DevSecOps
technical assessment. Version: **0.1.0**.

**The pricing model is a demonstration, not a real insurance pricing system or
an insurance offer.** No customer data is stored, and no external services are
called. The project contains the API, its tests, secure containerization, and a
DevSecOps workflow for validation, signed image delivery and evidence-based
technical alignment reporting. Start with the [governance guide](docs/governance.md)
for modeled risks, responsibilities and the implemented/planned boundary.

Local pull-based CD is implemented as a Python oneshot service and 60-second
Systemd timer, separate from GitHub-hosted CI. See the [CD architecture](docs/continuous-deployment.md)
and [staged installation guide](deployment/README.md). The operator reports live
admission/rollout validation followed by a named-port health proxy failure; this
change fixes that path and prepares GitHub Deployments reporting. Live upgrades
still require review and approval. No self-hosted runner is introduced.

The feedback loop is CI security gates → signed GHCR digest → local verification
and Minikube deployment → GitHub Deployment status for environment `minikube`.
Workflow success and deployment success are distinct. The existing VM credential
adds **Deployments: read/write** alongside Actions/Contents/Metadata read. Status
delivery is tracked separately from rollout/health; API outages cannot cause a
healthy application to be redeployed or rolled back. See the exact
[upgrade and validation commands](deployment/README.md#final-integration-upgrade-and-feedback-verification).
GitHub Deployments reporting updates deployment interfaces, not a finished
workflow's jobs. Local tests mock these APIs; live reporting remains to validate.

## Project structure

```text
securequote-devsecops/
├── .github/workflows/devsecops.yml
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── schemas.py
│   └── services.py
├── tests/
│   ├── __init__.py
│   ├── test_app.py
│   ├── test_security_policy.py
│   └── test_security_gate.py
├── scripts/                 # CI orchestration, policy, evidence, image delivery
├── security/                # Tool pins, local rules, vendored schemas, guide
├── requirements.txt
├── requirements-dev.txt
├── Dockerfile
├── .dockerignore
├── compose.yaml
├── .gitignore
└── README.md
```

- `app/__init__.py`: application package and version.
- `app/main.py`: FastAPI metadata, HTTP endpoints, and a standard Python logger.
- `app/schemas.py`: Pydantic request/response models and validation constraints.
- `app/services.py`: deterministic pricing function with no HTTP dependencies.
- `tests/__init__.py`: marks the tests as a Python package.
- `tests/test_app.py`: Pytest unit tests and HTTPX ASGI transport API tests.
- `requirements.txt`: pinned direct runtime dependencies.
- `requirements-dev.txt`: runtime requirements plus pinned Pytest, HTTPX, and AnyIO.
- `Dockerfile`: two-stage build, pinned Python base, non-root runtime, health check.
- `.dockerignore`: permits only the exact files required by the build.
- `compose.yaml`: one local service with runtime security restrictions.
- `.github/workflows/devsecops.yml`: eight jobs for security, notifications, image delivery and governance reporting.
- `scripts/`: small Python CI helpers and independently testable policy logic.
- `security/`: pinned tools, reviewed Semgrep rules, offline SBOM schemas, and guide.
- `docs/`: governance, risk, compliance, incident response and evidence operations.
- `.gitignore`: excludes the virtual environment, caches, local secrets, and logs.
- `README.md`: setup, API usage, and implementation explanation.

## Setup

Run commands from `securequote-devsecops`. Use Python **3.12**; check your
interpreter with `python --version` before creating the virtual environment.

Windows PowerShell:

```powershell
cd securequote-devsecops
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
```

If PowerShell prevents activation, use the virtual environment's interpreter
directly; no execution policy change is needed:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
.\.venv\Scripts\python.exe -m pytest -q
```

Linux/macOS:

```bash
cd securequote-devsecops
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

For runtime dependencies only, install `requirements.txt` instead.
Direct versions are pinned to published stable releases verified on PyPI:
[FastAPI](https://pypi.org/project/fastapi/0.168.5/),
[Uvicorn](https://pypi.org/project/uvicorn/0.58.0/),
[Pydantic](https://pypi.org/project/pydantic/2.14.4/),
[Pytest](https://pypi.org/project/pytest/9.2.0/),
[HTTPX](https://pypi.org/project/httpx/0.29.0/), and
[AnyIO](https://pypi.org/project/anyio/4.16.0/).
AnyIO's Pytest plugin runs the asynchronous HTTPX API tests with asyncio; AnyIO
is also required by FastAPI.
Transitive dependencies are resolved by pip; these files are not a complete
dependency lock. Version pins do not imply absence of vulnerabilities. Phase 3
adds scanning and explicit evidence/error handling without a vulnerability-free
guarantee.

## Run locally

With the virtual environment activated:

```bash
python -m uvicorn app.main:app --reload
```

The API listens on `http://127.0.0.1:8000`. The reload option is for development.

- Swagger UI: <http://127.0.0.1:8000/docs>
- OpenAPI schema: <http://127.0.0.1:8000/openapi.json>
- ReDoc: <http://127.0.0.1:8000/redoc>

## Run tests

```bash
python -m pytest -q
python -m pip check
```

The tests run in process without a server or network access. They cover root and
health responses, valid quotes, input errors and missing fields, age boundaries,
coverage multipliers, cent rounding, repeated results, and generated API docs.

## API examples

Examples below use POSIX shell quoting. In Windows PowerShell, use
`Invoke-RestMethod` as shown after the curl examples, or use Swagger UI.

### Application information

```bash
curl http://127.0.0.1:8000/
```

HTTP 200:

```json
{
  "name": "SecureQuote",
  "version": "0.1.0",
  "description": "Demonstration vehicle insurance quotation API. Uses an illustrative pricing model, not a real insurance pricing system."
}
```

### Health check

```bash
curl http://127.0.0.1:8000/health
```

HTTP 200:

```json
{"status": "healthy"}
```

This lightweight process health check has no downstream dependencies. It is
suitable as the future liveness/readiness probe for this stateless application.

### Quotation

```bash
curl -X POST http://127.0.0.1:8000/quote \
  -H 'Content-Type: application/json' \
  -d '{"age":30,"vehicle_value":20000,"coverage":"standard"}'
```

HTTP 200:

```json
{"annual_premium": 750.0, "currency": "EUR", "coverage": "standard"}
```

PowerShell equivalents:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/
Invoke-RestMethod http://127.0.0.1:8000/health
$body = @{ age = 30; vehicle_value = 20000; coverage = "standard" } | ConvertTo-Json
Invoke-RestMethod http://127.0.0.1:8000/quote -Method Post -ContentType 'application/json' -Body $body
```

### Invalid input

```bash
curl -X POST http://127.0.0.1:8000/quote \
  -H 'Content-Type: application/json' \
  -d '{"age":17,"vehicle_value":20000,"coverage":"standard"}'
```

HTTP 422 (FastAPI's standard validation response):

```json
{
  "detail": [
    {
      "type": "greater_than_equal",
      "loc": ["body", "age"],
      "msg": "Input should be greater than or equal to 18",
      "input": 17,
      "ctx": {"ge": 18}
    }
  ]
}
```

## Demonstration formula

```text
annual_premium = vehicle_value × 0.03 × age_multiplier × coverage_multiplier
```

| Driver age | Age multiplier |
| --- | --- |
| 18–24 | 1.50 |
| 25–65 | 1.00 |
| 66–100 | 1.20 |

| Coverage | Coverage multiplier |
| --- | --- |
| basic | 1.00 |
| standard | 1.25 |
| premium | 1.50 |

Example: EUR 20,000 × 0.03 × 1.00 × 1.25 = **EUR 750.00** for a
30-year-old driver with standard coverage. The service converts the validated
numeric value to `Decimal` using its string representation, calculates with
decimal constants, and rounds once to cents using `ROUND_HALF_UP`. The response
uses a JSON number, so trailing zeros are not guaranteed. Tiny positive vehicle
values may produce a zero premium after rounding; there is no minimum premium.

## Request lifecycle and validation

1. Uvicorn receives HTTP traffic and passes it to the FastAPI ASGI application.
2. FastAPI routes the request. For `POST /quote`, Pydantic validates the JSON
   against `QuoteRequest` before the endpoint runs.
3. The endpoint passes the validated model to the pricing service.
4. The service returns the rounded premium. The endpoint creates a
   `QuoteResponse`, which FastAPI validates and serializes to JSON with HTTP 200.

Validation requires all three fields:

- `age`: a strict integer from 18 through 100. Strings, booleans, and floats are
  rejected rather than coerced into integers.
- `vehicle_value`: a finite JSON number greater than zero and no more than
  1,000,000 EUR. Both integers and decimals are accepted; strings and booleans
  are rejected.
- `coverage`: exactly `basic`, `standard`, or `premium`, with case preserved.

Unknown fields are rejected with `extra="forbid"`. Missing or invalid input
returns FastAPI's standard HTTP 422 `detail` response structure. A small validation
error handler preserves that structure and converts non-finite numbers in error
details to strings, so an overflowing input such as `1e309` cannot cause a JSON
serialization failure. This does not change the request validation rules.
The same models describe request constraints in OpenAPI and Swagger UI.

The application uses a module-level standard Python logger and emits only a
constant quotation-completed message at INFO level. It never logs request
bodies, ages, vehicle values, or premiums. Log handlers and levels can be set by
the hosting process; the application does not change global logging settings.

## Secure containerization (Phase 2)

Use Docker Engine with Linux containers and the Docker Compose plugin. On
Windows, Docker Desktop must be running in Linux container mode. Run the
following commands from the project root, the directory containing `Dockerfile`
and `compose.yaml`. The Ubuntu examples assume Docker is already installed and
the current user can access its daemon; they do not require `sudo`.

The image is named `securequote:1.0.0` as required by the assessment. That is the
container artifact tag; the application still reports its existing API version
`0.1.0`. No application logic or dependency pins were changed for this phase.

### Build, launch, and stop

Build and launch the service in the foreground with one command:

```bash
docker compose up --build
```

Compose builds the local image and applies the runtime restrictions below. Stop
the foreground process with Ctrl+C, then remove this project's containers and
network with:

```bash
docker compose down
```

To build and run without Compose on Ubuntu:

```bash
docker build --tag securequote:1.0.0 .
docker run --rm --name securequote \
  --publish 127.0.0.1:8001:8000 \
  --user 10001:10001 \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --cpus 0.5 --memory 256m --pids-limit 64 \
  securequote:1.0.0
```

Stop that foreground run with Ctrl+C, or run `docker stop securequote` in a
second terminal. The `--rm` option removes the container after it stops.
The flags on `docker run` reproduce the restrictions in Compose; image defaults
alone do not enforce them.

The API is at <http://127.0.0.1:8001>, Swagger UI at
<http://127.0.0.1:8001/docs>, and OpenAPI at
<http://127.0.0.1:8001/openapi.json>.

```bash
curl --fail --show-error --include http://127.0.0.1:8001/health
curl --fail --show-error http://127.0.0.1:8001/quote \
  -H 'Content-Type: application/json' \
  -d '{"age":30,"vehicle_value":20000,"coverage":"standard"}'
```

Expected: HTTP 200 with `{"status":"healthy"}` for health, and
`{"annual_premium":750.0,"currency":"EUR","coverage":"standard"}` for the quote.
The earlier PowerShell `Invoke-RestMethod` examples work with the container too.

### Base image verification and reproducibility

Both stages use the same official Python **3.12.16 slim, Debian trixie** image:

```text
python:3.12.16-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
```

The tag and multi-platform index digest were verified against Docker Hub using
`docker buildx imagetools inspect` on **2026-12-27**. This index contains separate
Linux architecture images; for example, its linux/amd64 manifest is
`sha256:c0f2c86bffc717a7b42cb53ff6022ff5f51f25f355ef496fca4b06b316e78fcd`.
The index digest pins the collection of platform images without forcing amd64
on arm64 hosts.

To inspect the exact pinned reference independently:

```bash
docker buildx imagetools inspect \
  python:3.12.16-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
```

A patch tag documents the Python version and OS variant but can move when the
publisher rebuilds it. The digest selects immutable content and prevents silent
base changes. It also prevents automatic uptake of security fixes: update both
`FROM` references deliberately to a newly verified tag/digest, then rebuild and
validate. `--pull` alone does not update a pinned digest. Digest pinning provides
content integrity, not publisher-signature verification or proof of safety.

Direct Python requirements remain pinned. Transitive packages and wheel hashes
are not locked, so a pinned base does not make the entire build byte-for-byte
reproducible. No vulnerability-free claim is made.

### Dockerfile, instruction by instruction

| Instruction | Purpose and security effect |
| --- | --- |
| First `FROM ... AS builder` | Uses the verified lightweight Python image for dependency installation. |
| `WORKDIR /build` | Keeps build inputs separate from the final application directory. |
| `COPY requirements.txt` | Makes dependency caching independent of application source changes; excludes development requirements. |
| Builder `RUN` | Creates `/opt/venv` without its own pip, then uses the base image's pip to install only runtime requirements. `--no-cache-dir` avoids a download cache; `--no-compile` skips bytecode; `--only-binary=:all:` requires wheels and fails rather than invoking a source-build toolchain. |
| Second `FROM ... AS runtime` | Starts a separate stage from the exact same Python/OS base, avoiding interpreter and native-wheel compatibility differences. Builder input files and build layers are not inherited. |
| `ENV` | Enables immediate log output, disables runtime bytecode writes, disables user-site packages, and puts the dedicated virtual environment first in `PATH`. These values are public configuration, not secrets. |
| Runtime `RUN` | Creates a dedicated group and user with GID/UID 10001, no home directory, and a disabled login shell. No OS packages are installed. |
| `WORKDIR /app` | Sets the application working directory, owned by root. |
| `COPY --from=builder` | Copies only the installed virtual environment, not the builder's working directory or host virtual environment. Dependencies remain root-owned. |
| Application `COPY` | Copies only the four existing application Python files. Root ownership, group 10001, and mode 0440 let the service read its code without modifying it. |
| Directory `RUN chmod 0550 /app/app` | Restores read/traverse permission on the destination directory after `COPY` applies mode 0440. Python needs directory execute permission to import modules; the Python files remain non-executable at 0440. |
| `USER 10001:10001` | Runs Uvicorn and the health check as the dedicated non-root identity. |
| `EXPOSE 8000` | Documents the listening port; it does not publish it to the host. |
| `HEALTHCHECK` | Uses standard-library HTTP requests to `/health`; no curl installation. Checks every 30 seconds, allows 10 seconds for startup, has a 3-second HTTP timeout inside a 5-second Docker timeout, and marks unhealthy after three consecutive counted failures. |
| Exec-form `CMD` | Runs Python/Uvicorn directly as the main process, binds to `0.0.0.0:8000` inside the container, receives stop signals directly, and does not enable reload. |

Only wheel distributions are accepted. A build on an architecture without a
compatible wheel will fail intentionally; do not solve that by adding compilers
to the runtime image. The official slim base still contains its standard
interpreter, packaging utilities, shell, and OS libraries; this is not a
distroless image. No compiler, build toolchain, dev requirements, or OS package
is added by this Dockerfile.

### Build context and secrets

`.dockerignore` excludes everything by default, then allows only `Dockerfile`,
`.dockerignore`, `requirements.txt`, and the four application files. This covers
Git history, `.github`, `.env*`, local configuration, virtual environments,
bytecode and Pytest caches, IDE files, tests, development requirements, logs,
security reports, private keys/certificates, and future infrastructure folders.
New source files must be deliberately added to both the allowlist and `COPY`.

Explicit `COPY` instructions further limit what enters image layers. No secrets
are supplied through `ARG`, `ENV`, Compose, or image build inputs. The builder is
not a secret vault: a secret copied into a build stage could still persist in
build caches even if it were absent from the final image.

### Compose controls and their limits

| Setting | Threat reduced |
| --- | --- |
| `image: securequote:1.0.0`, `build.context: .` | Builds this project's Dockerfile and labels the resulting local artifact. The local image tag itself remains mutable. |
| `127.0.0.1:8001:8000` | Restricts the published host port to local access, reducing accidental exposure to the LAN. Uvicorn still needs `0.0.0.0` inside the container. |
| `user: "10001:10001"` | Explicitly retains the image's non-root identity at launch. |
| `read_only: true` | Prevents changes to the image root filesystem, reducing tampering and filesystem persistence after compromise. |
| `cap_drop: [ALL]` | Removes all optional Linux capabilities; port 8000 needs none. |
| `no-new-privileges:true` | Prevents privilege gains through setuid/setgid execution or file capabilities. |
| `cpus: 0.5` | Limits CPU consumption to half a CPU worth of execution time. |
| `mem_limit: 256m` | Caps container memory at 256 MiB; exceeding the limit can cause termination. |
| `pids_limit: 64` | Limits processes and threads to reduce process exhaustion. |

These are service-level Compose settings used by standard local Docker Compose;
they do not rely on Swarm's `deploy` section. Host kernel/cgroup support is still
required. There is one service, an ordinary project bridge network, no privileged
mode, no host networking, no Docker socket mount, and no volumes. The Dockerfile
health check is inherited without duplication.

The current API has no file persistence or temporary-file requirement. Bytecode
writes are disabled and output goes to standard streams, so no writable tmpfs
is configured. If a future feature needs `/tmp`, add a small, explicitly sized
tmpfs with restrictive mount options rather than making the root filesystem
writable.

Image-level controls travel with the artifact: base selection, included files,
ownership, default user, command, and health check. Runtime controls are supplied
by Compose or equivalent `docker run` flags: read-only root, capability removal,
privilege restrictions, limits, and host port binding. An operator can override
image defaults or omit runtime controls.

These measures reduce available tools, writable locations, privileges, and host
exposure. They do not prevent every dependency exploit, memory-resident attack,
data leak, or shared-kernel escape. They do not implement authentication, TLS,
network egress restrictions, dependency scanning, signatures, or an SBOM. An
unhealthy status is a signal; Docker does not automatically restart the container
because of that status alone.

### Validation commands for Ubuntu

Actual validation on **2026-12-27**, from the Windows development workspace:

| Check | Actual result |
| --- | --- |
| Base tag and index digest | Verified using Docker Hub registry inspection. |
| Compose configuration | `docker compose config --format json` succeeded with Docker Compose v5.5.1; resolved settings match the controls above. |
| Existing unit/API tests | **43 passed in 23.24 seconds**, Python 3.12.10, no warnings. These ran locally, not inside a container. |
| Local dependency consistency | `pip check`: no broken requirements found. |
| Docker daemon | Available: Docker Desktop Linux engine 29.8.0. |
| Image build/startup | Passed after correcting application directory permissions from 0440 to 0550; container became healthy. |
| Container API requests | Host port 8001: `/health` HTTP 200; `/quote` HTTP 200 with EUR 750.00 for the documented example. |
| Runtime restrictions | Verified live: UID/GID 10001, PID 1 capability sets all zero, `NoNewPrivs=1`, and a write to `/tmp` rejected with EROFS. Docker inspect confirms 0.5 CPU, 256 MiB, and 64 PIDs. |
| Runtime inventory/permissions | Verified four application files, root ownership/group 10001, file mode 0440, directory mode 0550, and no Pytest/HTTPX/pip/build-package distributions in the active venv. |
| Image size/history | Inspected: 130,527,060 bytes (about 130.5 MB). Runtime image ID: `sha256:d3f2596d1be2d2e6d24303861b8d73b3ed8916a9de450e5456fd93da50ef40d9`. |

The container is published on host port **8001** because another local service
already uses port 8000. Uvicorn and the Docker health check still use container
port 8000. The original import failure came from `COPY --chmod=0440` also applying
that mode to the destination directory. The subsequent `RUN chmod 0550 /app/app`
restores directory traversal without granting write access or making Python
source files executable. No application logic change was needed.

Validate, build, and wait for a healthy service:

```bash
docker compose config --quiet
docker compose up --build --detach --wait --wait-timeout 120
docker compose ps
container_id=$(docker compose ps --quiet securequote)
docker inspect --format '{{.State.Health.Status}}' "$container_id"
```

Then run the health and quote requests above. Inspect both the container
configuration and the running process:

```bash
docker inspect --format 'user={{.Config.User}} readonly={{.HostConfig.ReadonlyRootfs}} caps={{json .HostConfig.CapDrop}} security={{json .HostConfig.SecurityOpt}}' "$container_id"
docker inspect --format 'cpus={{.HostConfig.NanoCpus}} memory={{.HostConfig.Memory}} pids={{.HostConfig.PidsLimit}}' "$container_id"
docker compose exec -T securequote id
docker compose exec -T securequote python - <<'PY'
from pathlib import Path
import errno
import os

assert os.getuid() == os.getgid() == 10001
status = dict(line.split(":", 1) for line in Path("/proc/1/status").read_text().splitlines())
assert status["Uid"].split() == ["10001"] * 4
assert status["Gid"].split() == ["10001"] * 4
assert status["NoNewPrivs"].strip() == "1"
for capability_set in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    assert int(status[capability_set].strip(), 16) == 0
try:
    Path("/tmp/securequote-readonly-probe").touch()
except OSError as error:
    assert error.errno == errno.EROFS, error
else:
    raise AssertionError("Root filesystem unexpectedly writable")
print("Verified UID/GID, PID 1 privileges, dropped capabilities, and read-only root")
PY
```

Expected inspect values include `10001:10001`, `readonly=true`, `["ALL"]`,
`no-new-privileges:true`, 500000000 nanocpus, 268435456 memory bytes, and 64 PIDs.
`/tmp` is part of the read-only root and is not a separate tmpfs in this setup.

Inspect final image configuration, installed packages, application contents,
ownership, and tools:

```bash
docker image inspect securequote:1.0.0 --format 'bytes={{.Size}} user={{.Config.User}} workdir={{.Config.WorkingDir}}'
docker history --no-trunc securequote:1.0.0
docker compose exec -T securequote python - <<'PY'
from importlib.metadata import distributions
from pathlib import Path
import shutil
import stat

packages = {package.metadata["Name"].lower().replace("_", "-") for package in distributions()}
print("Runtime packages:", sorted(packages))
assert {"fastapi", "uvicorn", "pydantic"} <= packages
assert not {"pytest", "httpx", "httpx2", "pip", "setuptools", "wheel"} & packages
expected = {"__init__.py", "main.py", "schemas.py", "services.py"}
assert stat.S_IMODE(Path("/app/app").stat().st_mode) == 0o550
files = list(Path("/app/app").iterdir())
assert {file.name for file in files} == expected
assert {file.name for file in Path("/app").iterdir()} == {"app"}
for file in files:
    metadata = file.stat()
    assert metadata.st_uid == 0 and metadata.st_gid == 10001
    assert stat.S_IMODE(metadata.st_mode) == 0o440
for tool in ("cc", "gcc", "g++", "make"):
    assert shutil.which(tool) is None, tool
for excluded in ("/build", "/app/.git", "/app/.env", "/app/tests", "/app/requirements-dev.txt"):
    assert not Path(excluded).exists(), excluded
print("Verified runtime package set, application file allowlist, permissions, and excluded build/dev files")
PY
docker compose down
```

The package check examines the active `/opt/venv`; the official base's system
Python still includes its own pip outside that environment. These inventory and
history checks help review image contents but are not a secret scanner or
vulnerability audit. The image size must be measured from a successful build;
no final size is assumed in advance.

## DevSecOps CI and secure image delivery (Phases 3–4B)

The workflow runs on every push, pull request update, and manual dispatch. It
uses GitHub-hosted Ubuntu 24.04 runners. This implementation has not been pushed
or executed on GitHub automatically; local validation does not prove a successful
GitHub Actions run, registry publication, or OIDC signature verification.

```mermaid
flowchart LR
  E[Push / pull request / manual] --> A[application-tests]
  E --> S[secret-scanning]
  E --> T[static-analysis]
  E --> C[container-security]
  A --> G[security-gate]
  S --> G
  T --> G
  C --> G
  G --> P[publish-sign: trusted main push only]
  G --> N[security-notification: trusted main/demo push]
  C -. checksummed exact image archive .-> P
```

| Job | Purpose and evidence |
| --- | --- |
| `application-tests` | Python 3.12, existing requirements, `pip check`, all application/policy tests, JUnit XML. |
| `secret-scanning` | Open-source Gitleaks CLI scans checked-out source and available full Git history, including the PR head and merge candidate. Reports redact all matched values. |
| `static-analysis` | Semgrep Community Edition scans `app/` with reviewed local rules; Hadolint scans `Dockerfile`. JSON results omit source snippets. No hosted Semgrep service or token. |
| `container-security` | Validates Compose, builds once, records a commit-specific tag and image ID, verifies image defaults and the running process, then runs Trivy, Syft and Grype. |
| `security-gate` | Runs after all four jobs even after failures unless cancelled. Checks actual job results, artifact checksums, commit/run associations, and mandatory report contents; recomputes policies. |
| `security-notification` | Trusted main/demo pushes only. Revalidates existing evidence, creates/updates sanitized deduplicated issues for blocking findings, and closes specifically verified exact-fix remediations. Separate from publication authorization. |
| `publish-sign` | Only after a successful gate on a push to this repository's `main`: verifies/loads the exported image, pushes to GHCR, signs its digest with GitHub OIDC, and verifies the exact workflow identity and issuer. |

The first four jobs have no dependencies and can run in parallel. A failed
runtime or Trivy policy result is recorded without short-circuiting Syft/Grype.
Missing binaries, scan errors, invalid JSON, invalid SBOMs, and missing artifacts
are errors, never zero findings. A cancelled workflow cannot publish.

### Blocking decisions

| Control | Findings policy | Execution/evidence errors |
| --- | --- | --- |
| Application and policy tests | Any failing test blocks. | Block. |
| Gitleaks source/history scans | Any detected secret blocks. | Block. |
| Compose build/runtime/default user | Any failed mandatory check blocks. | Block. |
| Trivy | Only CRITICAL findings with a non-empty available fixed version block. | Block. |
| Syft/CycloneDX | Must contain valid inventory of OS and expected Python packages. | Block. |
| Grype analyzing Syft's SBOM | All vulnerability findings are informational. | Block: scan evidence remains mandatory. |
| Semgrep and Hadolint | Bonus findings are informational. | Block: an unsuccessful scan is not a clean result. |

Trivy first writes its **complete** JSON report with UNKNOWN, LOW, MEDIUM, HIGH
and CRITICAL findings, including unfixed vulnerabilities. A separate Python
policy evaluates severity and fixed-version fields. It does not use a globally
filtered `--ignore-unfixed` evidence report. Grype has no fail-on-severity option.

Syft inventories components; it does not identify vulnerabilities. The BOM is
validated offline against the vendored official CycloneDX 1.6/1.7 JSON schemas,
then checked for expected Debian and Python packages. Grype consumes this actual
`sbom.cdx.json`, rather than performing a second independent image scan.

### Exact image and release identity

The container job builds `securequote:1.0.0` once and records its local image ID.
It adds `securequote:sha-<commit>` without rebuilding. Runtime validation and
Trivy/Syft use that same image ID. The SBOM and Grype evidence are associated with
that build in checksummed metadata. After container controls pass, eligible main
pushes export that exact ID with `docker save` into a one-day transfer artifact.
Before export, a second redacted Gitleaks check of current source must pass, so
detected current secrets are not copied into an uploaded image archive. The
dedicated full-history secret job still determines the final global gate.
This archive is intermediate build output, not an approved release; publication
still waits for the global tests/secrets/static/evidence gate.

The release job checks the archive's SHA256 and the gate-approved image ID,
loads it, verifies the ID again, and tags it as:

```text
ghcr.io/wejden123cherif/securequote-devsecops:sha-<full-source-commit>
```

It does not rebuild or publish `latest`. It captures the digest returned by the
actual push and checks the remote manifest's config digest against the scanned
local image ID. A local image ID and a registry manifest digest are different
identifiers; both are recorded for their respective checks.

Pushing and signing are separate operations. Until Cosign signing **and**
verification succeed, publication metadata says `PUSHED_NOT_YET_VERIFIED`.
Only then does it say `SIGNED_AND_VERIFIED`. A failed signing attempt may leave
an unsigned SHA tag in GHCR; downstream deployment must reject it.

Verification uses these exact values, with no unrestricted identity regexp:

```text
Identity: https://github.com/wejden123cherif/securequote-devsecops/.github/workflows/devsecops.yml@refs/heads/main
Issuer:   https://token.actions.githubusercontent.com
```

Example downstream verification, replacing the digest with a verified release
record and using the pinned Cosign CLI:

```bash
cosign verify \
  --certificate-identity 'https://github.com/wejden123cherif/securequote-devsecops/.github/workflows/devsecops.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/wejden123cherif/securequote-devsecops@sha256:REPLACE_WITH_PUBLISHED_DIGEST
```

Never deploy solely because a tag exists or a push succeeded. Signature
verification establishes provenance for the signed digest, not absence of all
vulnerabilities or approval of future vulnerability database changes.

### Permissions, reports, and operational requirements

Global `contents: read` and `persist-credentials: false` apply throughout.
Only `publish-sign` receives `packages: write` and `id-token: write`. It uses
the automatically generated GitHub token for GHCR; no PAT or long-lived signing
key is required. Registry authentication is confined to that trusted job and a temporary
Docker configuration. Only `security-notification` receives `issues: write`,
using the built-in token on exact trusted main/demo pushes. `pull_request_target`
is not used. Event data is passed as
environment variables, not inserted into shell commands.

Actions are pinned to official release commit SHAs, with release comments.
Linux scanner binaries are pinned by version and verified release asset SHA256;
the installer never executes downloaded installation scripts. Exact pins and
upstream sources are in [security/tools.json](security/tools.json). Semgrep and
JSON Schema validator versions are CI-only dependencies. Existing runtime pins
are unchanged. The dependency closure is not hash-locked, and vulnerability
databases are intentionally refreshed; results can change between runs.

Each producing job uploads a separately named 30-day evidence artifact even on
failure. Reports include JUnit XML, redacted Gitleaks JSON, sanitized static
analysis JSON, full Trivy JSON, CycloneDX JSON, Grype JSON, policy decisions,
commit/run/image metadata, tool pins and SHA256 checksums. The transfer image is
retained for one day. No credential files or whole workspace are uploaded.
Markdown job summaries distinguish PASS, FAIL, ERROR, SKIPPED and INFORMATIONAL.

Report download, upload or integrity errors block release. Use **Re-run all
jobs** after a failed run: evidence is bound to the current run attempt, so
re-running only failed jobs cannot silently reuse old evidence. Cleanup uses
`always()` and a unique Compose project name. Hard runner termination can still
prevent shell cleanup; GitHub-hosted runners are disposable.

For initial GHCR setup, check repository Actions permissions and account/org
package policies. New packages may be private even when source is public. Set
package visibility deliberately, link it to this repository, and grant this
repository Actions write access if an existing package does not inherit access.
Public read access requires a public package; private consumers need appropriate
registry authentication. No visibility or repository setting is changed by this
implementation. Public-repository Actions and free artifact quotas are sufficient
for an assessment, but artifact retention/storage still needs monitoring.

The image and scanner downloads, vulnerability databases, GitHub artifacts,
GHCR, and public Sigstore/Fulcio/Rekor endpoints require network availability.
Unavailable services cause an explicit error, not a successful clean scan.

### Governance, risk and selected compliance alignment

Technical controls enforce delivery policy; a versioned catalog connects them
to modeled risks, responsible roles, human treatment decisions and audit evidence.
This educational project demonstrates selected technical alignment, not ISO
certification or full DORA compliance. No real management approvals are claimed.

<!-- governance-catalog:start -->

| Control | ISO alignment (exact references need licensed verification) | DORA | Evidence / boundary |
| --- | --- | --- | --- |
| CTL-001 Secret detection | A.8.28 | Article 9&#40;1&#41; | reports/secrets/status.json; reports/secrets/gitleaks-git.json; reports/secrets/gitleaks-dir.json; reports/secrets/checksums.json; implemented |
| CTL-002 Fixable CRITICAL vulnerabilities | A.8.8 | Article 9&#40;1&#41;, Article 25&#40;1&#41; | reports/container/status.json; reports/container/build.json; reports/container/trivy.json; reports/container/checksums.json; implemented |
| CTL-004 Mandatory SBOM | A.5.9 | Article 8&#40;1&#41;, Article 8&#40;6&#41; | reports/container/status.json; reports/container/build.json; reports/container/sbom.cdx.json; reports/container/checksums.json; implemented |
| CTL-010 Image signing and verification | A.8.24, A.8.32 | Article 9 | reports/release/status.json; reports/release/publication.json; reports/release/cosign-verification.json; reports/release/checksums.json; implemented |
| CTL-011 Vulnerability exceptions | 6.1.2, 6.1.3, A.5.2, A.8.8 | Article 6, Article 8 | reports/container/status.json; reports/container/exceptions.json; reports/container/checksums.json; implemented |
| CTL-012 Security notifications | A.8.8, A.5.2 | Article 6, Article 9 | reports/notifications/status.json; reports/notifications/notifications.json; reports/notifications/checksums.json; implemented |

<!-- governance-catalog:end -->

The [governance guide](docs/governance.md) defines scope, objectives and PDCA.
The [18-policy catalog](docs/security-policy.md), [16-risk assessment](docs/risk-management.md),
[RACI](docs/responsibilities.md), [detailed mapping](docs/compliance.md) and
[scoped applicability extract](docs/statement-of-applicability.md) explain the model.
Likelihood × impact (1-5 each) is an educational choice, not a mandated formula.
Exceptions are owned, justified, approval-tracked and time-bounded; CI never
approves risk and cannot waive Trivy. Grype findings remain informational.

The read-only [compliance report](docs/continuous-compliance.md) aggregates actual
evidence after gate/notification/release completion, with explicit missing/error/
historical states and no compliance percentage. Run:

```bash
python -m scripts.validate_governance
python -m scripts.governance_docs --check
python -m scripts.compliance_report --inputs gate-input
```

[Incident runbooks](docs/incident-response.md) cover triage, containment, recovery
and learning; public Issues are not regulatory incident reporting.
[Evidence retention](docs/evidence-retention.md) explains SHA256 verification,
30-day report artifacts, one-day image archives and authenticity limitations.
Kubernetes/Kyverno and local pull-based CD have since been added with offline
tests; the original catalog's operational verification boundary is retained.
Falco, Terraform/Checkov, Grafana and an external archive remain absent locally;
there is no implemented compliance dashboard or external storage integration.
See [actual validation](security/local-validation.md); hosted execution of these
new changes is not yet verified. [Summary isolation](docs/reporting.md) prevents
unit-test fixtures from appearing as real pipeline findings.

Local validation on 2026-12-29: **307 tests passed** using Python 3.12.10;
Actionlint 1.7.12, catalog/document checks and `pip check` passed. The simulated
CI command files and existing security reports stayed unchanged during tests.

### Validation, review, and interview guide

Phase 4A adds [vulnerability exception management](security/exceptions.md) using
existing scanner reports. The two Perl candidates are pending, not approved.
Exceptions never override fixable-critical Trivy blocking; Grype findings remain
informational. See [governance and compliance objectives](docs/compliance.md) for
selected ISO/IEC 27001:2022 and DORA mappings, evidence, planned controls and gaps.

See [security/README.md](security/README.md) for file responsibilities, safe fake
secret demonstrations, local commands, GitLab comparisons, limitations, and
troubleshooting. Application and policy tests share the existing Pytest command:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m pip check
python -m scripts.install_tools actionlint
```

Actual local results and incomplete vulnerability scans are recorded in
[security/local-validation.md](security/local-validation.md). Local checks do
not establish that the hosted workflow or signed image delivery succeeded.

On Ubuntu, add the installer destination to PATH and run Actionlint:

```bash
export PATH="$PWD/.venv/ci-bin:$PATH"
actionlint .github/workflows/devsecops.yml
docker compose config --quiet
```

Review and commit manually when satisfied:

```bash
git status --short
git diff -- .gitignore .dockerignore requirements-dev.txt README.md
git diff --no-index /dev/null .github/workflows/devsecops.yml
git add .github/workflows/devsecops.yml scripts security tests/test_security_policy.py tests/test_security_gate.py .gitignore .dockerignore requirements-dev.txt README.md
git diff --cached --check
git diff --cached --stat
git commit -m "feat: add security gates and signed GHCR image delivery"
git push origin HEAD
```

`git diff --no-index` returns exit code 1 when it displays the new file; that is
expected. Inspect the staged scripts/configurations too before committing.
Pushing main can publish/sign after a successful gate; use a feature branch for
initial validation. Then inspect GitHub's Actions tab, or, with GitHub CLI:

```bash
gh run list --workflow devsecops.yml --limit 5
gh run watch RUN_ID --exit-status
gh run view RUN_ID --log-failed
gh run download RUN_ID --dir downloaded-evidence
```

Replace `RUN_ID` with the actual run identifier. A successful release must have
`SIGNED_AND_VERIFIED` publication evidence and successful Cosign verification.
No commit, push, registry publication, or GitHub run was performed automatically.

Phase 4B adds a separate least-privilege GitHub Issue notification job for
verified blocking findings on trusted pushes to `main` and the exact
`demo/trivy-security-gate` branch. It reuses scan evidence, deduplicates by
finding/branch and closes only specifically verified exact-fix remediations.
The mandatory gate, exception rules and main-only publication conditions remain
unchanged. See the [notification operations guide](security/notifications.md)
and [governance mapping](docs/compliance.md) for permissions, limitations,
evidence and GitLab CI/CD comparisons. Local validation results are recorded
in [security/local-validation.md](security/local-validation.md).

Implementation, testing and documentation were assisted by OpenAI Codex. The
repository owner should review the changes and be able to explain and modify
them independently during the assessment interview.
