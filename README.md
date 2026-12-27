# SecureQuote

A small Python 3.12 / FastAPI vehicle insurance quotation API for a DevSecOps
technical assessment. Version: **0.1.0**.

**The pricing model is a demonstration, not a real insurance pricing system or
an insurance offer.** No customer data is stored, and no external services are
called. The project contains the API, its unit/API tests, and Phase 2 secure
containerization.

## Project structure

```text
securequote-devsecops/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── schemas.py
│   └── services.py
├── tests/
│   ├── __init__.py
│   └── test_app.py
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
dependency lock. No vulnerability scan has been performed or security guarantee
made. Dependency scanning belongs to a later assessment phase.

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
