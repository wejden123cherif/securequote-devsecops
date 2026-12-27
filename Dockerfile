# Official multi-platform image index verified on Docker Hub, 2026-12-27.
FROM python:3.12.16-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder

WORKDIR /build

# Copy dependency definitions first so source changes reuse this build layer.
COPY requirements.txt ./requirements.txt

# Use wheels only: no compiler or source-build toolchain is needed.
# The system pip installs into a venv that does not contain its own pip.
RUN python -m venv --without-pip /opt/venv \
    && python -m pip --python /opt/venv install \
        --no-cache-dir --only-binary=:all: --no-compile -r requirements.txt

FROM python:3.12.16-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONNOUSERSITE=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10001 securequote \
    && useradd --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin securequote

WORKDIR /app

# Dependencies and application code remain root-owned and non-writable by the app.
COPY --from=builder /opt/venv /opt/venv
COPY --chown=0:10001 --chmod=0440 \
    app/__init__.py app/main.py app/schemas.py app/services.py ./app/

# COPY also applies its mode to the destination directory; allow group traversal.
RUN chmod 0550 /app/app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; response = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3); raise SystemExit(0 if response.status == 200 else 1)"]

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
