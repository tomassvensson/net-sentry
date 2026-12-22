ARG PYTHON_IMAGE=python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

FROM ${PYTHON_IMAGE} AS builder

ARG UV_VERSION=0.13.13

WORKDIR /app

ENV UV_COMPILE_BYTECODE=1
ENV UV_LINK_MODE=copy

# Resolve and install only from the committed universal lock.  --locked makes
# a stale pyproject/lock pair a build failure instead of silently re-resolving.
# Dependencies come from wheels only, so none of them can run a setup script.
RUN python -m pip install --no-cache-dir --only-binary :all: "uv==${UV_VERSION}"

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src/ src/
RUN uv sync --locked --no-dev --extra postgres --no-install-project --no-build --no-cache
# Only the project itself is built here; its dependencies are already installed.
# hadolint ignore=DL3059
RUN uv sync --locked --no-dev --extra postgres --no-editable --no-cache  # NOSONAR

FROM ${PYTHON_IMAGE}

LABEL maintainer="net-sentry"
LABEL description="Net Sentry - Network Device Visibility Tracker"

WORKDIR /app

# Take the security updates released since the base image was built, then install
# only the runtime tools needed by the enabled scanners. The app runs from its own
# virtual environment, so the image's pip (and the outdated libraries bundled in it) goes.
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
    net-tools \
    iproute2 \
    iputils-ping \
    bluetooth \
    bluez \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y pip

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV NET_SENTRY_CONTINUOUS=true
ENV NET_SENTRY_SCAN_INTERVAL=60
ENV PATH="/app/.venv/bin:${PATH}"

RUN useradd --create-home --shell /usr/sbin/nologin net-sentry

# Keep build tooling and source code out of the runtime image.
COPY --from=builder /app/.venv /app/.venv

COPY config.yaml.example config.yaml

RUN mkdir -p /app/data && chown -R net-sentry:net-sentry /app/data

USER net-sentry

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3).read()"]

ENTRYPOINT ["net-sentry"]
