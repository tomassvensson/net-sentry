FROM python:3.13-slim

LABEL maintainer="net-sentry"
LABEL description="Net Sentry - Network Device Visibility Tracker"

WORKDIR /app

# Install system dependencies for network scanning
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    net-tools \
    iproute2 \
    iputils-ping \
    bluetooth \
    bluez \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency files first for better layer caching
COPY pyproject.toml uv.lock ./

# Install the locked Python dependencies from wheels only (no setup scripts run)
COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /usr/local/bin/uv
RUN uv sync --frozen --no-cache --no-install-project --no-build --extra tracing --python-preference only-system && \
    rm /usr/local/bin/uv
ENV PATH="/app/.venv/bin:$PATH"

# Copy application source
COPY src/ src/
COPY config.yaml.example config.yaml

# Create data directory
RUN mkdir -p src/data

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV BTWIFI_CONTINUOUS=true
ENV BTWIFI_SCAN_INTERVAL=60

# Run as non-root user
RUN useradd -m -s /bin/bash btwifi
USER btwifi

ENTRYPOINT ["python", "-m", "src.main"]
