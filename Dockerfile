# syntax=docker/dockerfile:1.7
ARG PYTHON_IMAGE=python:3.12-slim-bookworm

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-deps .

# ---- test stage: `docker build --target test .` runs the unit tests
FROM base AS test
COPY requirements-dev.txt .
RUN pip install -r requirements-dev.txt
COPY tests ./tests
COPY config ./config
COPY templates ./templates
RUN LOGGEN_CACHE=/tmp/cache LOGGEN_STATE=/tmp/state LOGGEN_PCAP_DIR=/tmp/pcap LOGGEN_OUTPUT_DIR=/tmp/out \
    LOGGEN_TEMPLATES=/app/templates loggen -c config/generator.yml validate && pytest -q

# ---- runtime
FROM base AS runtime
LABEL org.opencontainers.image.title="loggen" \
      org.opencontainers.image.description="Synthetic enterprise log generator for Detection Engineering purposes"
RUN groupadd --system --gid 10001 loggen && useradd --system --uid 10001 --gid loggen --home /app loggen \
 && mkdir -p /data/cache /data/state /data/pcap /var/log/loggen /sink && chown -R loggen:loggen /data /var/log/loggen /sink
COPY --chown=loggen:loggen config ./config
COPY --chown=loggen:loggen templates ./templates
ENV LOGGEN_CONFIG=/app/config/generator.yml LOGGEN_TEMPLATES=/app/templates
USER loggen
VOLUME ["/data", "/var/log/loggen"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["loggen", "health"]
ENTRYPOINT ["loggen"]
CMD ["run"]
