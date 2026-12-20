# Stage 1: build wheel without dev dependencies
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip wheel --no-cache-dir --wheel-dir /wheels ".[gateway,crypto]"

# Stage 2: minimal runtime image with non-root user
FROM python:3.12-slim AS runtime

RUN groupadd --gid 10001 zenith \
    && useradd --uid 10001 --gid 10001 --create-home --shell /sbin/nologin zenith

WORKDIR /app
COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir --no-index --find-links=/wheels "zenith-ai[gateway,crypto]" \
    && rm -rf /wheels \
    && mkdir -p /config \
    && chown -R zenith:zenith /app /config

USER zenith
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=2)"

ENTRYPOINT ["zenith"]
CMD ["gateway", "--privacy-policy", "/config/privacy.yaml", "--policy", "/config/zenith.yaml", "--host", "0.0.0.0", "--port", "8787"]
