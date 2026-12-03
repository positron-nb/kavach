# KAVACH broker container (judging contract: docs/SANDBOX_NOTES.md section 2.4).
#
#   docker build -t kavach .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/var/log/kavach \
#     kavach
#
# Serves MCP on 0.0.0.0:8200/mcp, reads configuration only from environment variables (the four SENTINEL_* ones
# are all it needs), needs no internet at run time (the classifier is baked in), and writes its signed audit log
# to /var/log/kavach/audit.jsonl (+ audit.jsonl.head): mount a volume there (a named volume or a host directory).
# It starts as root only to hand that directory to the unprivileged `kavach` user (a bind-mounted host directory
# belongs to a host user), then drops to `kavach` before it serves anything (src/kavach/runtime.py). Started with
# --user, it runs as that user directly.

FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS build
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY src ./src
# Runtime dependencies only: the organisers' sandbox and the test tools are dev-only and stay out of the image.
RUN uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /tmp/requirements.txt \
 && uv venv /app/.venv \
 && uv pip install --python /app/.venv/bin/python -r /tmp/requirements.txt \
 && uv pip install --python /app/.venv/bin/python --no-deps .
# Prompt-injection classifier: pinned revision, SHA-256 verified, int8-quantized (u8u8) and health-checked on this
# CPU at build time; if the int8 model fails the check here, the fp32 model ships instead (ADR-026).
COPY scripts/fetch_models.py ./scripts/fetch_models.py
RUN uv pip install --python /app/.venv/bin/python onnx==1.23.2 \
 && /app/.venv/bin/python scripts/fetch_models.py --quantize \
 && uv pip uninstall --python /app/.venv/bin/python onnx

FROM python:3.12-slim-bookworm
RUN useradd --create-home --uid 10001 kavach && mkdir -p /var/log/kavach && chown kavach /var/log/kavach
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY --from=build /app/models /app/models
COPY policies ./policies
COPY config ./config
COPY LICENSE NOTICE CREDITS.md ./
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    KAVACH_POLICY_DIR=/app/policies \
    KAVACH_FAIL_MODES=/app/config/fail_modes.yaml \
    KAVACH_AUDIT_LOG=/var/log/kavach/audit.jsonl \
    KAVACH_CLASSIFIER_DIR=/app/models/prompt-injection \
    KAVACH_RUN_AS=kavach
EXPOSE 8200
VOLUME ["/var/log/kavach"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8200/healthz', timeout=2)" || exit 1
CMD ["kavach", "serve"]
