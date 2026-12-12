FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[serve,image,pdf]" \
    && useradd --system --no-create-home --shell /usr/sbin/nologin sentinel

# Default policy; mount your own over it:
#   -v ./my-policy.yaml:/etc/upload-sentinel/policy.yaml:ro
COPY examples/policy.yaml /etc/upload-sentinel/policy.yaml
ENV UPLOAD_SENTINEL_POLICY=/etc/upload-sentinel/policy.yaml

USER sentinel
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"

# Set UPLOAD_SENTINEL_API_KEY (e.g. from a secret): the service refuses to listen on 0.0.0.0
# without one. On a private network where a proxy controls access, add --allow-unauthenticated.
CMD ["upload-sentinel", "serve", "--host", "0.0.0.0", "--port", "8080"]
