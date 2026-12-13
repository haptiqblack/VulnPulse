# Stage 1: Build and minify Preact + Tailwind CSS static frontend
FROM node:22-alpine AS frontend-builder
WORKDIR /frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

# Stage 2: Build Python virtual environment and strip build/cache bloat
FROM python:3.13-slim AS python-builder
WORKDIR /build

RUN python -m venv /opt/venv
COPY backend/requirements.txt /tmp/requirements.txt
RUN /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
    && /opt/venv/bin/pip uninstall -y pip setuptools wheel >/dev/null 2>&1 || true \
    && rm -rf /opt/venv/bin/pip* /opt/venv/lib/python3.13/site-packages/pip* \
       /opt/venv/lib/python3.13/site-packages/setuptools* \
       /opt/venv/lib/python3.13/site-packages/wheel* \
    && find /opt/venv -type d -name "__pycache__" -exec rm -rf {} + \
    && find /opt/venv -type d -name "tests" -exec rm -rf {} + \
    && find /opt/venv -type f -name "*.pyc" -delete

# Stage 3: Minimal non-root runtime image (< 150 MB target)
FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    DATA_DIR=/data \
    PORT=8080 \
    TZ=UTC

RUN groupadd -g 1000 appuser \
    && useradd -u 1000 -g 1000 -s /usr/sbin/nologin -M appuser \
    && mkdir -p /app /data \
    && chown -R appuser:appuser /app /data \
    && chmod 700 /data

COPY --from=python-builder /opt/venv /opt/venv
COPY backend/app /app/app
COPY --from=frontend-builder /frontend/dist /app/static
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
    && chmod +x /usr/local/bin/docker-entrypoint.sh \
    && chown -R appuser:appuser /app

WORKDIR /app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/opt/venv/bin/python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8080') + '/api/health', timeout=3)"]

USER appuser
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
