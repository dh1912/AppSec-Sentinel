FROM python:3.12-slim AS builder

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    UVICORN_WORKERS=2

COPY --from=builder /opt/venv /opt/venv
COPY alembic.ini ./alembic.ini
COPY alembic ./alembic
COPY requirements.txt ./requirements.txt
COPY app ./app
COPY models ./models
COPY docker-entrypoint.sh ./docker-entrypoint.sh

RUN groupadd --system --gid 10001 appsec \
    && useradd --system --uid 10001 --gid appsec --home /nonexistent --shell /usr/sbin/nologin appsec \
    && chown -R root:root /app \
    && chmod -R a+rX,go-w /app \
    && chmod 0755 /app/docker-entrypoint.sh \
    && mkdir -p /etc/nginx/blocklist \
    && touch /etc/nginx/blocklist/blocked_ips.conf \
    && chown -R appsec:appsec /etc/nginx/blocklist \
    && chmod 1777 /tmp

USER appsec

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)" || exit 1

ENTRYPOINT ["/bin/sh", "/app/docker-entrypoint.sh"]
