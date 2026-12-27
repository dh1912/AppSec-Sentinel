# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: build - cai thu vien Python vao virtualenv rieng
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt ./
RUN pip install --upgrade pip setuptools wheel && pip install -r requirements.txt

# ---------------------------------------------------------------------------
# Stage 2: runtime - image chay that, user khong phai root
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    XDG_CACHE_HOME=/tmp/.cache

RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
    && /usr/local/bin/python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
    && rm -rf /usr/local/lib/python3.12/ensurepip /root/.cache

RUN groupadd --system --gid 10001 appsec \
    && useradd --system --uid 10001 --gid appsec --home-dir /app --shell /usr/sbin/nologin appsec

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
RUN find /opt/venv /usr/local/lib/python3.12 -path '*pip*' \( -name '*.cdx.json' -o -name '*.spdx.json' \) -delete

COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
COPY docker-entrypoint.sh ./
# Mo hinh ML (neu co) - thu muc models/ luon ton tai, ke ca khi chi co README.md
COPY models ./models

USER appsec

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)"]

ENTRYPOINT ["/bin/sh", "/app/docker-entrypoint.sh"]