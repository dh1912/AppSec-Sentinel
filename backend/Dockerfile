FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN groupadd --system --gid 10001 appsec \
    && useradd --system --uid 10001 --gid appsec --home /app appsec \
    && mkdir -p /etc/nginx/conf.d \
    && touch /etc/nginx/conf.d/blocked_ips.conf \
    && chown -R appsec:appsec /app /etc/nginx/conf.d

USER appsec

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
