#!/bin/sh
set -eu

BLOCKLIST="/etc/nginx/conf.d/blocked_ips.conf"
CONF_TARGET="/etc/nginx/conf.d/default.conf"
TLS_CERT="${NGINX_TLS_CERT:-/etc/nginx/certs/tls.crt}"
TLS_KEY="${NGINX_TLS_KEY:-/etc/nginx/certs/tls.key}"
APP_ENV_VAL="${APP_ENV:-production}"
EXTERNAL_TLS="${EXTERNAL_TLS_TERMINATION:-false}"

# Khoi tao tep blocked_ips.conf rong neu volume moi chua co va dong bo quyen cho container sentinel-api (UID 10001)
if [ ! -f "$BLOCKLIST" ]; then
  touch "$BLOCKLIST"
fi
chown 10001:10001 /etc/nginx/conf.d "$BLOCKLIST" 2>/dev/null || true
chmod 0755 /etc/nginx/conf.d 2>/dev/null || true
chmod 0644 "$BLOCKLIST" 2>/dev/null || true

if [ -f "$TLS_CERT" ] && [ -f "$TLS_KEY" ]; then
  cat > "$CONF_TARGET" <<EOF
server {
    listen 80;
    server_name _;
    server_tokens off;
    return 301 https://\$host\$request_uri;
}

server {
    listen 443 ssl;
    server_name _;
    server_tokens off;
    client_max_body_size 256k;

    ssl_certificate $TLS_CERT;
    ssl_certificate_key $TLS_KEY;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    include /etc/nginx/conf.d/blocked_ips.conf;

    location / {
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
EOF
elif [ "$APP_ENV_VAL" = "production" ]; then
  if [ "$EXTERNAL_TLS" = "true" ]; then
    cat > "$CONF_TARGET" <<'EOF'
server {
    listen 80;
    server_name _;
    server_tokens off;
    client_max_body_size 256k;

    include /etc/nginx/conf.d/blocked_ips.conf;

    location = /api/v1/health {
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    }

    location / {
        if ($http_x_forwarded_proto != "https") {
            return 403;
        }
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
EOF
  else
    echo "ERROR: Production startup aborted. Mount TLS cert/key ($TLS_CERT, $TLS_KEY) or set EXTERNAL_TLS_TERMINATION=true behind a trusted TLS proxy." >&2
    exit 1
  fi
else
  cp /etc/nginx/templates/default-dev.conf "$CONF_TARGET"
fi

# Kiem tra cu phap Nginx truoc khi khoi chay
nginx -t

LAST_HASH="$(sha256sum "$BLOCKLIST" | awk '{print $1}')"

# Khoi chay Nginx o che do foreground trong background shell de watcher giam sat
nginx -g "daemon off;" &
NGINX_PID=$!

trap 'kill -TERM "$NGINX_PID" 2>/dev/null || true; wait "$NGINX_PID" 2>/dev/null || true' INT TERM

while kill -0 "$NGINX_PID" 2>/dev/null; do
  sleep 2
  if [ -f "$BLOCKLIST" ]; then
    CUR_HASH="$(sha256sum "$BLOCKLIST" | awk '{print $1}')"
    if [ "$CUR_HASH" != "$LAST_HASH" ]; then
      if nginx -t >/dev/null 2>&1; then
        nginx -s reload >/dev/null 2>&1 || true
        LAST_HASH="$CUR_HASH"
      fi
    fi
  fi
done

wait "$NGINX_PID"
