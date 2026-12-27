#!/bin/sh
set -eu

BLOCKLIST="${NGINX_BLOCKLIST:-/etc/nginx/blocklist/blocked_ips.conf}"
BLOCKLIST_DIR="${NGINX_BLOCKLIST_DIR:-/etc/nginx/blocklist}"
CONF_TARGET="${NGINX_CONF_TARGET:-/etc/nginx/conf.d/default.conf}"
TLS_CERT="${NGINX_TLS_CERT:-/etc/nginx/certs/tls.crt}"
TLS_KEY="${NGINX_TLS_KEY:-/etc/nginx/certs/tls.key}"
APP_ENV_VAL="${APP_ENV:-production}"
EXTERNAL_TLS="${EXTERNAL_TLS_TERMINATION:-false}"
TRUSTED_CIDRS="${NGINX_TRUSTED_PROXY_CIDRS:-}"
BFF_UPSTREAM="${NGINX_BFF_UPSTREAM:-http://172.28.0.14:3000}"

validate_cidr() {
  _cidr="$1"
  case "$_cidr" in
    ""|*[!0-9a-fA-F.:/]*)
      return 1
      ;;
  esac
  # Accept only valid IPv4 (optional /0-32) or IPv6 (optional /0-128) tokens; reject whitespace, ';', or garbage
  printf '%s\n' "$_cidr" | grep -Eq '^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}(/([0-9]|[12][0-9]|3[0-2]))?|[0-9a-fA-F:]+:[0-9a-fA-F:]*(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?)$'
}

# Khoi tao thu muc blocklist rieng cho sentinel-api (UID 10001) va tep blocked_ips.conf rong
mkdir -p "$BLOCKLIST_DIR"
if [ ! -f "$BLOCKLIST" ]; then
  touch "$BLOCKLIST"
fi
# Tam dua ve root truoc khi chmod de khong can cap_add FOWNER neu tep da thuoc UID 10001 tu lan chay truoc
chown 0:0 "$BLOCKLIST_DIR" "$BLOCKLIST" 2>/dev/null || true
chmod 0755 "$BLOCKLIST_DIR" 2>/dev/null || true
chmod 0644 "$BLOCKLIST" 2>/dev/null || true
chown 10001:10001 "$BLOCKLIST_DIR" "$BLOCKLIST" 2>/dev/null || true

if [ -f "$TLS_CERT" ] && [ -f "$TLS_KEY" ]; then
  cat > "$CONF_TARGET" <<EOF
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
}

map \$uri \$api_csp_header {
    default "";
    ~^/api/v1/ "default-src 'self'; frame-ancestors 'none'; object-src 'none'";
    ~^/ws/     "default-src 'self'; frame-ancestors 'none'; object-src 'none'";
}

limit_req_zone \$binary_remote_addr zone=api_rate:10m rate=20r/s;
limit_conn_zone \$binary_remote_addr zone=conn_per_ip:10m;

server {
    listen 80;
    server_name _;
    server_tokens off;

    location = /api/v1/health {
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto http;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}

server {
    listen 443 ssl;
    server_name _;
    server_tokens off;
    client_max_body_size 256k;
    limit_req_status 429;
    limit_conn_status 429;

    ssl_certificate $TLS_CERT;
    ssl_certificate_key $TLS_KEY;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache shared:SSL:10m;
    ssl_session_tickets off;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Content-Security-Policy \$api_csp_header always;

    include $BLOCKLIST;

    location = /api/v1/health/details {
        return 404;
    }

    location = /metrics {
        return 404;
    }

    location = /api/v1/health {
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }

    location /api/v1/ {
        limit_req zone=api_rate burst=40 nodelay;
        limit_conn conn_per_ip 30;
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
    }

    location /ws/ {
        limit_req zone=api_rate burst=40 nodelay;
        limit_conn conn_per_ip 30;
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
    }

    location = /api/stream {
        limit_req zone=api_rate burst=10 nodelay;
        limit_conn conn_per_ip 10;
        proxy_pass $BFF_UPSTREAM;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location / {
        limit_req zone=api_rate burst=40 nodelay;
        limit_conn conn_per_ip 30;
        proxy_pass $BFF_UPSTREAM;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
EOF
elif [ "$APP_ENV_VAL" = "production" ]; then
  if [ "$EXTERNAL_TLS" = "true" ]; then
    REALIP_LINES=""
    GEO_LINES=""
    OLD_IFS="$IFS"
    IFS=','
    set -f
    for cidr in $TRUSTED_CIDRS; do
      while [ "${cidr# }" != "$cidr" ]; do cidr="${cidr# }"; done
      while [ "${cidr% }" != "$cidr" ]; do cidr="${cidr% }"; done
      [ -n "$cidr" ] || continue
      if ! validate_cidr "$cidr"; then
        echo "ERROR: Invalid CIDR in NGINX_TRUSTED_PROXY_CIDRS: $cidr" >&2
        exit 1
      fi
      REALIP_LINES="${REALIP_LINES}    set_real_ip_from ${cidr};
"
      GEO_LINES="${GEO_LINES}    ${cidr} 1;
"
    done
    set +f
    IFS="$OLD_IFS"
    if [ -z "$GEO_LINES" ]; then
      echo "ERROR: NGINX_TRUSTED_PROXY_CIDRS must be explicitly configured when EXTERNAL_TLS_TERMINATION=true." >&2
      exit 1
    fi

    cat > "$CONF_TARGET" <<EOF
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
}

map \$uri \$api_csp_header {
    default "";
    ~^/api/v1/ "default-src 'self'; frame-ancestors 'none'; object-src 'none'";
    ~^/ws/     "default-src 'self'; frame-ancestors 'none'; object-src 'none'";
}

geo \$realip_remote_addr \$is_trusted_tls_proxy {
    default 0;
$GEO_LINES}

map "\$is_trusted_tls_proxy:\$http_x_forwarded_proto" \$trusted_https_ok {
    default 0;
    "1:https" 1;
}

map \$trusted_https_ok \$proxy_forwarded_proto {
    default http;
    1 https;
}

limit_req_zone \$binary_remote_addr zone=api_rate:10m rate=20r/s;
limit_conn_zone \$binary_remote_addr zone=conn_per_ip:10m;

server {
    listen 80;
    server_name _;
    server_tokens off;
    client_max_body_size 256k;
    limit_req_status 429;
    limit_conn_status 429;

$REALIP_LINES    real_ip_header X-Forwarded-For;
    real_ip_recursive on;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Content-Security-Policy \$api_csp_header always;

    include $BLOCKLIST;

    location = /api/v1/health/details {
        return 404;
    }

    location = /metrics {
        return 404;
    }

    location = /api/v1/health {
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$proxy_forwarded_proto;
    }

    location /api/v1/ {
        if (\$trusted_https_ok != 1) {
            return 403;
        }
        limit_req zone=api_rate burst=40 nodelay;
        limit_conn conn_per_ip 30;
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
    }

    location /ws/ {
        if (\$trusted_https_ok != 1) {
            return 403;
        }
        limit_req zone=api_rate burst=40 nodelay;
        limit_conn conn_per_ip 30;
        proxy_pass http://sentinel-api:8000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
    }

    location = /api/stream {
        if (\$trusted_https_ok != 1) {
            return 403;
        }
        limit_req zone=api_rate burst=10 nodelay;
        limit_conn conn_per_ip 10;
        proxy_pass $BFF_UPSTREAM;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }

    location / {
        if (\$trusted_https_ok != 1) {
            return 403;
        }
        limit_req zone=api_rate burst=40 nodelay;
        limit_conn conn_per_ip 30;
        proxy_pass $BFF_UPSTREAM;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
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
        if nginx -s reload >/dev/null 2>&1; then
          LAST_HASH="$CUR_HASH"
        else
          echo "[NGINX-WAF] ERROR: nginx -s reload failed after blocklist change." >&2
        fi
      else
        echo "[NGINX-WAF] ERROR: nginx -t validation failed for updated $BLOCKLIST; skipping reload." >&2
        nginx -t >&2 || true
        LAST_HASH="$CUR_HASH"
      fi
    fi
  fi
done

wait "$NGINX_PID"
