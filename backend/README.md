# AppSec Sentinel — Python Backend

Thư mục này chứa cụm dịch vụ backend bảo mật viết bằng Python (FastAPI + PostgreSQL + Redis + Nginx WAF):

1. **Nền tảng & Thu thập (`app/core/`, `app/middleware/`, `app/agent/`)**:
   - `Dockerfile`, `docker-compose.yml` & `app/core/db.py`: Cụm PostgreSQL 16 + Redis 7 + FastAPI ASGI (chạy user không đặc quyền `appsec` UID `10001`) + Nginx WAF (hỗ trợ TLS cổng `443`).
   - `app/core/security.py`: Xác thực Bearer token (HMAC-SHA256), băm mật khẩu `scrypt`, phân giải IP nguồn đáng tin cậy từ proxy, kiểm tra HTTPS production và che dữ liệu nhạy cảm.
   - `app/middleware/http_collector.py`: Middleware bắt buộc HTTPS trong production, phân tách ranh giới control plane, chặn IP tức thì từ Redis và thu thập HTTP request/payload/status.
   - `app/agent/fim_watcher.py`: Daemon Watchdog + `hashlib.sha256` giám sát toàn vẹn tệp cấu hình trong `FIM_WATCH_PATHS` (tệp mới phát hiện chuyển sang `PendingApproval` để quản trị viên duyệt, chặn symlink trỏ ra ngoài watch root).

2. **Động cơ Phát hiện Đa lớp (`app/engine/`)**:
   - `app/engine/detector.py`: Chuẩn hóa URL/HTML chống né tránh, Regex SQLi/XSS và Redis ZSET Sliding Window cho Brute-force / DDoS.
   - `app/engine/vuln_scanner.py`: Quét lỗ hổng gói phụ thuộc bằng `pip-audit` (khóa tổng hợp `cve_id::component`, tự chuyển `Resolved` khi không còn xuất hiện) và rà soát cấu hình CORS.

3. **Cảnh báo Thời gian thực & Tự động Chặn (`app/main.py`, `app/enforcer/`, `nginx/`)**:
   - `app/main.py`: REST API xác thực Bearer, thu hồi token/WS ticket dùng chung qua Redis, Redis Lua rate-limit nguyên tử, đồng bộ FIM nhiều worker (`sentinel:fim_sync`) và WebSocket `/ws/alerts`.
   - `app/enforcer/firewall.py` & `nginx/entrypoint.sh`: Đồng bộ danh sách chặn theo TTL vào Redis, `blocked_ips.conf` (watcher bên trong container `nginx-waf` tự reload) và `iptables`, bảo vệ proxy tin cậy và API `POST /api/v1/firewall/resync`.

## Chuẩn bị TLS & Biến môi trường trước khi chạy Docker Compose

`docker-compose.yml` chạy mặc định với `APP_ENV=production` và **fail closed** nếu thiếu bí mật hoặc thiếu lớp TLS hợp lệ:

1. **Cách 1 (Khuyến nghị — Mount chứng chỉ TLS trực tiếp vào Nginx WAF):**
   Đặt cặp chứng chỉ tại `backend/nginx/certs/tls.crt` và `backend/nginx/certs/tls.key` (thư mục chứng chỉ cục bộ đã nằm trong `.gitignore`), ví dụ tự ký để kiểm thử nội bộ:

   ```bash
   mkdir -p backend/nginx/certs
   openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
     -keyout backend/nginx/certs/tls.key \
     -out backend/nginx/certs/tls.crt \
     -subj "/CN=localhost"
   ```

2. **Cách 2 (Đặt sau TLS reverse proxy ngoài như Cloudflare / ALB / Ingress):**
   Đặt `EXTERNAL_TLS_TERMINATION=true`, `TLS_TERMINATED_BY_PROXY=true` và khai báo dải IP proxy vào `TRUSTED_PROXIES`.

Tạo `backend/.env`:

```bash
cd backend
cat <<'EOF' > .env
POSTGRES_DB=sentinel
POSTGRES_USER=sentinel
POSTGRES_PASSWORD=<mat_khau_postgres_manh>
REDIS_PASSWORD=<mat_khau_redis_manh>
SOC_ADMIN_PASSWORD=<mat_khau_quan_tri_it_nhat_10_ky_tu>
SOC_TOKEN_SECRET=<chuoi_bi_mat_it_nhat_32_ky_tu>
FIM_AGENT_TOKEN=<token_noi_bo_fim_it_nhat_16_ky_tu>
TRUSTED_PROXIES=["172.16.0.0/12","127.0.0.1"]
CORS_ALLOWED_ORIGINS=["https://localhost","https://localhost:3000"]
EOF
```

## Khởi chạy & Kiểm tra

```bash
cd backend
docker compose up --build -d
```

Kiểm tra health endpoint công khai và đăng nhập qua HTTPS:

```bash
curl -k https://localhost/api/v1/health

TOKEN=$(curl -sk -X POST https://localhost/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"password":"<mat_khau_quan_tri>"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

curl -sk -H "Authorization: Bearer $TOKEN" https://localhost/api/v1/snapshot
```
