# AppSec Sentinel — Python Backend

Thư mục này chứa cụm dịch vụ backend bảo mật viết bằng Python (**FastAPI + PostgreSQL 16 + Redis 7 + Nginx WAF**), đóng vai trò **IDS + chặn trước khi chuyển tiếp (pre-app 403) + WAF/Firewall Enforcer**:

1. **Nền tảng, Docker & Alembic (`Dockerfile`, `docker-entrypoint.sh`, `alembic/`)**:
   - Multi-stage `Dockerfile`: stage builder cài đặt wheel bằng `gcc`, stage runtime `python:3.12-slim` không chứa trình biên dịch và chạy dưới user không đặc quyền `appsec` (`UID 10001`).
   - `docker-entrypoint.sh`: thực thi `alembic upgrade head` (có PostgreSQL advisory lock trong `alembic/env.py`) trước khi chạy Uvicorn.
   - Chuỗi migration `0001_initial_schema` -> `0002_rule_mode` -> `0003_vuln_last_seen` -> `0004_rbac_audit_2fa` -> `0005_rule_anomaly_threshold` -> `0006_totp_encryption_and_recovery` -> `0007_token_version_and_rule_controls` -> `0008_ml_detection_metadata`.

2. **Bảo mật, Middleware & FIM (`app/core/`, `app/middleware/`, `app/agent/`, `app/tools/`)**:
   - `app/core/config.py`: Mặc định `APP_ENV=production` (fail-closed nếu thiếu secret; dev phải đặt tường minh `APP_ENV=development`). Ở môi trường `development`, khi bỏ trống `SOC_TOKEN_SECRET`, `FIM_AGENT_TOKEN` hoặc `TOTP_ENCRYPTION_KEY`, hệ thống sinh một lần và ghi nguyên tử vào `.data/dev-secrets.json` (quyền `0600`) để các worker Uvicorn dev dùng chung khóa.
   - `app/core/security.py`: Bearer token (HMAC-SHA256 bắt buộc claim `role`); xác thực BFF bằng **HKDF-SHA256 HMAC** (`X-BFF-Key-Id`, `X-BFF-Timestamp`, `X-BFF-Nonce`, `X-BFF-Signature`, `X-Acting-User`, `X-Acting-Role`, `X-Acting-Ver`) ràng buộc `METHOD`, canonical path/query, SHA-256 raw body, độ lệch tối đa `30s`, chống replay qua Redis atomic `SET NX EX 90` (**fail-closed HTTP 503** khi Redis lỗi), đối chiếu `token_version` & vai trò mới nhất từ PostgreSQL, hỗ trợ xoay khóa `current` / `previous`; băm mật khẩu `scrypt`; mã hóa TOTP bằng **Fernet / MultiFernet** (`TOTP_ENCRYPTION_KEY` + `TOTP_ENCRYPTION_KEYS_PREVIOUS`); chống replay `last_used_totp_step` kèm khóa dòng `SELECT FOR UPDATE`; mã khôi phục dùng một lần.
   - `app/middleware/http_collector.py`: Pure ASGI middleware bắt buộc HTTPS trong production, chỉ miễn quét cho request nội bộ từ proxy tin cậy không mang `X-Forwarded-For`/`X-Real-IP` của client thật, giới hạn body (HTTP 413), lưu `raw_body_sha256` vào `scope["state"]`, quét `username`/`totp_code` trên `/api/v1/auth/login` mà **không bao giờ lưu trường `password`**, bắt lỗi không mong muốn trong `inspect_signatures` (ghi sự kiện `WAF-ERROR` có throttle và trả `403` nếu `FAIL_CLOSED_ON_WAF_ERROR=true`).
   - `app/agent/fim_watcher.py`: Daemon Watchdog + `hashlib.sha256` giám sát `FIM_WATCH_PATHS` với khóa leader Redis (`sentinel:fim:leader`) và tự dừng observer khi mất lock.
   - `app/tools/rotate_totp_key.py` & `app/tools/bootstrap_2fa.py`: CLI xoay khóa mã hóa TOTP offline (`python -m app.tools.rotate_totp_key [--dry-run]`) và khởi tạo 2FA ngoài băng tần cho admin (`python -m app.tools.bootstrap_2fa --user admin`).

3. **Động cơ Phát hiện Hai Pha (`app/engine/`)**:
   - `app/engine/detector.py`: Chuẩn hóa URL/Unicode/Hex/HTML nhiều tầng; kiểm tra độ sâu JSON (`MAX_JSON_NESTING_DEPTH=200`) bằng fast-path trước `json.loads` và duyệt stack lặp (chống `RecursionError`); **Phase 1** chấm điểm chữ ký & cộng dồn bất thường (hỗ trợ `enforce` / `detect_only`); **Phase 2** giới hạn tần suất qua Redis ZSET Sliding Window.
   - `app/engine/ml_classifier.py`: Bộ phân loại ML tùy chọn đứng cạnh bộ luật (`ML_ENABLED=false`, `ML_MODE=detect_only` mặc định), kiểm tra SHA-256 trước `joblib.load` và giới hạn độ dài payload (`ML_MAX_PAYLOAD_CHARS=4096`), fail-safe khi thiếu/sai checksum.
   - `app/engine/vuln_scanner.py`: Quét phụ thuộc qua `pip-audit --local` có khóa phân tán trên Redis, khóa `cve_id::component`, theo dõi chuyển trạng thái `Open` / `Resolved`.

4. **RBAC, Enforcer & Nginx WAF (`app/main.py`, `app/enforcer/`, `nginx/`)**:
   - `app/main.py`: RBAC 3 vai trò (`viewer`, `analyst`, `admin`), khóa đăng nhập theo `(username, ip)` và ngưỡng toàn cục, chống user enumeration bằng dummy `scrypt`, tự động mã hóa lại TOTP khi giải mã bằng khóa cũ, ghi sự kiện `BFF-SIGNATURE-FAIL` có throttle (30s), dọn dẹp `audit_logs` theo retention, WebSocket `/ws/alerts`.
   - `app/enforcer/firewall.py` & `nginx/`: Ghi nguyên tử `blocked_ips.conf` theo TTL; `sync_whitelist_cache` xóa ngay negative cache `sentinel:wl_neg:*` khi nạp lại/khởi động hoặc thêm whitelist; `nginx-waf` định tuyến `/api/v1/` & `/ws/` tới `sentinel-api` (`172.28.0.12:8000`) và `/` & `/api/stream` (SSE tắt buffering) tới `sentinel-bff` (`172.28.0.14:3000`).

## Biến môi trường (`backend/.env`)

Tham khảo mẫu tại [`.env.example`](../.env.example):

| Biến | Bắt buộc (Prod) | Mặc định | Mô tả |
| --- | --- | --- | --- |
| `APP_ENV` | Mặc định `production` | `production` | Môi trường chạy (`production` mặc định; phải đặt `development` khi chạy dev) |
| `BFF_NODE_ENV` | Không | `production` | `NODE_ENV` cho container `sentinel-bff` |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | Có | `sentinel` / *(trống)* | Thông số kết nối PostgreSQL |
| `REDIS_PASSWORD` | Có | *(trống)* | Mật khẩu xác thực Redis |
| `SOC_ADMIN_PASSWORD` | Có | *(trống)* | Mật khẩu tài khoản admin gốc (>= 10 ký tự) |
| `SOC_TOKEN_SECRET` | Có | *(tự sinh dev-secrets)* | Secret ký Bearer token của FastAPI (>= 32 ký tự) |
| `BFF_TOKEN_SECRET` | Có (BFF) | *(tự sinh khi dev)* | Secret ký Bearer token riêng của Express BFF (>= 32 ký tự, **khác** `SOC_TOKEN_SECRET`) |
| `FIM_AGENT_TOKEN` | Có | *(tự sinh dev-secrets)* | Token nội bộ xác thực cảnh báo FIM (>= 16 ký tự) |
| `METRICS_TOKEN` | Có | *(trống)* | Token >= 16 ký tự cho header `X-Metrics-Token` truy cập `/metrics` và `/api/v1/health/details` |
| `TOTP_ENCRYPTION_KEY` | Có | *(tự sinh dev-secrets)* | Khóa Fernet chính (32-byte urlsafe base64) mã hóa `totp_secret` |
| `TOTP_ENCRYPTION_KEYS_PREVIOUS` | Tuỳ chọn | *(trống)* | Danh sách khóa Fernet cũ (phân tách dấu phẩy) phục vụ xoay khóa `MultiFernet` |
| `BFF_SERVICE_TOKEN` | Có | *(trống)* | Token gốc (>= 16 ký tự) suy khóa HKDF-SHA256 xác thực request từ BFF |
| `BFF_SERVICE_TOKEN_PREVIOUS` | Tuỳ chọn | *(trống)* | Token BFF cũ trong cửa sổ xoay khóa không gián đoạn |
| `BFF_KEY_ID` / `BFF_PREVIOUS_KEY_ID` | Không | `current` / `previous` | Định danh khóa dùng trong `X-BFF-Key-Id` |
| `FASTAPI_SERVICE_KEY_ID` | Không | `current` | Key ID Express BFF gửi sang FastAPI |
| `TRUSTED_PROXIES` | Khuyến nghị | `["172.28.0.13/32","172.28.0.14/32"]` | Danh sách IP `/32` của `nginx-waf` & `sentinel-bff` |
| `NGINX_TRUSTED_PROXY_CIDRS` | Khi `EXTERNAL_TLS_TERMINATION=true` | *(trống)* | Bắt buộc khai báo rõ CIDR `/32` của TLS proxy ngoài |
| `BFF_TRUSTED_PROXIES` | Trong Compose | `172.28.0.13/32` | IP proxy tin cậy của container `sentinel-bff` (chỉ `nginx-waf`) |
| `CORS_ALLOWED_ORIGINS` | Khuyến nghị | `["https://localhost"]` | Danh sách Origin hợp lệ |
| `REQUIRE_HTTPS_IN_PRODUCTION` | Không | `true` | Chặn HTTP thường trong production |
| `TLS_TERMINATED_BY_PROXY` / `EXTERNAL_TLS_TERMINATION` | Tuỳ kiến trúc | `true` / `false` | Khai báo proxy hoặc TLS termination ngoài |
| `REQUIRE_2FA` | Không | `true` (prod) / `false` (dev) | Bắt buộc TOTP 2FA khi chạy production |
| `ADMIN_2FA_BOOTSTRAP_REQUIRED` | Không | `true` (prod) / `false` (dev) | Bắt buộc bootstrap 2FA ngoại tuyến cho `admin`/`soc-admin` thay vì cấp `enrollment_token` qua mạng |
| `FAIL_CLOSED_ON_REDIS_ERROR` | Không | `true` (prod) / `false` (dev) | Fail-closed (`HTTP 503` + bỏ qua chu kỳ `ttl_reaper_loop`) khi Redis lỗi |
| `BLOCK_DEEPLY_NESTED_JSON` | Không | `true` | Chặn JSON lồng quá sâu (> 200 cấp) chống DoS |
| `FAIL_CLOSED_ON_WAF_ERROR` | Không | `false` | Trả HTTP 403 thay vì cho qua khi bộ lọc WAF phát sinh ngoại lệ |
| `ACCOUNT_LOCKOUT_THRESHOLD` / `ACCOUNT_LOCKOUT_MINUTES` | Không | `5` / `15` | Ngưỡng khóa đăng nhập sai theo `(username, ip)` & thời gian khóa |
| `AUDIT_RETENTION_DAYS` / `MAX_AUDIT_LOGS` | Không | `180` / `50000` | Lưu trữ & cắt tỉa nhật ký kiểm toán `audit_logs` |
| `EVENT_RETENTION_DAYS` / `MAX_ATTACK_EVENTS` | Không | `30` / `5000` | Lưu trữ & cắt tỉa bảng `attack_events` |
| `ENABLE_IPTABLES` | Không | `false` | Tắt mặc định trong container không đặc quyền (`cap_drop: ALL`) |
| `UVICORN_WORKERS` | Không | `2` | Số worker Uvicorn khi chạy Docker Compose |
| `ML_ENABLED` | Không | `false` | Bật lớp phát hiện ML bổ sung cạnh bộ luật |
| `ML_MODEL_PATH` | Không | `models/payload_clf.joblib` | Đường dẫn artefact mô hình ML (`joblib`) |
| `ML_MODEL_SHA256` | Khi bật ML | *(trống)* | Checksum SHA-256 64 ký tự hex bắt buộc khớp trước khi nạp mô hình |
| `ML_BLOCK_THRESHOLD` / `ML_REVIEW_THRESHOLD` | Không | `0.98` / `0.68` | Khớp ngưỡng mặc định `payload_clf.meta.json`; nếu bỏ trống env, `MlClassifier` tự đọc ngưỡng từ `.meta.json` khi `sha256` khớp mô hình |
| `ML_MODE` | Không | `detect_only` | Mặc định chỉ cảnh báo, không tự chặn IP (`detect_only` / `enforce`) |

## Chuẩn bị TLS & Khởi chạy Docker Compose

`docker-compose.yml` chạy mặc định ở `APP_ENV=production` trên mạng cô lập `172.28.0.0/24` (IP tĩnh `172.28.0.10`..`14`), không mở trực tiếp cổng `8000` (`sentinel-api`) hoặc `3000` (`sentinel-bff`) ra host:

1. **Cách 1 — Mount chứng chỉ TLS vào Nginx WAF (`backend/nginx/certs/`):**
   ```bash
   mkdir -p backend/nginx/certs
   openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
     -keyout backend/nginx/certs/tls.key \
     -out backend/nginx/certs/tls.crt \
     -subj "/CN=localhost"
   ```
2. **Cách 2 — Sau TLS reverse proxy ngoài (Cloudflare / ALB / Ingress):**
   Đặt `EXTERNAL_TLS_TERMINATION=true`, `TLS_TERMINATED_BY_PROXY=true` và chỉ định đúng IP `/32` của proxy ngoài trong `TRUSTED_PROXIES` và `NGINX_TRUSTED_PROXY_CIDRS` (entrypoint sẽ fail-closed nếu `NGINX_TRUSTED_PROXY_CIDRS` để trống).

Tạo `backend/.env` từ `backend/.env.example`, sinh secret theo [`../docs/RUNBOOK.md`](../docs/RUNBOOK.md), rồi khởi chạy:

```bash
cd backend
# Production (chỉ dùng docker-compose.yml, Dashboard & API đều qua Nginx HTTPS 443):
docker compose -f docker-compose.yml up --build -d

# Phát triển cục bộ (tự động nạp docker-compose.override.yml, mở 127.0.0.1:8000 và 127.0.0.1:3000):
docker compose up --build -d
```

## Migration Alembic, Xoay khóa TOTP & Kiểm thử

```bash
cd backend
alembic upgrade head

# Kiểm tra (dry-run) và thực thi xoay khóa TOTP bằng MultiFernet:
python -m app.tools.rotate_totp_key --dry-run
python -m app.tools.rotate_totp_key

# Unit tests & corpus (tương thích unittest chuẩn và pytest)
python3 -m unittest discover -s tests -v

# Integration tests với PostgreSQL 16 & Redis 7 thật (qua Docker Compose profile ci)
docker compose -f docker-compose.yml --profile ci up --build --abort-on-container-exit integration-test
```

## Đo hiệu năng (Benchmark)

```bash
# Đo trực tiếp DetectionEngine trong bộ nhớ (đã kiểm chứng: 2556.8 req/s, p50=0.135ms, p95=0.471ms, p99=1.100ms)
python3 scripts/benchmark.py --mode engine --requests 1000 --csv docs/benchmarks/engine-benchmark.csv

# Đo thông lượng API ingest thực tế qua HTTPS (cần Postgres + Redis + FastAPI đang chạy)
python3 scripts/benchmark.py --mode api --base-url https://localhost --password "$SOC_ADMIN_PASSWORD" --requests 300 --concurrency 10
```
