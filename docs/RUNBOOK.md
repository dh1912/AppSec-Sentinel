# Sổ tay Vận hành (RUNBOOK) — AppSec Sentinel

Tài liệu này cung cấp các lệnh thao tác thực tế cho việc sinh khóa bí mật, xoay vòng khóa không gián đoạn, xử lý chặn nhầm (false positive) và đọc nhật ký kiểm toán.

## 1. Sinh khóa bí mật chuẩn Production

Chạy trên máy quản trị tin cậy (không commit giá trị vào Git hoặc file `.env.example`):

```bash
# 1. POSTGRES_PASSWORD & REDIS_PASSWORD (>= 24 ký tự)
python3 -c "import secrets; print(secrets.token_urlsafe(32))"

# 2. SOC_ADMIN_PASSWORD (>= 10 ký tự, không dùng giá trị mặc định)
python3 -c "import secrets; print(secrets.token_urlsafe(20))"

# 3. SOC_TOKEN_SECRET (FastAPI, >= 32 ký tự) & BFF_TOKEN_SECRET (Express BFF, >= 32 ký tự, KHÁC SOC_TOKEN_SECRET)
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
python3 -c "import secrets; print(secrets.token_urlsafe(48))"

# 4. FIM_AGENT_TOKEN (>= 16 ký tự) & METRICS_TOKEN (>= 16 ký tự cho /metrics và /api/v1/health/details)
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
python3 -c "import secrets; print(secrets.token_urlsafe(32))"

# 5. BFF_SERVICE_TOKEN (>= 32 ký tự — bắt buộc ở production để suy khóa HKDF-SHA256)
python3 -c "import secrets; print(secrets.token_urlsafe(48))"

# 6. TOTP_ENCRYPTION_KEY (Fernet 32-byte urlsafe base64)
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

## 2. Xoay vòng khóa BFF (`BFF_SERVICE_TOKEN`) không gián đoạn

Quy trình 2 bước nhờ `BFF_KEY_ID`, `BFF_PREVIOUS_KEY_ID` và `BFF_SERVICE_TOKEN_PREVIOUS`:

1. **Bước 1 — Nạp khóa mới làm `current`, giữ khóa cũ làm `previous` trên `sentinel-api`:**
   ```bash
   NEW_BFF=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
   ```
   Cập nhật `backend/.env`:
   ```env
   BFF_SERVICE_TOKEN_PREVIOUS=<token_cu>
   BFF_PREVIOUS_KEY_ID=current
   BFF_SERVICE_TOKEN=<NEW_BFF>
   BFF_KEY_ID=key-2026-q2
   ```
   Tái tạo `sentinel-api` trước:
   ```bash
   docker compose -f backend/docker-compose.yml up -d --force-recreate sentinel-api
   ```
   Lúc này `sentinel-bff` vẫn ký bằng `<token_cu>` (`key_id=current`) và vẫn được chấp nhận.

2. **Bước 2 — Chuyển `sentinel-bff` sang ký bằng khóa mới:**
   Cập nhật `FASTAPI_SERVICE_KEY_ID=key-2026-q2` trong `backend/.env` (Compose tự truyền `BFF_SERVICE_TOKEN` sang `FASTAPI_SERVICE_TOKEN`), sau đó tái tạo `sentinel-bff`:
   ```bash
   docker compose -f backend/docker-compose.yml up -d --force-recreate sentinel-bff
   ```

3. **Bước 3 — Thu hồi khóa cũ sau khi xác nhận không còn lỗi `BFF-SIGNATURE-FAIL`:**
   Xóa trống `BFF_SERVICE_TOKEN_PREVIOUS=` trong `backend/.env` và recreate `sentinel-api`.

## 3. Xoay vòng khóa mã hóa TOTP (`TOTP_ENCRYPTION_KEY`)

Nhờ `MultiFernet` và CLI `app.tools.rotate_totp_key`, người dùng không cần thiết lập lại 2FA:

1. **Sinh khóa Fernet mới:**
   ```bash
   python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```
2. **Cấu hình song song khóa mới & khóa cũ trong `backend/.env`:**
   ```env
   TOTP_ENCRYPTION_KEY=<NEW_FERNET_KEY>
   TOTP_ENCRYPTION_KEYS_PREVIOUS=<OLD_FERNET_KEY>
   ```
   (Nếu cần giữ nhiều khóa cũ qua nhiều chu kỳ, phân tách bằng dấu phẩy.)
3. **Tái tạo `sentinel-api`:** Người dùng đăng nhập bằng khóa cũ sẽ được tự động mã hóa lại bằng `<NEW_FERNET_KEY>` ngay khi xác thực TOTP thành công.
4. **Chạy công cụ xoay khóa hàng loạt cho toàn bộ bảng `user_accounts`:**
   ```bash
   # Kiểm tra trước (không ghi DB)
   docker compose -f backend/docker-compose.yml exec sentinel-api python -m app.tools.rotate_totp_key --dry-run

   # Thực thi xoay khóa chính thức
   docker compose -f backend/docker-compose.yml exec sentinel-api python -m app.tools.rotate_totp_key
   ```
5. **Xác nhận `failed=0` và `rotated` khớp số user cũ**, sau đó gỡ `<OLD_FERNET_KEY>` khỏi `TOTP_ENCRYPTION_KEYS_PREVIOUS` và recreate `sentinel-api`.

## 4. Xoay vòng `SOC_TOKEN_SECRET`, `BFF_TOKEN_SECRET`, `METRICS_TOKEN`, `FIM_AGENT_TOKEN`, DB & Redis

- **`SOC_TOKEN_SECRET` (FastAPI, xoay khóa không gián đoạn):** Đặt `SOC_TOKEN_SECRET_PREVIOUS=<secret_cu>`, cập nhật `SOC_TOKEN_SECRET=<secret_moi>` và tăng `SOC_TOKEN_KEY_ID=k2` trong `backend/.env` rồi recreate `sentinel-api`. Sau khi phiên cũ hết hạn, xóa `SOC_TOKEN_SECRET_PREVIOUS`.
- **`BFF_TOKEN_SECRET` (Express BFF, tách biệt hoàn toàn khỏi `SOC_TOKEN_SECRET`):** Đặt `BFF_TOKEN_SECRET_PREVIOUS=<bff_secret_cu>`, cập nhật `BFF_TOKEN_SECRET=<bff_secret_moi>` (bắt buộc khác `SOC_TOKEN_SECRET`) và tăng `BFF_TOKEN_KEY_ID=bff-k2` rồi recreate `sentinel-bff`. Để thu hồi tức thì phiên của một tài khoản cụ thể (kể cả phiên BFF nhờ đối chiếu `X-Acting-Ver` với `token_version` trong DB), dùng `POST /api/v1/users/{username}/password`, `PATCH /api/v1/users/{username}` hoặc `DELETE /api/v1/users/{username}`.
- **`METRICS_TOKEN`:** Cập nhật `METRICS_TOKEN` trong `backend/.env` và cấu hình header `X-Metrics-Token` của Prometheus scraper, sau đó recreate `sentinel-api`.
- **`FIM_AGENT_TOKEN`:** Cập nhật `backend/.env` và recreate `sentinel-api` (và mọi agent FIM ngoài nếu có).
- **`POSTGRES_PASSWORD`:** Đổi mật khẩu user PostgreSQL trước (`ALTER USER sentinel WITH PASSWORD '...';`), cập nhật `backend/.env`, recreate `sentinel-api`.
- **`REDIS_PASSWORD`:** Cập nhật `backend/.env` và recreate đồng thời `redis` và `sentinel-api`.

## 5. Xử lý chặn nhầm (False Positive) & Whitelist

1. **Lấy token quản trị (qua HTTPS):**
   ```bash
   TOKEN=$(curl -sk -X POST https://localhost/api/v1/auth/login \
     -H "Content-Type: application/json" \
     -d '{"username":"admin","password":"<SOC_ADMIN_PASSWORD>"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
   ```
2. **Gỡ chặn IP ngay lập tức (xóa khỏi DB, Redis và đồng bộ lại `blocked_ips.conf`):**
   ```bash
   curl -sk -X DELETE -H "Authorization: Bearer $TOKEN" \
     https://localhost/api/v1/firewall/block/203.0.113.50
   ```
3. **Đưa IP vào Whitelist (tự động xóa negative cache `sentinel:wl_neg:*` và gỡ chặn nếu đang bị chặn):**
   ```bash
   curl -sk -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"ip":"203.0.113.50","label":"Office NAT / Scanner"}' \
     https://localhost/api/v1/firewall/whitelist
   ```
4. **Nếu cần đồng bộ cưỡng bức toàn bộ Redis + Whitelist cache + `blocked_ips.conf`:**
   ```bash
   curl -sk -X POST -H "Authorization: Bearer $TOKEN" \
     https://localhost/api/v1/firewall/resync
   ```
5. **Nếu rule gây false positive diện rộng:** tạm chuyển rule sang chế độ `detect_only` thay vì tắt hẳn, bổ sung mẫu đó vào `backend/tests/holdout/benign.json` rồi tinh chỉnh regex ở `backend/app/engine/detector.py`.

## 6. Đọc Audit Log & Sự kiện Bảo mật Nội bộ

- **Qua API (`admin`):**
  ```bash
  curl -sk -H "Authorization: Bearer $TOKEN" \
    "https://localhost/api/v1/audit?limit=50"
  ```
- **Qua PostgreSQL trực tiếp (chỉ đọc):**
  ```bash
  docker compose -f backend/docker-compose.yml exec postgres \
    psql -U sentinel -d sentinel -c "SELECT occurred_at, actor, actor_role, action, target, outcome, ip_address FROM audit_logs ORDER BY occurred_at DESC LIMIT 25;"
  ```
- **Theo dõi sự kiện `BFF-SIGNATURE-FAIL` và `WAF-ERROR`:**
  ```bash
  docker compose -f backend/docker-compose.yml exec postgres \
    psql -U sentinel -d sentinel -c "SELECT occurred_at, attack_type, source_ip, method, endpoint, matched_pattern FROM attack_events WHERE attack_type IN ('BFF-SIGNATURE-FAIL', 'WAF-ERROR') ORDER BY occurred_at DESC LIMIT 25;"
  ```
- **Lưu ý bảo mật:** Mọi sự kiện `BFF-SIGNATURE-FAIL` và `WAF-ERROR` đều được throttle tối đa 1 bản ghi / 30s cho mỗi cặp `(attack_type, source_ip, endpoint)` để chống tràn DB.

## 7. Quan sát, Cảnh báo ngoài & Đánh giá Detector

- **Log JSON có correlation ID:** đặt `LOG_FORMAT=json` trong `backend/.env`. Mỗi request nhận hoặc sinh `X-Request-ID` và gắn vào log JSON.
- **Metrics Prometheus (`X-Metrics-Token`):** `/metrics` và `/api/v1/health/details` **không** chấp nhận mọi IP private mà yêu cầu header `X-Metrics-Token` khớp `METRICS_TOKEN` (hoặc chữ ký BFF / Bearer token vai trò `viewer` trở lên). Cấu hình `prometheus.yml` với `authorization` hoặc `http_headers` (`X-Metrics-Token: <METRICS_TOKEN>` — xem chú thích trong `docs/observability/prometheus-alerts.yml`); Nginx WAF trả `404` cho `/metrics` và `/api/v1/health/details` từ Internet.
- **Healthcheck chi tiết:** `GET /api/v1/health/details` (kèm `X-Metrics-Token` hoặc token `viewer`) trả `200` khi PostgreSQL, Redis và thư mục FIM đều truy cập được; trả `503` (`"status": "degraded"`) khi có thành phần lỗi. Khi Express BFF không gọi được FastAPI, dashboard trả `503` (`backendUnavailable: true`) thay vì fallback sang Simulation.
- **Cảnh báo ngoài (Slack/Telegram/SMTP/Webhook):** điền các biến `ALERT_*` trong `backend/.env`. Mặc định chỉ chấp nhận `https://` tới địa chỉ công khai (`ALERT_ALLOW_PRIVATE_WEBHOOKS=false`) để chống SSRF, tự dedup trong `ALERT_DEDUP_SECONDS` và leo thang mức độ sau `ALERT_ESCALATE_AFTER_COUNT` lần lặp.
- **Đánh giá chất lượng phát hiện:**
  ```bash
  python3 scripts/eval_detector.py --corpus eval --min-recall 0.98 --max-fp-rate 0.02 --csv docs/benchmarks/detector_eval_v2.csv
  python3 scripts/eval_detector.py --corpus holdout --min-recall 0.95 --max-fp-rate 0.05 --csv docs/benchmarks/detector_holdout_v2.csv
  python3 scripts/eval_detector.py --corpus holdout_blind --min-recall 0.90 --max-fp-rate 0.03 --csv docs/benchmarks/detector_holdout_blind.csv
  ```
- **Khởi tạo / khôi phục 2FA ngoài băng tần cho admin (bắt buộc khi `ADMIN_2FA_BOOTSTRAP_REQUIRED=true` ở production):**
  ```bash
  cd backend && python -m app.tools.bootstrap_2fa --user admin
  ```
  Lệnh in `TOTP_SECRET`, `OTPAUTH_URI` và 8 `RECOVERY_CODES` **một lần duy nhất**, đồng thời tăng `token_version` để thu hồi phiên cũ.
- **Giới hạn kết nối & tài nguyên:** điều chỉnh `WAF_MAX_SCAN_BYTES` (262144), `MAX_WS_CONNECTIONS` (200), `MAX_SSE_CLIENTS` (100) và `PUBLIC_WS_ORIGIN` khi chạy sau proxy WebSocket ngoài.
- **Giới hạn tốc độ theo username & Known-good IP:** điều chỉnh `AUTH_RATE_LIMIT_PER_USER_PER_MIN` (mặc định `10`/phút/username) và `KNOWN_GOOD_IP_TTL_HOURS` (mặc định `24` giờ).
- **WebAuthn/Passkey:** tham khảo thiết kế triển khai tại `docs/WEBAUTHN_DESIGN.md` (`backend/app/core/webauthn.py`).

## 8. Build Docker Image & Biến môi trường bắt buộc

Hai Dockerfile multi-stage đã có sẵn tại `Dockerfile` (Express BFF + React, `node:22-alpine`, `USER node`, `HEALTHCHECK` tới `/api/health`) và `backend/Dockerfile` (FastAPI, `python:3.12-slim`, không `gcc` ở runtime, `USER appsec` UID `10001`, `docker-entrypoint.sh` chạy `alembic upgrade head` rồi Uvicorn, `HEALTHCHECK` tới `/api/v1/health`).

```bash
# Kiểm tra cấu hình Compose
docker compose -f backend/docker-compose.yml config -q

# Build riêng từng image (khớp .github/workflows/ci.yml)
docker build -t appsec-sentinel-backend:local -f backend/Dockerfile backend
docker build -t appsec-sentinel-bff:local -f Dockerfile .
```

**Biến môi trường bắt buộc khi chạy production (`APP_ENV=production` mặc định / `NODE_ENV=production`):**
- Backend (`backend/.env`): `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `SOC_ADMIN_PASSWORD`, `SOC_TOKEN_SECRET` (>= 32 ký tự), `FIM_AGENT_TOKEN` (>= 16 ký tự), `BFF_SERVICE_TOKEN` (>= 16 ký tự, khuyến nghị >= 32), `METRICS_TOKEN` (>= 16 ký tự), `TOTP_ENCRYPTION_KEY` (Fernet key). (Môi trường dev phải đặt tường minh `APP_ENV=development`.)
- BFF (`.env` gốc): `SOC_ADMIN_PASSWORD` (hoặc `SOC_BOOTSTRAP_TOKEN`), `BFF_TOKEN_SECRET` (>= 32 ký tự, **khác** `SOC_TOKEN_SECRET`), `FASTAPI_BACKEND_URL` và `FASTAPI_SERVICE_TOKEN` (= `BFF_SERVICE_TOKEN`) khi nối FastAPI; `TLS_CERT_PATH`/`TLS_KEY_PATH` hoặc `EXTERNAL_TLS_PROXY=true`.
- Không ghi giá trị secret thật vào Git, Dockerfile hoặc `.dockerignore` (đã loại `.env*`, `.data/`, `nginx/certs/*.key`, `*.crt`, `*.pem`).


