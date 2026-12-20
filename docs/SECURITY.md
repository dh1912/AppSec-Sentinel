# Tài liệu Bảo mật & Mô hình Đe dọa — AppSec Sentinel

Tài liệu này mô tả mô hình đe dọa (Threat Model), ranh giới tin cậy (Trust Boundaries), các kiểm soát bảo mật chính và danh sách kiểm tra trước khi triển khai production. Quy trình thao tác vận hành & xoay vòng khóa xem tại [`RUNBOOK.md`](./RUNBOOK.md).

## 1. Mô hình đe dọa & Ranh giới tin cậy

```text
[Internet / Untrusted Client / SOC Operator Browser]
        │  HTTPS :443 (TLS 1.2/1.3 Mozilla Intermediate + HSTS)
        ▼
[nginx-waf · 172.28.0.13]  ── Pre-app 403 (blocked_ips.conf) + Rate Limit 429
        │  HTTP nội bộ (mạng Docker cô lập 172.28.0.0/24)
        │  X-Forwarded-For / X-Forwarded-Proto đã chuẩn hóa
        ├──────────────────────────────────────┐
        ▼ (/api/v1/, /ws/)                     ▼ (/, /api/stream SSE)
[sentinel-api · 172.28.0.12:8000]      [sentinel-bff · 172.28.0.14:3000]
  ▲                                            │
  │  HTTP nội bộ (không mã hóa — xem cảnh báo) │
  │  X-BFF-Key-Id, X-BFF-Timestamp (<=30s),    │
  │  X-BFF-Nonce (Redis SET NX EX 90),         │
  │  X-BFF-Signature (HKDF-SHA256 HMAC trên    │
  │  METHOD + target + body SHA-256 + identity)│
  └────────────────────────────────────────────┘
        │
        ├──► [postgres · 172.28.0.10:5432] (Alembic 0001..0007, MultiFernet TOTP, scrypt)
        └──► [redis · 172.28.0.11:6379]    (Auth password, Blocklist, Rate Limit, BFF Nonce, FIM lock)
```

> **Cảnh báo rủi ro HTTP nội bộ:** `sentinel-bff` -> `sentinel-api` mặc định dùng HTTP nội bộ trong subnet `172.28.0.0/24` (`ALLOW_INTERNAL_HTTP_BACKEND=true`). Cơ chế ký **HKDF-SHA256 HMAC chỉ xác thực nguồn gọi, chống giả mạo và chống replay — hoàn toàn KHÔNG mã hóa payload**. Nếu chạy đa host, cụm Kubernetes không cô lập hoặc cần tuân thủ mã hóa dữ liệu in-transit nội bộ, hãy đặt mTLS (service mesh / sidecar TLS proxy) giữa `sentinel-bff` và `sentinel-api` và tắt `ALLOW_INTERNAL_HTTP_BACKEND`.

### Các biện pháp kiểm soát theo ranh giới tin cậy

1. **Client ngoài -> Nginx WAF (`172.28.0.13`)**:
   - Không thể giả mạo `X-Forwarded-For`, `X-Forwarded-Proto` hoặc `X-Sentinel-Client-Ip`: `nginx-waf` chỉ bật `set_real_ip_from` từ dải `NGINX_TRUSTED_PROXY_CIDRS` (bắt buộc khai báo tường minh khi `EXTERNAL_TLS_TERMINATION=true`, không có mặc định mở). `sentinel-bff` chỉ tin `172.28.0.13/32`; `sentinel-api` chỉ tin `172.28.0.13/32` và `172.28.0.14/32`.
   - Production fail-closed nếu thiếu chứng chỉ TLS (`/etc/nginx/certs/tls.crt`, `tls.key`) hoặc chưa khai báo `EXTERNAL_TLS_TERMINATION=true`.
   - Cổng `80` ở chế độ TLS chỉ phục vụ `location = /api/v1/health` cho Docker healthcheck; mọi đường dẫn khác chuyển hướng `301` sang HTTPS.
2. **Express BFF (`172.28.0.14`) -> FastAPI (`172.28.0.12`)**:
   - Cơ chế `X-Service-Token` kiểu cũ bị từ chối cứng (`HTTP 401` + ghi sự kiện `BFF-SIGNATURE-FAIL` có throttle 30s).
   - Mọi request ký bằng khóa suy ra từ **HKDF-SHA256** (salt `appsec-sentinel-bff-salt-v1`, info `appsec-sentinel-bff-hmac-v1`) trên thông điệp chuẩn:
     `METHOD \n canonical_path_and_sorted_query \n sha256(raw_body) \n timestamp \n nonce \n acting_user \n acting_role \n key_id`.
   - Cửa sổ lệch thời gian tối đa `30s`; nonce 16–64 ký tự hex được kiểm tra nguyên tử trên Redis (`SET sentinel:bffnonce:{key_id}:{nonce} 1 NX EX 90`). Nếu Redis không khả dụng khi kiểm tra nonce, FastAPI **fail-closed (`HTTP 503`)**; nếu phát hiện replay, từ chối `HTTP 401` và ghi `BFF-SIGNATURE-FAIL`.
   - Hỗ trợ xoay khóa không gián đoạn qua `BFF_SERVICE_TOKEN_PREVIOUS`, `BFF_KEY_ID`, `BFF_PREVIOUS_KEY_ID` và `FASTAPI_SERVICE_KEY_ID`.
   - Các tác vụ nền của BFF (cầu nối WebSocket, snapshot nền) ký bằng vai trò tối thiểu `viewer` (*least privilege*).
3. **Xác thực, RBAC & 2FA TOTP**:
   - 3 vai trò phân tách: `viewer` (chỉ đọc), `analyst` (xử lý sự kiện/rule/whitelist/unblock/FIM, không chặn thủ công IP mới hay quản trị user), `admin` (toàn quyền).
   - Mật khẩu lưu bằng `scrypt` ngẫu nhiên salt; kiểm tra user không tồn tại vẫn chạy `scrypt` giả (constant-time) và trả thông báo lỗi đồng nhất.
   - Endpoint `/api/v1/auth/login` vẫn quét chữ ký tấn công trên `username` và `totp_code` (ví dụ `admin'--`), nhưng **tuyệt đối không đưa trường `password` vào bộ quét hoặc bản ghi sự kiện**.
   - Khóa chống brute-force theo cặp `(username, ip)` chỉ tăng khi đăng nhập thất bại; IP đã từng đăng nhập thành công đầy đủ (password + TOTP nếu bật) được nhớ tối đa `KNOWN_GOOD_IP_TTL_HOURS` giờ (mặc định `24`) để miễn khóa lockout toàn cục, **bỏ qua IP proxy/BFF tin cậy**, và **xóa ngay khi đổi/đặt lại mật khẩu, xác minh 2FA, đổi vai trò hoặc xóa tài khoản**.
   - Express BFF luôn chuyển tiếp `POST /api/auth/login` sang FastAPI khi `FASTAPI_BACKEND_URL` được cấu hình (không còn nhánh xác thực admin cục bộ khi thiếu `totp_code`).
   - Khi `APP_ENV=production` và `REQUIRE_2FA=true`, đăng nhập chưa bật TOTP trả `403` kèm `enrollment_token` (`scope="2fa_enroll"`, TTL 10 phút) chỉ hợp lệ trên `/api/v1/auth/2fa/setup` và `/api/v1/auth/2fa/verify` (bị từ chối `403` trên mọi endpoint khác).
   - Các định danh dịch vụ nội bộ (`express-ws-bridge`, `service`, `system`) bị chặn `400` trên các route cá nhân (`setup_2fa`, `verify_2fa`, `change_own_password`). Khi `SOC_ADMIN_PASSWORD` được đặt qua env, mọi yêu cầu đổi/đặt lại mật khẩu tài khoản `admin`/`soc-admin` trả `409` và không tăng `token_version`.
   - `require_fim_or_admin_auth` và `_require_internal_or_viewer` truyền đúng `AsyncSession` từ `Depends(get_db)` vào `require_role` để kiểm tra `token_version` và vai trò mới nhất từ DB (không bỏ qua kiểm tra).
   - Bearer token cả ở Express BFF và FastAPI đều gắn `iss`, `aud`, `kid` và hỗ trợ xoay khóa không gián đoạn (`SOC_TOKEN_SECRET_PREVIOUS`). FastAPI đối chiếu thêm `token_version` (`ver`) và vai trò mới nhất từ DB; thu hồi token ở BFF lưu bền vững tại `sentinel-revoked.json` và fail-closed `HTTP 503` khi đầy bộ nhớ (không evict FIFO).
   - `totp_secret` và `pending_totp_secret` mã hóa đối xứng **Fernet / MultiFernet** (`TOTP_ENCRYPTION_KEY`, hỗ trợ khóa cũ `TOTP_ENCRYPTION_KEYS_PREVIOUS` và tự động mã hóa lại khi đăng nhập).
   - Khi `APP_ENV=production`, `REQUIRE_2FA` và `FAIL_CLOSED_ON_REDIS_ERROR` mặc định `true` (ghi cảnh báo nếu bị ghi đè xuống `false`). Ở `development`, mặc định là `false`.
4. **Phòng vệ Bộ lọc WAF & Độ bền vận hành**:
   - Kiểm tra độ sâu JSON (`MAX_JSON_NESTING_DEPTH=200`) bằng fast-path trước `json.loads` (định tuyến về `RULE-MALFORMED-01`) và duyệt phẳng cả khóa lẫn giá trị theo stack lặp để chống `RecursionError` / DoS CPU.
   - Tách bạch cờ `block_request` (`HTTP 403`) khỏi `auto_block` (cấm IP toàn cục), đồng thời hỗ trợ `RULE-NOSQLI-01` và `RULE-SSTI-01` ở chế độ `detect_only` mặc định.
   - Giới hạn quét `WAF_MAX_SCAN_BYTES` (mặc định `262144` byte, quét đầu + cuối khi vượt và ghi telemetry `Malformed-Input` có throttle); chặn IP trong `sentinel:blocked:*` ngay cả trên control-plane (trừ `/api/v1/health`, `/api/v1/health/details`, `/metrics`, `/api/v1/fim-alert`).
   - `/api/v1/health/details` và `/metrics` yêu cầu nguồn nội bộ loopback/private (không kèm `X-Forwarded-For`) hoặc token `viewer`; Nginx WAF trả `404` cho các path này từ ngoài.
   - Giới hạn rate-limit FIM alert fail-closed (`HTTP 503`) khi Redis lỗi; reaper TTL giữ Redis leader lock (`sentinel:reaper:leader`); cập nhật rule phát pub/sub `sentinel:rules_invalidate` để làm mới cache đa worker.
   - Ngoại lệ không mong muốn trong `inspect_signatures` được log đầy đủ, ghi sự kiện `WAF-ERROR` có throttle, và trả `HTTP 403` khi bật `FAIL_CLOSED_ON_WAF_ERROR=true`.
   - Che query/payload nhạy cảm (`token`, `password`, `api_key`, `secret`, `authorization`, `cookie`) trước khi lưu DB, phát WebSocket hay trả về Dashboard.
   - Khi khởi động hoặc gọi `resync_enforcement`, `sync_whitelist_cache` đồng bộ lại `sentinel:whitelist` và xóa `sentinel:wl_neg:*` để whitelist có hiệu lực tức thì.
   - Ở `development`, các khóa tự sinh (`soc_token_secret`, `fim_agent_token`, `totp_encryption_key`) được lưu nguyên tử vào `.data/dev-secrets.json` (quyền `0600`) để các worker Uvicorn dev dùng chung khóa; production vẫn fail-closed nếu thiếu env var.

## 2. Danh sách kiểm tra Pre-Deployment (Production)

- [ ] Sinh mới toàn bộ secret theo lệnh trong [`RUNBOOK.md`](./RUNBOOK.md): `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `SOC_ADMIN_PASSWORD`, `SOC_TOKEN_SECRET`, `FIM_AGENT_TOKEN`, `BFF_SERVICE_TOKEN`, `TOTP_ENCRYPTION_KEY`.
- [ ] Xác nhận `APP_ENV=production`, `BFF_NODE_ENV=production`, `REQUIRE_HTTPS_IN_PRODUCTION=true`.
- [ ] Xác nhận `TRUSTED_PROXIES` của FastAPI là `["172.28.0.13/32","172.28.0.14/32"]`, `BFF_TRUSTED_PROXIES` là `172.28.0.13/32`.
- [ ] Nếu bật `EXTERNAL_TLS_TERMINATION=true`, điền tường minh CIDR `/32` của reverse proxy ngoài vào `NGINX_TRUSTED_PROXY_CIDRS`.
- [ ] Kiểm tra chứng chỉ TLS tại `backend/nginx/certs/tls.crt` & `tls.key` (nếu terminate tại Nginx WAF).
- [ ] Cân nhắc bật `FAIL_CLOSED_ON_REDIS_ERROR=true`, `FAIL_CLOSED_ON_WAF_ERROR=true` và `REQUIRE_2FA=true` cho môi trường nhạy cảm.
- [ ] Khởi chạy bằng `docker compose -f docker-compose.yml up -d` (không nạp `docker-compose.override.yml`).
- [ ] Xác nhận migration Alembic đạt `0007_token_version_and_rule_controls`.
- [ ] Bật TOTP 2FA cho mọi tài khoản `admin` / `analyst` và lưu ngoại tuyến bộ `recovery_codes`.
