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
        ├──► [postgres · 172.28.0.10:5432] (Alembic 0001..0008, MultiFernet TOTP, scrypt)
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
     `METHOD \n canonical_path_and_sorted_query \n sha256(raw_body) \n timestamp \n nonce \n acting_user \n acting_role \n acting_ver \n key_id`.
   - Cửa sổ lệch thời gian tối đa `30s`; nonce 16–64 ký tự hex được kiểm tra nguyên tử trên Redis (`SET sentinel:bffnonce:{key_id}:{nonce} 1 NX EX 90`). Nếu Redis không khả dụng khi kiểm tra nonce, FastAPI **fail-closed (`HTTP 503`)**; nếu phát hiện replay, từ chối `HTTP 401` và ghi `BFF-SIGNATURE-FAIL`.
   - Với mọi `X-Acting-User` không thuộc nhóm định danh dịch vụ nội bộ (`express-ws-bridge`, `service`, `system`), `verify_bff_headers_and_nonce` truy vấn `UserAccountModel` từ PostgreSQL: nếu user không tồn tại (và không phải tài khoản quản trị mặc định dựng sẵn) hoặc `token_version` trong DB khác `X-Acting-Ver`, từ chối ngay `HTTP 401`; luôn dùng `role` mới nhất từ DB làm `effective_role` thay vì tin `X-Acting-Role` từ header. Nhờ đó, việc đổi vai trò, đặt lại mật khẩu, bật 2FA hoặc xóa user thu hồi tức thì cả phiên BFF.
   - Hỗ trợ xoay khóa không gián đoạn qua `BFF_SERVICE_TOKEN_PREVIOUS`, `BFF_KEY_ID`, `BFF_PREVIOUS_KEY_ID` và `FASTAPI_SERVICE_KEY_ID`. Ở production, `BFF_SERVICE_TOKEN` (>= 16 ký tự) là biến **bắt buộc** cả trong `validate_startup_security` lẫn `docker-compose.yml`.
   - Các tác vụ nền của BFF (cầu nối WebSocket, snapshot nền) ký bằng vai trò tối thiểu `viewer` (*least privilege*).
   - Express BFF dùng hàm `safePathSegment` chặn `.`, `..`, chuỗi chỉ gồm dấu chấm, `/`, `\`, `%` và ký tự lạ (chỉ cho phép `:` khi là IPv6 hợp lệ) trên mọi tham số đường dẫn (`users/:username`, `events/:id`, `rules/:id`, `firewall/block/:ip`, `firewall/whitelist/:ip`, `fim/:id/restore`, `vulns/:id`); `USERNAME_RE` cả hai phía đều cấm username chỉ gồm dấu chấm.
3. **Xác thực, RBAC & 2FA TOTP**:
   - 3 vai trò phân tách: `viewer` (chỉ đọc), `analyst` (xử lý sự kiện/rule/whitelist/unblock/FIM, không chặn thủ công IP mới hay quản trị user), `admin` (toàn quyền).
   - Mật khẩu lưu bằng `scrypt` ngẫu nhiên salt; kiểm tra user không tồn tại vẫn chạy `scrypt` giả (constant-time) và trả thông báo lỗi đồng nhất.
   - Endpoint `/api/v1/auth/login` vẫn quét chữ ký tấn công trên `username` và `totp_code` (ví dụ `admin'--`), nhưng **tuyệt đối không đưa trường `password` vào bộ quét hoặc bản ghi sự kiện**.
   - Khóa chống brute-force theo cặp `(username, ip)` chỉ tăng khi đăng nhập thất bại; IP đã từng đăng nhập thành công đầy đủ (password + TOTP nếu bật) được nhớ tối đa `KNOWN_GOOD_IP_TTL_HOURS` giờ (mặc định `24`) để miễn khóa lockout toàn cục, **bỏ qua IP proxy/BFF tin cậy**, và **xóa ngay khi đổi/đặt lại mật khẩu, xác minh 2FA, đổi vai trò hoặc xóa tài khoản**.
   - Express BFF luôn chuyển tiếp `POST /api/auth/login` sang FastAPI khi `FASTAPI_BACKEND_URL` được cấu hình (không còn nhánh xác thực admin cục bộ khi thiếu `totp_code`).
   - Khi `APP_ENV=production` và `REQUIRE_2FA=true`:
     - Với `ADMIN_2FA_BOOTSTRAP_REQUIRED=true` (mặc định ở production), tài khoản `admin`/`soc-admin` chưa bật TOTP **không được cấp `enrollment_token` qua mạng** mà nhận `403` hướng dẫn khởi tạo ngoại tuyến bằng `python -m app.tools.bootstrap_2fa --user admin`.
     - Tài khoản thường chưa bật TOTP nhận `403` kèm `enrollment_token` dùng **một lần** (`scope="2fa_enroll"`, TTL 10 phút): khi `/api/v1/auth/2fa/setup` cấp secret, `jti` của `enrollment_token` bị thu hồi ngay và trả `verify_token` (`scope="2fa_verify"`) để hoàn tất `/api/v1/auth/2fa/verify`. Cả hai endpoint `/2fa/setup` và `/2fa/verify` đều áp dụng rate-limit + lockout riêng theo `(username, ip)` và ghi audit log khi vượt ngưỡng.
     - Trong `auth_login`, bản ghi `UserAccountModel` được nạp bằng `SELECT ... FOR UPDATE` (`with_for_update()`) trong cùng transaction với bước xác minh TOTP/recovery code và `commit()` trước khi cấp token, ngăn race condition dùng lại cùng mã TOTP hoặc recovery code ở hai request đồng thời.
   - Mọi so sánh bí mật bằng `hmac.compare_digest` đều dùng `bytes` (`.encode("utf-8")`), từ chối cấu hình rỗng, và mã TOTP chỉ chấp nhận đúng 6 chữ số ASCII `[0-9]{6}` (tránh HTTP 500 hoặc Unicode digit như `²`/`٣`).
   - Các định danh dịch vụ nội bộ (`express-ws-bridge`, `service`, `system`) bị chặn `400` trên các route cá nhân (`setup_2fa`, `verify_2fa`, `change_own_password`). Khi `SOC_ADMIN_PASSWORD` được đặt qua env, mọi yêu cầu đổi/đặt lại mật khẩu tài khoản `admin`/`soc-admin` trả `409` và không tăng `token_version`.
   - `require_fim_or_admin_auth` và `_require_internal_or_viewer` truyền đúng `AsyncSession` từ `Depends(get_db)` vào `require_role` để kiểm tra `token_version` và vai trò mới nhất từ DB.
   - Express BFF ký token phiên bằng khóa riêng **`BFF_TOKEN_SECRET`** (tách biệt với `SOC_TOKEN_SECRET` của FastAPI; từ chối khởi động production nếu trùng nhau hoặc < 32 ký tự; hỗ trợ xoay khóa qua `BFF_TOKEN_SECRET_PREVIOUS` và `BFF_TOKEN_KEY_ID`). `verifyBearerToken` bắt buộc đủ 4 claim `iss`, `aud`, `kid`, `ver` (thiếu là từ chối). `resolveEnrollmentOrSession` kiểm tra trực tiếp bằng `verifyBearerToken` để hỗ trợ mượt cả phiên BFF lẫn `Authorization: Bearer <enrollment_token>` mà không trả 401 sớm. Thu hồi token ở BFF lưu bền vững tại `sentinel-revoked.json` và fail-closed `HTTP 503` khi đầy bộ nhớ.
   - `totp_secret` và `pending_totp_secret` mã hóa đối xứng **Fernet / MultiFernet** (`TOTP_ENCRYPTION_KEY`, hỗ trợ khóa cũ `TOTP_ENCRYPTION_KEYS_PREVIOUS` và tự động mã hóa lại khi đăng nhập).
   - `APP_ENV` mặc định là **`production`** (môi trường phát triển phải đặt tường minh `APP_ENV=development`). Khi `APP_ENV=production`, `REQUIRE_2FA`, `ADMIN_2FA_BOOTSTRAP_REQUIRED` và `FAIL_CLOSED_ON_REDIS_ERROR` mặc định `true`.
4. **Phòng vệ Bộ lọc WAF & Độ bền vận hành**:
   - Kiểm tra độ sâu JSON (`MAX_JSON_NESTING_DEPTH=200`) bằng fast-path trước `json.loads` (định tuyến về `RULE-MALFORMED-01`) và duyệt phẳng cả khóa lẫn giá trị theo stack lặp để chống `RecursionError` / DoS CPU.
   - Tách bạch cờ `block_request` (`HTTP 403`) khỏi `auto_block` (cấm IP toàn cục), đồng thời hỗ trợ `RULE-NOSQLI-01` và `RULE-SSTI-01` ở chế độ `detect_only` mặc định.
   - Middleware `http_collector` chỉ miễn quét cho request nội bộ từ proxy tin cậy **không mang `X-Forwarded-For`/`X-Real-IP` của client thật** (ví dụ WS bridge, snapshot nền); mọi request đi qua proxy có IP client thật đều được quét và chặn theo IP client đó.
   - Giới hạn quét `WAF_MAX_SCAN_BYTES` (mặc định `262144` byte, quét đầu + cuối khi vượt và ghi telemetry `Malformed-Input` có throttle); chặn IP trong `sentinel:blocked:*` ngay cả trên control-plane (trừ `/api/v1/health`, `/api/v1/health/details`, `/metrics`, `/api/v1/fim-alert`).
   - `/api/v1/health/details` và `/metrics` không còn tin cậy mù mọi IP private: chỉ cho phép khi có header `X-Metrics-Token` khớp `METRICS_TOKEN` (so sánh hằng thời gian bằng bytes, bắt buộc >= 16 ký tự ở production) hoặc có chữ ký BFF / Bearer token vai trò `viewer` trở lên; Nginx WAF trả `404` cho các path này từ ngoài.
   - Giới hạn rate-limit FIM alert fail-closed (`HTTP 503`) khi Redis lỗi; vòng lặp `ttl_reaper_loop` giữ Redis leader lock (`sentinel:reaper:leader`) và **fail-closed** (bỏ qua chu kỳ reap + log cảnh báo thay vì mọi worker tự nhận leader) khi Redis lỗi ở chế độ `fail_closed_on_redis_error=True`; cập nhật rule phát pub/sub `sentinel:rules_invalidate` để làm mới cache đa worker.
   - Ngoại lệ không mong muốn trong `inspect_signatures` được log đầy đủ, ghi sự kiện `WAF-ERROR` có throttle, và trả `HTTP 403` khi bật `FAIL_CLOSED_ON_WAF_ERROR=true`.
   - Che query/payload nhạy cảm (`token`, `password`, `api_key`, `secret`, `authorization`, `cookie`) trước khi lưu DB, phát WebSocket hay trả về Dashboard.
   - Khi khởi động hoặc gọi `resync_enforcement`, `sync_whitelist_cache` đồng bộ lại `sentinel:whitelist` và xóa `sentinel:wl_neg:*` để whitelist có hiệu lực tức thì.
   - Ở `development` (`APP_ENV=development`), các khóa tự sinh (`soc_token_secret`, `fim_agent_token`, `totp_encryption_key`) được lưu nguyên tử vào `.data/dev-secrets.json` (quyền `0600`) để các worker Uvicorn dev dùng chung khóa; production vẫn fail-closed nếu thiếu env var.

## 2. Danh sách kiểm tra Pre-Deployment (Production)

- [ ] Sinh mới toàn bộ secret theo lệnh trong [`RUNBOOK.md`](./RUNBOOK.md): `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `SOC_ADMIN_PASSWORD`, `SOC_TOKEN_SECRET`, `BFF_TOKEN_SECRET` (khác `SOC_TOKEN_SECRET`), `FIM_AGENT_TOKEN`, `BFF_SERVICE_TOKEN`, `METRICS_TOKEN`, `TOTP_ENCRYPTION_KEY`.
- [ ] Xác nhận `APP_ENV=production` (mặc định), `BFF_NODE_ENV=production`, `REQUIRE_HTTPS_IN_PRODUCTION=true`, `ADMIN_2FA_BOOTSTRAP_REQUIRED=true`.
- [ ] Xác nhận `TRUSTED_PROXIES` của FastAPI là `["172.28.0.13/32","172.28.0.14/32"]`, `BFF_TRUSTED_PROXIES` là `172.28.0.13/32`.
- [ ] Nếu bật `EXTERNAL_TLS_TERMINATION=true`, điền tường minh CIDR `/32` của reverse proxy ngoài vào `NGINX_TRUSTED_PROXY_CIDRS`.
- [ ] Kiểm tra chứng chỉ TLS tại `backend/nginx/certs/tls.crt` & `tls.key` (nếu terminate tại Nginx WAF).
- [ ] Xác nhận `FAIL_CLOSED_ON_REDIS_ERROR=true`, `REQUIRE_2FA=true` (mặc định ở production) và cân nhắc bật `FAIL_CLOSED_ON_WAF_ERROR=true`.
- [ ] Cấu hình Prometheus scrape gửi header `X-Metrics-Token: <METRICS_TOKEN>` tới `/metrics`.
- [ ] Khởi chạy bằng `docker compose -f docker-compose.yml up -d` (không nạp `docker-compose.override.yml`).
- [ ] Xác nhận migration Alembic đạt `0008_ml_detection_metadata`.
- [ ] Khởi tạo TOTP 2FA ngoại tuyến cho `admin` (`python -m app.tools.bootstrap_2fa --user admin`) và lưu ngoại tuyến bộ `recovery_codes`.
