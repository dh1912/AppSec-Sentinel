# AppSec Sentinel — Hệ thống Quản lý & Cảnh báo Tấn công Mạng Ứng dụng

**AppSec Sentinel** là hệ thống **IDS + chặn trước khi chuyển tiếp (pre-app 403) + WAF/Firewall Enforcer** kết hợp backend bảo mật viết bằng **Python (FastAPI + PostgreSQL 16 + Redis 7 + Nginx WAF)** và giao diện **Web SOC Dashboard (React + TypeScript + Tailwind)** kèm máy chủ **Express BFF** chạy sau Nginx WAF ở chế độ production.

## Kiến trúc hệ thống & Phân đoạn mạng (`172.28.0.0/24`)

```mermaid
flowchart LR
  Client[Client / SOC Browser] -->|HTTPS 443 · TLS 1.2/1.3| Nginx[Nginx WAF + TLS<br/>172.28.0.13]
  Nginx -->|Pre-app 403: blocked_ips.conf| Blocked[Từ chối IP bị chặn]
  Nginx -->|/api/v1/ & /ws/ · Rate Limit 429| FastAPI[FastAPI Backend :8000<br/>172.28.0.12 · Two-Phase Detector]
  Nginx -->|/ & /api/stream (SSE, no buffering)| BFF[Express BFF + React UI :3000<br/>172.28.0.14 · RBAC]
  BFF -->|HTTP nội bộ + HKDF HMAC X-BFF-* + Nonce + X-Acting-*| FastAPI
  FastAPI -->|Async SQLAlchemy + Alembic 0001..0008| PG[(PostgreSQL 16<br/>172.28.0.10)]
  FastAPI -->|Rate Limit + Lockout + BFF Nonce + Negative Cache + Pub/Sub| Redis[(Redis 7<br/>172.28.0.11)]
  FastAPI -->|Ghi nguyên tử blocked_ips.conf| BlockConf[/etc/nginx/blocklist/blocked_ips.conf]
  BlockConf -->|Watcher reload không cần Docker socket| Nginx
  FIM[FIM Watchdog SHA-256 + Leader Lock] -->|Cảnh báo toàn vẹn tệp| FastAPI
```

> **Lưu ý về luồng HTTP nội bộ BFF -> FastAPI:** Trong mạng Docker nội bộ `172.28.0.0/24`, kết nối giữa `sentinel-bff` (`172.28.0.14`) và `sentinel-api` (`172.28.0.12`) mặc định dùng HTTP nội bộ (`ALLOW_INTERNAL_HTTP_BACKEND=true`). Chữ ký **HKDF-SHA256 HMAC (`X-BFF-*`) chỉ đảm bảo xác thực nguồn gọi, toàn vẹn request và chống replay qua nonce — không mã hóa nội dung gói tin**. Nếu triển khai đa host hoặc yêu cầu bảo mật tầng vận chuyển nội bộ, bắt buộc bật TLS/mTLS (ví dụ service mesh, Caddy/Envoy sidecar hoặc Uvicorn TLS).

## Cấu trúc thư mục dự án (Folder Map)

```text
appsec-sentinel/
├── backend/                     # Hệ thống phát hiện & phòng thủ bằng Python
│   ├── alembic/                 # Migration PostgreSQL (0001 -> 0008) kèm Postgres advisory lock
│   ├── app/
│   │   ├── main.py              # Composition root FastAPI, middleware (Collector/CORS/SecurityHeaders/RequestID), /metrics, /api/v1/health/details
│   │   ├── runtime.py           # State dùng chung không gây circular import: redis_client, AsyncSessionLocal, start_fim_observer
│   │   ├── deps/                # Package dependencies: state, auth (RBAC/lockout/known-good IP), bff (HKDF/nonce), security_events
│   │   ├── routers/             # Domain APIRouters: auth, alerts, rules, firewall, fim, vuln, audit, ws
│   │   ├── core/                # Config fail-closed, DB Async, HMAC/HKDF/MultiFernet/TOTP, throttle, alerting, observability, webauthn interface
│   │   ├── middleware/          # Pure ASGI middleware: HTTPS prod, control plane, login username/TOTP scan, 413 body cap, WAF-ERROR fallback, metrics
│   │   ├── engine/              # Two-Phase Detector (detector.py), ML Classifier SHA-256 fail-safe (ml_classifier.py) & pip-audit scanner (vuln_scanner.py)
│   │   ├── enforcer/            # Chặn/gỡ IP theo TTL, Redis negative cache & sync_whitelist_cache, đồng bộ blocked_ips.conf (firewall.py)
│   │   ├── agent/               # Daemon giám sát toàn vẹn tệp FIM Watchdog + SHA-256 (fim_watcher.py)
│   │   └── tools/               # CLI quản trị & xoay khóa TOTP offline (rotate_totp_key.py)
│   ├── nginx/                   # Reverse Proxy WAF (default.conf), TLS Mozilla Intermediate & watcher reload
│   ├── tests/                   # Unit tests theo chủ đề, conftest.py, holdout/, fuzz normalizer, vectors & integration/
│   ├── docker-compose.yml       # Production stack (IPAM 172.28.0.10-14, BFF sau Nginx HTTPS, profile ci)
│   ├── docker-compose.override.yml # Override dev cục bộ (mount ./app:ro & mở 127.0.0.1:8000/3000)
│   ├── docker-entrypoint.sh     # Tự động chạy alembic upgrade head trước khi khởi động Uvicorn
│   ├── Dockerfile               # Multi-stage Python image chạy user appsec (UID 10001) không có gcc ở runtime
│   └── pyproject.toml           # Cấu hình ruff, mypy (bật check_untyped_defs theo module) & pytest
├── docs/
│   ├── SECURITY.md              # Mô hình đe dọa, ranh giới tin cậy & checklist pre-deploy
│   ├── RUNBOOK.md               # Sổ tay vận hành: sinh secret, xoay khóa BFF/TOTP, cảnh báo ngoài, quan sát & đọc audit log
│   ├── WEBAUTHN_DESIGN.md       # Thiết kế & interface WebAuthn/Passkey song song với TOTP
│   └── benchmarks/              # Kết quả đo hiệu năng & chất lượng phát hiện CSV (engine-benchmark.csv, detector_eval.csv)
├── server/                      # Express BFF đã tách module: config, bffSigning, rbac, sse, simulation, routes/*
├── src/                         # Giao diện Web SOC Dashboard (React + TypeScript + Tailwind, hooks & lazy panels)
├── scripts/
│   ├── benchmark.py             # Công cụ đo thông lượng & độ trễ p50/p95/p99
│   ├── eval_detector.py         # Đánh giá precision/recall/F1/FPR (rule/ml/hybrid/--compare) & cổng CI recall
│   ├── fetch_external_corpus.py # Tải SecLists (MIT) ghim commit & SHA-256 để đánh giá ngoài
│   └── train_ml.py              # Huấn luyện & so sánh Tfidf+LogReg / LinearSVC / RandomForest (không đụng holdout_blind)
├── tests/
│   ├── express_regressions.mjs  # Kiểm thử hồi quy Express BFF, RBAC & HKDF X-BFF-* signing
│   ├── bff_signing_vectors.mjs  # Kiểm thử chéo test vector HKDF-SHA256 HMAC (TypeScript)
│   ├── vectors/bff_signing.json # Test vector HKDF-SHA256 HMAC dùng chung Python/TypeScript
│   └── e2e/login_totp.spec.ts   # E2E Playwright luồng đăng nhập + TOTP chế độ Simulation
├── .github/workflows/ci.yml     # CI: ruff, mypy, bandit, pytest, eval_detector, gitleaks, CodeQL, Alembic, Trivy, SBOM, Playwright
├── Dockerfile                   # Multi-stage Docker image cho Express BFF + React UI (npm ci)
├── server.ts                    # Composition root Express BFF cổng 3000
└── README.md                    # Tài liệu tổng quan dự án
```

## Phạm vi & Hạn chế vận hành

- **Cơ chế chặn thời gian thực:** Hệ thống hoạt động theo mô hình **IDS + chặn trước khi chuyển tiếp (pre-app 403 tại middleware/Nginx) + WAF/Firewall Enforcer**. Kết quả benchmark ngoại tuyến bên dưới chỉ đo riêng tầng `DetectionEngine` trong bộ nhớ.
- **Lớp `iptables` trong container:** Mặc định tắt (`ENABLE_IPTABLES=false`) khi chạy Docker Compose để giữ container không đặc quyền (`cap_drop: ALL`, không cấp `NET_ADMIN`). Khi chọn lớp `Firewall iptables`, hệ thống hạ xuống **WAF Nginx** và ghi rõ `enforcementStatus = "iptables_disabled_nginx_only"`.
- **Cửa sổ chuyển tiếp khi reload Nginx:** Khi `blocked_ips.conf` cập nhật, watcher trong `nginx-waf` kiểm tra `nginx -t` rồi gửi `nginx -s reload`. Trong khoảng thời gian reload, Redis blocklist tại FastAPI middleware vẫn chặn tức thì (HTTP 403) và Nginx vẫn giới hạn tần suất (HTTP 429).
- **FIM đơn nút (Single-host):** Daemon Watchdog chỉ theo dõi thư mục cục bộ trong `FIM_WATCH_PATHS` trên nút backend giữ Redis leader lock (`sentinel:fim:leader`).
- **Xác thực BFF <-> FastAPI:** Sử dụng chữ ký **HKDF-SHA256 HMAC** trên `METHOD`, canonical path/query, SHA-256 body, timestamp (`<= 30s`), nonce (chống replay trên Redis `SET NX EX 90`, **fail-closed HTTP 503** khi Redis lỗi), `acting_user`, `acting_role`, `acting_ver` (`X-Acting-Ver`), và `key_id`. FastAPI đối chiếu `token_version` và vai trò mới nhất từ PostgreSQL để thu hồi tức thì cả phiên BFF khi đổi vai trò/mật khẩu/xóa user. Cơ chế `X-Service-Token` kiểu cũ đã bị vô hiệu hóa hoàn toàn (HTTP 401 + ghi sự kiện `BFF-SIGNATURE-FAIL` có throttle).
- **Chế độ Express độc lập (Simulation Mode):** Khi bỏ trống `FASTAPI_BACKEND_URL`, Express lưu trạng thái mô phỏng tại `.data/sentinel-state.json` và gắn nhãn `isSimulated: true` / `Chỉ mô phỏng (Simulation)`.

## Kết quả đo hiệu năng (Benchmark)

Đo bằng `python3 scripts/benchmark.py --mode engine --requests 1000 --csv docs/benchmarks/engine-benchmark.csv` trên môi trường Python cục bộ (mô phỏng DB/rules trong bộ nhớ, **không qua PostgreSQL/Redis/Nginx thật**):

| Chế độ | Số request | Thời gian tổng | Thông lượng (Throughput) | Độ trễ p50 | Độ trễ p95 | Độ trễ p99 | Tệp kết quả |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `--mode engine` (đo thực tế) | `1000` | `0.391s` | `2556.8 req/s` | `0.135 ms` | `0.471 ms` | `1.100 ms` | [`docs/benchmarks/engine-benchmark.csv`](./docs/benchmarks/engine-benchmark.csv) |
| `--mode api` (qua HTTP/Postgres/Redis) | — | — | *chưa kiểm chứng thực tế trong sandbox* | — | — | — | Xem CI job `integration` |

Chi tiết phạm vi đo xem tại [`docs/benchmarks/README.md`](./docs/benchmarks/README.md).

## Biến môi trường Express BFF (`.env`)

Tham khảo mẫu tại [`.env.example`](./.env.example):

| Biến | Bắt buộc (Prod) | Mặc định | Mô tả |
| --- | --- | --- | --- |
| `PORT` | Không | `3000` | Cổng lắng nghe của Express BFF |
| `NODE_ENV` | Khuyến nghị | `development` | Đặt `production` khi chạy độc lập thật |
| `BFF_NODE_ENV` | Trong Compose | `production` | Giá trị `NODE_ENV` truyền vào service `sentinel-bff` |
| `SOC_ADMIN_PASSWORD` | Có (hoặc bootstrap) | *(trống)* | Mật khẩu admin gốc (>= 10 ký tự, khác mặc định) |
| `BFF_TOKEN_SECRET` | Có (khi nối FastAPI) | *(tự sinh khi dev)* | Secret ký HMAC Bearer token riêng của BFF (>= 32 ký tự, **khác** `SOC_TOKEN_SECRET`) |
| `BFF_TOKEN_SECRET_PREVIOUS` | Không | *(trống)* | Khóa BFF cũ phục vụ xoay vòng Bearer token không gián đoạn |
| `BFF_TOKEN_KEY_ID` | Không | `current` | Định danh khóa (`kid`) nhúng vào Bearer token của BFF |
| `SOC_TOKEN_SECRET` | Backend (FastAPI) | *(tự sinh khi dev)* | Secret ký Bearer token của FastAPI (>= 32 ký tự, không dùng chung với BFF) |
| `SOC_BOOTSTRAP_TOKEN` | Tuỳ chọn | *(trống)* | Token bootstrap một lần nếu chưa đặt sẵn `SOC_ADMIN_PASSWORD` |
| `FASTAPI_BACKEND_URL` | Tuỳ chọn | *(trống)* | URL FastAPI backend (`https://` ngoài loopback trừ `ALLOW_INTERNAL_HTTP_BACKEND=true`) |
| `FASTAPI_ADMIN_PASSWORD` | Khi nối FastAPI | *(trống)* | Mật khẩu dịch vụ BFF đăng nhập FastAPI khi không dùng `FASTAPI_SERVICE_TOKEN` |
| `FASTAPI_SERVICE_TOKEN` | Có (ở prod) | *(trống)* | Token gốc (>= 16 ký tự, khớp `BFF_SERVICE_TOKEN`) suy khóa HKDF-SHA256 ký header `X-BFF-*` |
| `FASTAPI_SERVICE_KEY_ID` | Không | `current` | Định danh khóa (`X-BFF-Key-Id`) phục vụ xoay vòng không gián đoạn |
| `ALLOW_INTERNAL_HTTP_BACKEND` | Không | `false` | Cho phép `http://` nội bộ tới `172.28.0.12:8000` trong mạng Docker riêng |
| `TRUSTED_PROXIES` | Khi sau proxy | `127.0.0.1/32` | IP/CIDR `/32` hoặc `/128` reverse proxy tin cậy cho Express |
| `BFF_TRUSTED_PROXIES` | Trong Compose | `172.28.0.13/32` | IP proxy tin cậy truyền vào `sentinel-bff` (chỉ `nginx-waf`) |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | Có (nếu terminate TLS trực tiếp) | *(trống)* | Đường dẫn chứng chỉ TLS cho Express |
| `EXTERNAL_TLS_PROXY` | Có (nếu sau TLS proxy) | `false` | Khai báo Express đứng sau TLS proxy tin cậy |
| `SOC_TOKEN_SECRET_PREVIOUS` | Không | *(trống)* | Khóa cũ của FastAPI phục vụ xoay vòng Bearer token không gián đoạn |
| `SOC_TOKEN_KEY_ID` | Không | `k1` | Định danh khóa (`kid`) nhúng vào Bearer token của FastAPI |
| `PUBLIC_WS_ORIGIN` | Không | *(trống)* | Origin WebSocket công khai cho phép trong CSP `connectSrc` |
| `MAX_SSE_CLIENTS` | Không | `100` | Giới hạn số kết nối SSE đồng thời trên BFF (vượt trả `503`) |
| `WAF_MAX_SCAN_BYTES` | Không | `262144` | Giới hạn dung lượng body quét chữ ký WAF (quét đầu+cuối khi vượt) |
| `MAX_WS_CONNECTIONS` | Không | `200` | Giới hạn kết nối WebSocket `/ws/alerts` đồng thời (đóng `1013`) |

## Thứ tự khởi động & Chuỗi Migration Alembic (`backend/alembic/versions/`)

Khi chạy Compose, thứ tự khởi động được kiểm soát bằng `depends_on` + `healthcheck`:
1. `postgres` (`172.28.0.10`) và `redis` (`172.28.0.11`) đạt trạng thái `healthy`.
2. `sentinel-api` (`172.28.0.12`) chạy `docker-entrypoint.sh`: khóa phân tán bằng PostgreSQL Advisory Lock -> chạy `alembic upgrade head` -> đồng bộ blocklist & whitelist cache (`sync_whitelist_cache`) -> khởi chạy Uvicorn.
3. `sentinel-bff` (`172.28.0.14`) và `nginx-waf` (`172.28.0.13`) chờ `sentinel-api` `healthy` rồi mở cổng công khai `80`/`443`.

Chuỗi revision Alembic:
1. `0001_initial_schema` — Khởi tạo các bảng cốt lõi (`attack_events`, `detection_rules`, `blocked_ips`, `whitelist_ips`, `fim_baselines`, `vulnerability_findings`).
2. `0002_rule_mode` — Cột `mode` (`enforce` / `detect_only`) cho `detection_rules`.
3. `0003_vuln_last_seen` — Cột `last_seen_at` theo dõi CVE `Open` / `Resolved`.
4. `0004_rbac_audit_2fa` — Bảng `user_accounts` (RBAC `viewer` / `analyst` / `admin`) và `audit_logs`.
5. `0005_rule_anomaly_threshold` — Cột `anomaly_threshold` cho anomaly scoring.
6. `0006_totp_encryption_and_recovery` — Mã hóa Fernet `totp_secret`, `pending_totp_secret`, `last_used_totp_step` và `recovery_codes_json`.
7. `0007_token_version_and_rule_controls` — Thêm `user_accounts.token_version`, `detection_rules.block_request` và seed `RULE-NOSQLI-01`, `RULE-SSTI-01`, `RULE-MALFORMED-01`.
8. `0008_ml_detection_metadata` — Thêm `attack_events.detection_source` (`rule`/`ml`, mặc định `rule`) và `attack_events.ml_score` (nullable float).

## Chạy nhanh

### 1. Môi trường phát triển cục bộ (Express BFF cổng `3000`)

```bash
cp .env.example .env
npm ci
npm run dev
```

### 2. Chế độ Production cho Express BFF độc lập

```bash
npm ci
npm run lint && npm run build
NODE_ENV=production npm start
```

### 3. Stack Production đầy đủ bằng Docker Compose (Nginx HTTPS + Dashboard BFF + FastAPI + Postgres + Redis)

```bash
cd backend
cp .env.example .env
# Điền đủ các secret bắt buộc theo hướng dẫn trong docs/RUNBOOK.md
# Đặt chứng chỉ TLS tại backend/nginx/certs/tls.crt & tls.key (hoặc bật EXTERNAL_TLS_TERMINATION=true + NGINX_TRUSTED_PROXY_CIDRS)
docker compose -f docker-compose.yml up --build -d

# Chạy bộ kiểm thử tích hợp (profile ci) với PostgreSQL + Redis thật:
docker compose -f docker-compose.yml --profile ci up --build --abort-on-container-exit integration-test
```

Xem chi tiết cấu hình backend tại [`backend/README.md`](./backend/README.md), mô hình bảo mật tại [`docs/SECURITY.md`](./docs/SECURITY.md) và quy trình vận hành tại [`docs/RUNBOOK.md`](./docs/RUNBOOK.md).

## Kiểm thử

```bash
# Python unit tests & corpus (tương thích unittest chuẩn và pytest)
python3 -m unittest discover -s backend/tests -v

# Express BFF regression tests, TypeScript check & production build
npm run lint && npm test && npm run build

# Benchmark DetectionEngine ngoại tuyến
python3 scripts/benchmark.py --mode engine --requests 1000 --csv docs/benchmarks/engine-benchmark.csv

# Đánh giá Precision / Recall / F1 trên eval, holdout và blind holdout corpus
python3 scripts/eval_detector.py --corpus eval --min-recall 0.98 --csv docs/benchmarks/detector_eval_v2.csv
python3 scripts/eval_detector.py --corpus holdout_blind --min-recall 0.90 --max-fp-rate 0.03 --csv docs/benchmarks/detector_holdout_blind.csv

# Khởi tạo TOTP 2FA ngoài băng tần cho admin
cd backend && python -m app.tools.bootstrap_2fa --user admin

# E2E Playwright (chế độ Simulation, cần cài @playwright/test & browser)
npx playwright test
```

## Quan sát, Cảnh báo ngoài & Bảo mật tài khoản

- **Endpoints quan sát:** `/metrics` (Prometheus text exposition: `sentinel_http_requests_total`, `sentinel_waf_blocks_total`, `sentinel_waf_errors_total`, `sentinel_detector_latency_ms`) và `/api/v1/health/details` yêu cầu header `X-Metrics-Token` khớp `METRICS_TOKEN` hoặc chữ ký BFF / Bearer token `viewer` trở lên; header `X-Request-ID` gắn xuyên suốt log JSON khi đặt `LOG_FORMAT=json`.
- **Cảnh báo ngoài:** `backend/app/core/alerting.py` hỗ trợ Slack, Telegram, Email SMTP và HMAC-signed Webhook có chống SSRF, dedup qua `BoundedTTLCache` và tự leo thang mức độ (`ALERT_*` trong `.env.example`).
- **Mặc định an toàn ở Production:** `APP_ENV` mặc định là `production` (chạy dev cục bộ cần đặt `APP_ENV=development`); `REQUIRE_2FA`, `ADMIN_2FA_BOOTSTRAP_REQUIRED` và `FAIL_CLOSED_ON_REDIS_ERROR` mặc định `true` ở `production`. Tài khoản `admin`/`soc-admin` chưa bật TOTP phải khởi tạo ngoại tuyến bằng `python -m app.tools.bootstrap_2fa --user admin`; tài khoản thường nhận `enrollment_token` dùng một lần (`scope="2fa_enroll"`, thu hồi ngay sau `/2fa/setup`) và `verify_token` (`scope="2fa_verify"`), có rate-limit/lockout riêng và khóa dòng `SELECT FOR UPDATE` chống race condition TOTP/recovery code.
- **Quản lý tài khoản & 2FA qua BFF:** `POST /api/auth/2fa/setup`, `POST /api/auth/2fa/verify`, `POST /api/auth/password`, và các route admin `GET/POST /api/users`, `PATCH /api/users/:username`, `POST /api/users/:username/password`, `DELETE /api/users/:username` (tất cả tham số đường dẫn đều kiểm duyệt bằng `safePathSegment`).
- **Rate limit & IP tin cậy:** Ngoài giới hạn theo IP (`AUTH_RATE_LIMIT_PER_MIN`), đăng nhập được giới hạn theo cặp `(băm username, IP)` (`AUTH_RATE_LIMIT_PER_USER_PER_MIN`); IP đăng nhập thành công đầy đủ (password + TOTP nếu bật) được nhớ trong `KNOWN_GOOD_IP_TTL_HOURS` giờ (mặc định `24`), bỏ qua IP proxy/BFF và xóa ngay khi đổi mật khẩu, vai trò hoặc xóa tài khoản.
- **WebAuthn/Passkey:** Xem thiết kế và giao diện mở rộng tại [`docs/WEBAUTHN_DESIGN.md`](./docs/WEBAUTHN_DESIGN.md) (chưa triển khai `py_webauthn` / migration DB).

## Lớp phát hiện Máy học (ML Layer) bổ sung cạnh bộ luật

Lớp ML (`backend/app/engine/ml_classifier.py`) chạy **song song sau bước quét chữ ký**, mặc định **tắt** (`ML_ENABLED=false`) và ở chế độ **`detect_only`** (chỉ cảnh báo, không tự chặn IP):
- **Huấn luyện & xuất mô hình:**
  ```bash
  pip install -r backend/requirements.txt
  python3 scripts/train_ml.py
  # Xuất: backend/models/payload_clf.joblib, payload_clf.joblib.sha256, payload_clf.meta.json
  ```
- **Bật/tắt & toàn vẹn (gồm Docker Compose):** Đặt `ML_ENABLED=true`, `ML_MODEL_PATH`, và bắt buộc khớp `ML_MODEL_SHA256` (vì `joblib` dùng `pickle`). `backend/docker-compose.yml` đã truyền đủ `ML_ENABLED`, `ML_MODEL_PATH`, `ML_MODEL_SHA256`, `ML_BLOCK_THRESHOLD` (mặc định `0.98`), `ML_REVIEW_THRESHOLD` (`0.68`), `ML_MODE` (`detect_only`), `ML_MAX_PAYLOAD_CHARS` (mặc định `ML_ENABLED=false`). Khi biến môi trường ngưỡng không đặt (hoặc để trống), `MlClassifier` tự đọc `block_threshold` / `review_threshold` từ tệp `.meta.json` đi kèm **chỉ khi** `meta.sha256` khớp SHA-256 thực của mô hình; nếu sai lệch hoặc thiếu tệp metadata sẽ bỏ qua và rơi về mặc định an toàn `0.98` / `0.68`. `backend/Dockerfile` đã `COPY models ./models`; nếu nạp mô hình ngoài image, mount read-only `./models:/app/models:ro` để giữ `read_only: true`.
- **Cải tiến chống tụt chất lượng & giảm FP:** `scripts/train_ml.py` dùng `FeatureUnion` (`TfidfVectorizer(char_wb, 2..5, min_df=2, sublinear_tf=True)` + 12 đặc trưng cấu trúc trong `backend/app/engine/ml_features.py`), Stratified 5-fold CV, mặc định `--max-fpr 0.0`, ưu tiên ngưỡng cao hơn khi hòa và ghi cờ `recommended_enabled`. Ngưỡng mặc định `0.98`/`0.68`, vẫn giữ `ML_ENABLED=false` (`ML_MODE=detect_only`) cho đến khi tái tạo mô hình và xác nhận trên môi trường có `scikit-learn`/`joblib`.
- **Lưu ý recall của ML đứng riêng:** Ở ngưỡng bảo thủ `0.98` (nhắm `FPR = 0`), **mô hình ML đứng riêng có recall thấp** (theo số đo trên máy kiểm thử do người dùng cung cấp: `holdout_blind` ~`0.375`, `external` ~`0.428`); giá trị chính của ML là **bổ sung cho bộ luật** (hybrid recall ghi nhận trên máy kiểm thử: `eval` `1.000`, `holdout` `1.000`, `holdout_blind` `0.979`, `external` `0.802`, `FPR = 0`).
- **Quy tắc kết hợp:** Luật bắt -> giữ nguyên hành vi cũ và ghi thêm `ml_score`. Luật bỏ lọt + `p >= block_threshold` (từ env override, `.meta.json` hợp lệ, hoặc mặc định `0.98`) -> sinh cảnh báo nguồn `"ml"`. `review_threshold <= p < block_threshold` -> chỉ ghi log rà soát.
- **Đánh giá so sánh:**
  ```bash
  python3 scripts/eval_detector.py --corpus holdout_blind --compare --csv docs/benchmarks/detector_ml_compare_blind.csv
  python3 scripts/fetch_external_corpus.py --out /tmp/eval_external
  python3 scripts/eval_detector.py --corpus external --attacks /tmp/eval_external/attacks.json --benign /tmp/eval_external/benign.json --compare --csv docs/benchmarks/detector_ml_compare_external.csv
  ```
- **Kết quả thực tế chế độ `rule` trên SecLists ngoài (`e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9`, 353 tấn công = 329 nhãn mạnh / 24 `weak_label`, 248 mẫu lành tính tổng hợp từ danh sách tham số/endpoint SecLists MIT + 8 mẫu thủ công):**
  - Trước cải tiến luật: `TP=138, FN=215, FP=0, TN=248 | Recall=0.3909` (nhãn mạnh `0.4195`), `F1=0.5621, FPR=0.0000, AvgLatency=0.097ms`.
  - Sau cải tiến luật có kiểm soát & thu hẹp chống FP (`CMDi` 0→80/80, `SQLi` 30→60/100, `Path Traversal` 60→70/100, `XSS` 48→59/73): **`TP=269, FN=84, FP=0, TN=248 | Precision=1.0000, Recall=0.7620` (nhãn mạnh `269/329 = 0.8176`), `F1=0.8650, FPR=0.0000, AvgLatency=0.108ms`**; đồng thời loại bỏ 3 false positive trên văn bản/đường dẫn (`execute immediate`/`declare victory`, `$(( 1 + 2 ))`, `.bashrc.backup.txt`) và bổ sung 36 mẫu lành tính đối chứng vào `eval` (`420/420`, `FPR=0.0000`).
  - Huấn luyện lại ML & xuất CSV `_ml`/`_hybrid` thật chưa chạy được trong container này do thiếu `pip`/`scikit-learn`/`joblib` (xem chi tiết tại [`docs/benchmarks/README.md`](./docs/benchmarks/README.md)).

## Hạn chế & Hướng phát triển

- **Chất lượng dữ liệu đánh giá & nguy cơ overfit:** Các corpus `eval`/`holdout`/`holdout_blind` do nhóm tự soạn nên điểm `1.0000` không đại diện thực tế; `holdout_blind` đã được xem 2 lỗi FN nên coi là tập kiểm tra cuối cùng **đã dùng một lần** (cần tạo bộ blind mới nếu tiếp tục tinh chỉnh luật hoặc ML). Nhiều cải tiến luật mới được thiết kế sau khi phân tích chính SecLists nên recall external `0.7620` là số đo trên tập đã dùng để phát triển — cần kiểm chứng lại trên nguồn độc lập chưa dùng khi viết rule (**PayloadsAllTheThings**, bộ test **OWASP CRS**) và lưu lượng production thật. Tập dữ liệu huấn luyện ML còn nhỏ và nhạy với thay đổi tập train; 240/248 mẫu lành tính ngoài là request tổng hợp từ danh sách tham số/endpoint công khai.
- **ML Artifact không lưu trong Git:** `backend/models/*.joblib*` nằm trong `.gitignore`; cần chạy `scripts/train_ml.py` để tái tạo và lấy SHA-256 ghi vào `ML_MODEL_SHA256` trước khi bật `ML_ENABLED=true`.
- **WebAuthn/Passkey thật:** Chưa triển khai `py_webauthn` và migration DB tương ứng (chỉ mới có thiết kế ở [`docs/WEBAUTHN_DESIGN.md`](./docs/WEBAUTHN_DESIGN.md)).
- **Kiểm thử tích hợp & hiệu năng end-to-end:** Bộ `backend/tests/integration/test_postgres_redis_integration.py` và `scripts/benchmark.py --mode api` yêu cầu PostgreSQL 16 + Redis 7 + Docker thật (xem lệnh `docker compose --profile ci` ở trên).
- **Kiểm thử chịu tải & chaos thực chiến:** Mã nguồn đã có unit test/logic nền (`_enforce_auth_username_rate_limit`, `backend/tests/test_throttle_stress.py`, `backend/tests/test_chaos_resilience.py`), nhưng chưa thực hiện benchmark chịu tải throttle và chaos test trên cụm Redis/PostgreSQL chạy thật.
