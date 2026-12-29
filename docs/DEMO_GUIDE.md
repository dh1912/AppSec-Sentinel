# Kịch bản Demo 5 phút — AppSec Sentinel

Hướng dẫn ngắn gọn, chạy trực tiếp bằng Docker Compose để trình diễn đầy đủ kiến trúc phòng thủ đa lớp của **AppSec Sentinel**: WAF pre-app + in-app, 2FA TOTP ngoại tuyến, RBAC, cảnh báo realtime SSE/WebSocket, biểu đồ lưu lượng sống, FIM SHA-256 và Audit Log.

---

## Chuẩn bị trước giờ demo (1 phút)

Đảm bảo đã có tệp `backend/.env` với đầy đủ bí mật production (xem mẫu trong `backend/.env.example` và danh sách kiểm tra tại [`docs/SECURITY.md`](./SECURITY.md)), cùng chứng chỉ TLS tại `backend/nginx/certs/tls.crt` & `tls.key` (hoặc bật `EXTERNAL_TLS_TERMINATION=true`).

Nếu chưa có chứng chỉ tự ký cục bộ cho máy demo:

```bash
mkdir -p backend/nginx/certs
openssl req -x509 -nodes -days 30 -newkey rsa:2048 \
  -keyout backend/nginx/certs/tls.key \
  -out backend/nginx/certs/tls.crt \
  -subj "/CN=localhost"
```

---

## Phút 1 — Khởi chạy toàn bộ stack & kiểm tra sức khỏe hệ thống

Khởi chạy 5 container (`postgres`, `redis`, `sentinel-api`, `sentinel-bff`, `nginx-waf`):

```bash
docker compose -f backend/docker-compose.yml up -d --build
docker compose -f backend/docker-compose.yml ps
```

Xác nhận healthcheck & migration Alembic (`0008_ml_detection_metadata`):

```bash
curl -k -s https://localhost/api/v1/health | jq
docker compose -f backend/docker-compose.yml exec sentinel-api alembic current
```

Kiểm chứng endpoint `/metrics` yêu cầu `X-Metrics-Token` (bị chặn `404` nếu truy cập từ ngoài qua Nginx, chỉ cho phép nội bộ với token hợp lệ):

```bash
curl -k -i https://localhost/metrics | head -n 5
docker compose -f backend/docker-compose.yml exec sentinel-api \
  curl -s -H "X-Metrics-Token: ${METRICS_TOKEN}" http://127.0.0.1:8000/metrics | head -n 12
```

> **Điểm nhấn:** Mở tab **CI / GitHub Actions** (nếu trình chiếu) để cho thấy 9/9 job (Lint, Typecheck, Bandit, Unit Tests, Alembic Upgrade/Downgrade, Postgres+Redis Integration, Docker Build + Trivy 0 CVE + SBOM) đều xanh.

---

## Phút 2 — Đăng nhập Admin với 2FA ngoại tuyến & trình diễn RBAC

### 2.1. Khởi tạo TOTP 2FA ngoại tuyến cho `admin`
Khi `APP_ENV=production` và `ADMIN_2FA_BOOTSTRAP_REQUIRED=true`, tài khoản `admin` không được cấp `enrollment_token` qua mạng để tránh chiếm quyền lần đầu. Chạy công cụ CLI ngoại tuyến:

```bash
docker compose -f backend/docker-compose.yml exec sentinel-api \
  python -m app.tools.bootstrap_2fa --user admin
```

1. Quét mã QR (hoặc nhập `otpauth://` secret) vào Google Authenticator / Authy và lưu lại bộ `recovery_codes`.
2. Mở trình duyệt tới `https://localhost`, đăng nhập tài khoản `admin` + mật khẩu + mã TOTP 6 chữ số.
3. Lưu ý ở chế độ **Live FastAPI**, giao diện chỉ hiển thị 4 tab vận hành thực tế (`Tổng quan & Cảnh báo`, `Firewall & WAF`, `Toàn vẹn tệp & Lỗ hổng`, `Quy tắc phát hiện`); tab giáo trình *Lộ trình & Mã Python* được tự động ẩn.

### 2.2. Trình diễn phân quyền RBAC (`viewer` / `analyst` / `admin`)
1. Mở biểu tượng tài khoản (góc dưới sidebar) → **Quản lý người dùng**, tạo nhanh 2 tài khoản mẫu:
   - `soc_viewer` (vai trò `viewer` — chỉ xem Dashboard & cảnh báo).
   - `soc_analyst` (vai trò `analyst` — xác nhận cảnh báo, bật/tắt rule, gỡ chặn IP, phê duyệt FIM baseline; không được chặn thủ công IP mới hay quản trị user).
2. Hoặc minh họa trực tiếp bằng API từ terminal với token của `viewer` gọi thử hành động ghi để cho thấy `HTTP 403 Forbidden`.

---

## Phút 3 — Mô phỏng tấn công thật bằng `curl` (WAF 403, `TrafficChart`, SSE Realtime & Nginx Auto-Block)

Mở tab **Tổng quan & Cảnh báo** cạnh cửa sổ terminal.

> **Lưu ý IP thử nghiệm:** Mặc định `127.0.0.1` nằm trong whitelist; dùng một IP nguồn thử nghiệm (ví dụ khi test qua máy khác hoặc gửi từ mạng ngoài không nằm trong whitelist) hoặc xóa tạm IP test khỏi whitelist để quan sát cơ chế **Auto-Block** trên Nginx WAF.

### 3.1. SQL Injection (`RULE-SQLI-01`)
```bash
curl -k -i "https://localhost/api/v1/health?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
```
- **Kỳ vọng:** Phản hồi tức thì `HTTP 403 Forbidden`, sự kiện `SQLi` xuất hiện realtime qua WebSocket → BFF SSE trên bảng cảnh báo, cột **Blocked / Attack** trên `TrafficChart` dựng lên ngay lập tức.

### 3.2. XSS ẩn bằng comment nội tuyến `/*...*/` (`RULE-XSS-01`)
```bash
curl -k -i "https://localhost/api/v1/health?search=%3Cscr/*bypass*/ipt%3Ealert(1)%3C/script%3E"
```
- **Kỳ vọng:** Bộ chuẩn hóa payload bóc tách `/*...*/` và nhận diện `<script>`, trả `HTTP 403 Forbidden`.

### 3.3. SSRF với biến thể `localhost.` (`RULE-SSRF-01`)
```bash
curl -k -i "https://localhost/api/v1/health?next=http://localhost./latest/meta-data/"
```
- **Kỳ vọng:** Phát hiện SSRF trailing-dot (`localhost.`), trả `HTTP 403 Forbidden`.

### 3.4. Brute-Force đăng nhập (`RULE-BRUTE-01` + Auto-Block Nginx)
```bash
for i in $(seq 1 6); do
  curl -k -s -o /dev/null -w "Attempt $i -> HTTP %{http_code}\n" \
    -X POST https://localhost/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"username":"nonexistent_demo","password":"WrongPassword!123"}'
done
```
- **Kỳ vọng:** Vượt ngưỡng sẽ kích hoạt khóa brute-force + ghi nhận sự kiện `Brute-Force`; nếu IP không thuộc whitelist, `FirewallEnforcer` tự động đồng bộ `blocked_ips.conf` trên `nginx-waf` và kiểm chứng ngay trên container:

```bash
docker compose -f backend/docker-compose.yml exec nginx-waf cat /etc/nginx/blocked_ips.conf
```

---

## Phút 4 — Phát hiện giả mạo tệp (FIM SHA-256) & Phản ứng sự cố

### 4.1. Sửa đổi tệp cấu hình đang giám sát
Ghi thêm một dòng cấu hình lạ vào tệp trong thư mục FIM đang theo dõi (mặc định `/app/monitored_configs`):

```bash
docker compose -f backend/docker-compose.yml exec sentinel-api sh -c \
  'echo "# unauthorized tamper $(date -u +%FT%TZ)" >> /app/monitored_configs/app_config.yaml'
```

Chuyển sang tab **Toàn vẹn tệp & Lỗ hổng** → bấm **Quét FIM ngay** (hoặc chờ agent đẩy `/api/v1/fim-alert`):
- **Kỳ vọng:** Trạng thái tệp đổi sang **`Modified`** (sai lệch `currentSha256` so với `baselineSha256`), số lượng **FIM Alerts** tăng trên thanh chỉ số.

### 4.2. Xử lý sự cố: Gỡ chặn IP & Phê duyệt lại Baseline
1. Chuyển sang tab **Firewall & WAF** → bấm **Gỡ chặn (Unblock)** trên IP vừa bị tự động chặn (xác nhận `blocked_ips.conf` được đồng bộ bỏ dòng `deny` tương ứng).
2. Quay lại tab **Toàn vẹn tệp & Lỗ hổng** → khôi phục nội dung tệp hoặc bấm **Phê duyệt Baseline** để cập nhật chuẩn SHA-256 mới về trạng thái `Verified`.

---

## Phút 5 — Kiểm tra Audit Log & Kết thúc phiên

1. Mở biểu tượng tài khoản → **Nhật ký kiểm toán (Audit Log)** (hoặc truy vấn API `/api/v1/audit-logs`):
   - Trình bày đầy đủ dấu vết các thao tác vừa thực hiện: đăng nhập 2FA, tạo user RBAC, gỡ chặn IP, phê duyệt FIM baseline kèm `actor`, `role`, `ip`, `target`, `timestamp`.
2. Đóng phiên demo và dọn môi trường nếu cần:

```bash
docker compose -f backend/docker-compose.yml down
```
