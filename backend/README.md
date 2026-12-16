# AppSec Sentinel — Python Backend (Giai đoạn 1–3)

Thư mục này chứa mã nguồn Python hoàn chỉnh cho 3 giai đoạn đầu của đồ án môn học:

1. **Giai đoạn 1 (Nền tảng & Thu thập)**:
   - `docker-compose.yml` & `app/core/db.py`: Cụm PostgreSQL 16 + Redis 7 + FastAPI ASGI + Nginx WAF.
   - `app/middleware/http_collector.py`: Middleware chặn IP tức thì O(1) từ Redis và thu thập HTTP request/payload.
   - `app/agent/fim_watcher.py`: Daemon Watchdog + `hashlib.sha256` giám sát toàn vẹn tệp cấu hình.

2. **Giai đoạn 2 (Động cơ Phát hiện Đa lớp)**:
   - `app/engine/detector.py`: Chuẩn hóa URL/HTML chống né tránh, Regex SQLi/XSS và Redis ZSET Sliding Window cho Brute-force / DDoS.
   - `app/engine/vuln_scanner.py`: Quét lỗ hổng gói phụ thuộc bằng `pip-audit` và rà soát cấu hình CORS.

3. **Giai đoạn 3 (Cảnh báo Thời gian thực & Tự động Chặn)**:
   - `app/main.py`: Kết nối Redis Pub/Sub đẩy cảnh báo tức thì qua WebSocket `/ws/alerts`.
   - `app/enforcer/firewall.py`: Tự động ghi `blocked_ips.conf` cho Nginx WAF (`deny <ip>;`) / `iptables` kèm Redis TTL và Whitelist bảo vệ.

## Chạy bằng Docker Compose

```bash
cd backend
docker compose up --build -d
```

Kiểm tra health endpoint:

```bash
curl http://localhost/api/v1/health
```
