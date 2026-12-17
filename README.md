# AppSec Sentinel — Hệ thống Quản lý & Cảnh báo Tấn công Mạng Ứng dụng

**AppSec Sentinel** kết hợp hệ thống backend bảo mật viết bằng **Python (FastAPI + PostgreSQL + Redis + Nginx WAF)** và giao diện **Web SOC Dashboard (React + TypeScript + Tailwind)** kèm server điều phối/mô phỏng chạy trên cổng `3000`.

## Cấu trúc thư mục dự án (Folder Map)

```text
appsec-sentinel/
├── backend/                     # [CỐT LÕI ĐỒ ÁN] Hệ thống phát hiện & phòng thủ bằng Python
│   ├── app/
│   │   ├── main.py              # FastAPI REST API, Auth Bearer, Redis Lua rate-limit, WS /ws/alerts & đồng bộ FIM đa worker
│   │   ├── core/                # Cấu hình TLS/retention (config.py), DB Async (db.py) và bảo mật/proxy IP (security.py)
│   │   ├── middleware/          # Kiểm tra HTTPS production, phân tách control plane, chặn IP Redis & HTTP collector
│   │   ├── engine/              # Phát hiện SQLi/XSS/Brute-force/DDoS (detector.py) & quét CVE pip-audit (vuln_scanner.py)
│   │   ├── enforcer/            # Chặn/gỡ IP theo TTL (firewall.py), bảo vệ proxy tin cậy & API đồng bộ lại lớp chặn
│   │   └── agent/               # Daemon giám sát toàn vẹn tệp FIM bằng Watchdog + SHA-256 (PendingApproval cho tệp mới)
│   ├── nginx/                   # Reverse Proxy WAF (default.conf), TLS & watcher reload không cần Docker socket (entrypoint.sh)
│   ├── tests/                   # Bộ kiểm thử hồi quy cho Python backend
│   ├── docker-compose.yml       # Dựng trọn bộ 4 service: PostgreSQL, Redis, FastAPI, Nginx WAF (HTTP->HTTPS 80/443)
│   ├── Dockerfile               # Image Python FastAPI chạy user không đặc quyền appsec (UID 10001)
│   ├── requirements.txt         # Danh sách thư viện Python của backend
│   └── README.md                # Hướng dẫn cấu hình TLS, .env và chạy cụm Python Backend bằng Docker Compose
│
├── src/                         # [GIAO DIỆN SOC] Ứng dụng Web Dashboard bằng React + TypeScript + Tailwind
│   ├── pages/                   # 5 màn hình chức năng (*Panel.tsx: Tổng quan, Firewall, FIM/CVE, Quy tắc, Lộ trình)
│   ├── components/              # Thành phần giao diện dùng chung (TrafficChart.tsx)
│   ├── data/                    # Dữ liệu code tham khảo hiển thị trên tab Lộ trình (pythonBlueprint.ts)
│   ├── types.ts                 # Định nghĩa kiểu dữ liệu TypeScript dùng chung
│   ├── index.css                # Cấu hình Tailwind CSS v4 và token giao diện sáng/tối
│   ├── App.tsx                  # Khung điều hướng, cổng đăng nhập Bearer (RAM) & kết nối luồng SSE trực tiếp
│   └── main.tsx                 # Điểm gắn React vào trang index.html
│
├── tests/                       # Bộ kiểm thử hồi quy cho Express BFF/proxy & cơ chế bảo mật production
├── server.ts                    # [SERVER WEB & PROXY] Express cổng 3000 phục vụ UI, xác thực SOC, cầu nối WS->SSE FastAPI
├── index.html                   # Trang HTML gốc tải font chữ và mount ứng dụng React
├── package.json                 # Khai báo script chạy web (dev, start, build, lint) & các thư viện Node/React
├── bun.lock                     # Khóa phiên bản chính xác các gói npm đã cài đặt
├── tsconfig.json                # Cấu hình trình biên dịch TypeScript
├── vite.config.ts               # Cấu hình công cụ đóng gói frontend Vite
├── metadata.json                # Hồ sơ mô tả ứng dụng cho môi trường AI Studio
├── .env.example                 # Mẫu biến môi trường cho Express và Python backend
├── .gitignore                   # Danh sách tệp/thư mục bỏ qua khi commit Git (.data/, __pycache__/, dist/, certs/)
└── .data/                       # [TỰ SINH - ĐÃ IGNORE] Trạng thái cục bộ, khóa token và credential mô phỏng của Express
```

## Chạy nhanh

- **Chạy Web SOC Dashboard ở môi trường phát triển cục bộ (cổng `3000`):**
  ```bash
  cp .env.example .env
  npm run dev
  ```
  Ở lần truy cập đầu tiên trong môi trường `development`, giao diện sẽ cho phép đặt mật khẩu quản trị nếu chưa thiết lập `SOC_ADMIN_PASSWORD`.

- **Chạy Web SOC Dashboard ở chế độ Production (`NODE_ENV=production`):**
  - Bắt buộc cấu hình:
    1. Bí mật quản trị: `SOC_ADMIN_PASSWORD` (>= 10 ký tự) + `SOC_TOKEN_SECRET` (>= 32 ký tự) hoặc dùng `SOC_BOOTSTRAP_TOKEN` / mã bootstrap một lần in trong log.
    2. Lớp bảo vệ TLS: cung cấp cặp chứng chỉ `TLS_CERT_PATH` và `TLS_KEY_PATH` để Express lắng nghe HTTPS, **hoặc** chạy sau reverse proxy TLS tin cậy (`EXTERNAL_TLS_PROXY=true` + `TRUSTED_PROXIES=...`, hoặc môi trường Cloud Run có `K_SERVICE`).
    3. Nếu kết nối `FASTAPI_BACKEND_URL` qua mạng ngoài localhost, URL phải dùng `https://` (trừ liên kết nội bộ riêng tư có đặt `ALLOW_INTERNAL_HTTP_BACKEND=true`).
  - Build và khởi chạy:
    ```bash
    npm run lint && npm run build
    NODE_ENV=production npm start
    ```

- **Chạy Python Backend đầy đủ (PostgreSQL + Redis + FastAPI + Nginx WAF):**
  Xem hướng dẫn cấu hình chứng chỉ TLS, `backend/.env` và lệnh `docker compose up --build -d` trong `backend/README.md`.
