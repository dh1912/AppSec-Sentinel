# AppSec Sentinel — Hệ thống Quản lý & Cảnh báo Tấn công Mạng Ứng dụng

**AppSec Sentinel** kết hợp hệ thống backend bảo mật viết bằng **Python (FastAPI + PostgreSQL + Redis + Nginx WAF)** và giao diện **Web SOC Dashboard (React + TypeScript + Tailwind)** kèm server mô phỏng chạy trên cổng `3000`.

## Cấu trúc thư mục dự án (Folder Map)

```text
appsec-sentinel/
├── backend/                     # [CỐT LÕI ĐỒ ÁN] Hệ thống phát hiện & phòng thủ bằng Python
│   ├── app/
│   │   ├── main.py              # Điểm khởi chạy FastAPI, REST API, Redis Pub/Sub & WebSocket /ws/alerts
│   │   ├── core/                # Cấu hình môi trường (config.py) & mô hình PostgreSQL Async (db.py)
│   │   ├── middleware/          # Lớp chặn IP tức thì từ Redis & thu thập HTTP payload (http_collector.py)
│   │   ├── engine/              # Phát hiện SQLi/XSS/Brute-force/DDoS (detector.py) & quét CVE (vuln_scanner.py)
│   │   ├── enforcer/            # Tự động chặn IP qua Nginx WAF & iptables kèm Whitelist/TTL (firewall.py)
│   │   └── agent/               # Daemon giám sát toàn vẹn tệp hệ thống FIM bằng SHA-256 (fim_watcher.py)
│   ├── nginx/                   # Cấu hình Reverse Proxy WAF nạp danh sách IP bị chặn (default.conf)
│   ├── docker-compose.yml       # Dựng trọn bộ 4 service: PostgreSQL, Redis, FastAPI, Nginx WAF
│   ├── Dockerfile               # Đóng gói môi trường chạy Python FastAPI
│   ├── requirements.txt         # Danh sách thư viện Python của backend
│   └── README.md                # Hướng dẫn chạy riêng cụm Python Backend bằng Docker Compose
│
├── src/                         # [GIAO DIỆN SOC] Ứng dụng Web Dashboard bằng React + TypeScript + Tailwind
│   ├── pages/                   # 5 màn hình chức năng chính (*Panel.tsx: Tổng quan, Firewall, FIM/CVE, Quy tắc, Lộ trình)
│   ├── components/              # Thành phần giao diện dùng chung (biểu đồ lưu lượng TrafficChart.tsx)
│   ├── data/                    # Dữ liệu code mẫu hiển thị trên tab Lộ trình (pythonBlueprint.ts)
│   ├── types.ts                 # Định nghĩa kiểu dữ liệu TypeScript dùng chung
│   ├── index.css                # Cấu hình Tailwind CSS v4 và token giao diện sáng/tối
│   ├── App.tsx                  # Khung điều hướng chính, kết nối SSE, bộ lọc và xuất báo cáo CSV
│   └── main.tsx                 # Điểm gắn React vào trang index.html
│
├── server.ts                    # [MÔ PHỎNG WEB] Express server ở thư mục gốc chạy cổng 3000 phục vụ UI & SSE API
├── index.html                   # Trang HTML gốc tải font chữ và mount ứng dụng React
├── package.json                 # Khai báo script chạy web (dev, start, build, lint) & các thư viện Node/React
├── bun.lock                     # Khóa phiên bản chính xác các gói npm đã cài đặt
├── tsconfig.json                # Cấu hình trình biên dịch TypeScript
├── vite.config.ts               # Cấu hình công cụ đóng gói frontend Vite
├── metadata.json                # Hồ sơ mô tả ứng dụng cho môi trường AI Studio
├── .env.example                 # Mẫu biến môi trường tham khảo khi triển khai máy mới
├── .gitignore                   # Danh sách tệp/thư mục bỏ qua khi commit Git (.data/, __pycache__/, dist/, ...)
├── .data/                       # [TỰ SINH - ĐÃ IGNORE] Trạng thái lưu cục bộ của server mô phỏng (sentinel-state.json)
└── dist/                        # [TỰ SINH - ĐÃ IGNORE] File frontend đã đóng gói để chạy production
```

## Chạy nhanh

- **Chạy Web SOC Dashboard & Simulation Server (cổng `3000`):**
  ```bash
  npm run dev
  ```
- **Kiểm tra TypeScript & Build Production:**
  ```bash
  npm run lint && npm run build
  ```
- **Chạy Python Backend đầy đủ (PostgreSQL + Redis + FastAPI + Nginx WAF):**
  ```bash
  cd backend
  docker compose up --build -d
  ```
