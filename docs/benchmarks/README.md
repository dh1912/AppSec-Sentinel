# Ghi chú về Kết quả Benchmark (`docs/benchmarks/`)

## 1. Phạm vi đo của `engine-benchmark.csv`

Tệp [`engine-benchmark.csv`](./engine-benchmark.csv) được tạo từ lệnh:

```bash
python3 scripts/benchmark.py --mode engine --requests 1000 --csv docs/benchmarks/engine-benchmark.csv
```

- **Bản chất phép đo:** Đây chỉ là độ trễ xử lý **trong tiến trình Python** của hàm `DetectionEngine.inspect_signatures(...)` với `db` / danh sách rule nạp trong bộ nhớ.
- **Không bao gồm:** Thời gian đi qua Nginx WAF, I/O mạng, Redis (`sliding_window_hit` / blocklist lookup) hoặc PostgreSQL (`AttackEventModel` commit).
- **Số liệu ghi nhận lần chạy gần nhất:** `1000` requests, tổng `0.391s`, thông lượng `2556.8 req/s`, độ trễ `p50 = 0.135 ms`, `p95 = 0.471 ms`, `p99 = 1.100 ms`.

## 2. Benchmark End-to-End qua HTTP (`--mode api`)

Để đo độ trễ thực tế qua FastAPI + PostgreSQL + Redis (p50/p95/p99 qua `httpx`), chạy với ứng dụng Uvicorn thật:

```bash
python3 scripts/benchmark.py \
  --mode api \
  --base-url http://127.0.0.1:8000 \
  --password "$SOC_ADMIN_PASSWORD" \
  --requests 300 \
  --concurrency 10 \
  --csv docs/benchmarks/api-e2e-benchmark.csv
```

*Lưu ý:* Trong job `integration` của `.github/workflows/ci.yml`, bước benchmark `--mode api` được cấu hình chạy trực tiếp tới `uvicorn` gắn PostgreSQL 16 & Redis 7 thật (trong sandbox không có Docker/Postgres/Redis nên phần end-to-end `--mode api` chưa kiểm chứng thực tế).

## 3. Đánh giá Corpus bên ngoài (SecLists MIT) — chế độ `rule`

Chạy bằng `scripts/fetch_external_corpus.py --out /tmp/eval_external` (ghim commit `e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9`, kiểm tra SHA-256, không commit dữ liệu tải về) và `scripts/eval_detector.py`:

- **Kết quả mới nhất (`detector_eval_external.csv`):** `353` tấn công (`329` nhãn mạnh / `24` `weak_label`), `248` mẫu lành tính (`240` request ghép từ `burp-parameter-names.txt` + `common-api-endpoints-mazen160.txt` của SecLists MIT + `8` mẫu thủ công).
- **Tổng hợp:** `TP=138`, `FP=0`, `TN=248`, `FN=215` | `Precision=1.0000`, `Recall=0.3909`, `F1=0.5621`, `FPR=0.0000`, `AvgLatency=0.097ms`.
- **Recall chỉ tính nhãn mạnh (loại 24 `weak_label`):** `138/329 = 0.4195`.
- **Theo loại tấn công:** `CMDi` 0/80 (`0.0000`), `SQLi` 30/100 (`0.3000`), `Path Traversal` 60/100 (`0.6000`), `XSS` 48/73 (`0.6575`).
- **So sánh `rule` / `ml` / `hybrid`:** Chưa chạy trong sandbox này vì thiếu `scikit-learn`/`joblib` để huấn luyện `payload_clf.joblib` (không dùng số ước lượng).

### Phân tích nguyên nhân 215 lỗi FN (`detector_eval_external_errors.csv`, chế độ `rule`)

| Nhóm nguyên nhân | Số lượng | Ghi chú / hướng xử lý an toàn (không mở rộng luật mù quáng) |
| --- | ---: | --- |
| `CMDi`: Commix command substitution / arithmetic (`$(echo ...)`, `$((a+b))`) | 80 | Chưa có chữ ký chuyên cho `$(...)` + `$((...))`; nếu thêm luật mới cần đối chứng với chuỗi template/shell hợp lệ để tránh FP. |
| `SQLi`: tautology/boolean (`or 'a'='a`, `or 0=0`, `\|\|`) | 25 | Chưa bao quát các biến thể không khoảng trắng/dấu ngoặc kép lồng nhau; ưu tiên đối chứng câu tìm kiếm tiếng Anh chứa từ `"or"`. |
| `SQLi`: `weak_label` (`bare_keyword_or_token`: 17, `too_short_token`: 3, `ldap_filter_in_sqli_list`: 2) | 22 | Từ đơn lẻ (`update`, `delete`, `like`, `insert`, `0`), chuỗi ngắn hoặc dòng LDAP nằm lẫn trong `Generic-SQLi.txt` — không nên viết luật chặn từ đơn vì chắc chắn tăng FPR. |
| `SQLi`: tautology URL-encoded (`%20or%20`, `%27`) | 7 | Cần kiểm tra thứ tự URL-decode và mẫu ghép ngoặc. |
| `SQLi`: truy vấn phức tạp / blind (`execute immediate`, `declare @q`, `elt(...)`) | 6 | Ứng viên tốt cho lớp ML hỗ trợ cảnh báo `detect_only`. |
| `SQLi`: cú pháp/fragment khác | 10 | Payload dị dạng hoặc thiếu ngữ cảnh đầy đủ. |
| `Path Traversal`: đường dẫn nhạy cảm tuyệt đối không có `..` (`/apache/logs/...`, `/.bashrc`, `/boot/grub/grub.conf`) | 22 | Khác định nghĩa traversal có `../`; nếu muốn phát hiện cần rule riêng cho path nhạy cảm kèm allowlist endpoint tải tệp. |
| `Path Traversal`: biến thể traversal khác | 7 | Thiếu một số biến thể encoding/separator. |
| `Path Traversal`: other | 6 | Đường dẫn ứng dụng/log không chứa `..`. |
| `Path Traversal`: double-encoded backslash (`%25%5c..`) | 4 | Cần rà soát chuẩn hóa URL-decode nhiều vòng cho `\` sau `%255c`. |
| `Path Traversal`: `weak_label` (`corrupted_encoding_fragment`) | 1 | Dòng hỏng mã hóa (`=3D ...`). |
| `XSS`: CSS `style`/`expression`/`-moz-binding` | 9 | Vector trình duyệt cũ; có thể cân nhắc bổ sung regex cụ thể kèm test CSS hợp lệ. |
| `XSS`: obfuscated/incomplete fragment | 6 | Payload rối mã hoặc cắt cụt. |
| `XSS`: thẻ HTML không phải `<script>` (`<layer>`, `<link>`, `<meta>`, `<object>`, `<xml>`, `<br>`) | 5 | Cần mẫu chặt gắn thuộc tính nguy hiểm (`src=`, `http-equiv`, `data=`) để không báo nhầm HTML hợp lệ. |
| `XSS`: scheme cũ / UTF-7 (`vbscript:`, `mocha:`, `livescript:`, `+ADw-`) | 4 | Chữ ký scheme rõ ràng, ít nguy cơ FP. |
| `XSS`: `weak_label` (`truncated_fragment`) | 1 | Mảnh cắt cụt (`a="get";`). |

*Nguyên tắc:* Không tự ý thêm luật rộng khi chưa có đối chứng mẫu lành tính production thật.

## 4. Cảnh báo & Hạn chế dữ liệu

1. **Corpus nội bộ (`eval`, `holdout`, `holdout_blind`) do nhóm tự biên soạn:** Điểm Precision/Recall/F1 = `1.0000` trên `eval` không đại diện cho hiệu năng ngoài thực tế.
2. **`holdout_blind` đã được xem lỗi (2 FN) — coi là ĐÃ dùng một lần:** Không dùng lại để chỉnh luật hay tham số ML; cần tạo một bộ blind hoàn toàn mới cho các vòng đánh giá sau.
3. **Dữ liệu ML ít -> rủi ro overfit cao:** Cần theo dõi cả kết quả trên tập ngoài (SecLists) và lưu lượng lành tính thật trước khi chuyển từ `detect_only` sang chặn tự động.
4. **Hạn chế mẫu lành tính ngoài:** 248 mẫu lành tính hiện tại là request tổng hợp từ danh sách tên tham số/endpoint công khai (SecLists MIT) và 8 mẫu thủ công — **không phải** lưu lượng HTTP sản xuất thật.
