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

## 3. Đánh giá Corpus bên ngoài (SecLists MIT) — chế độ `rule` (trước & sau cải tiến có kiểm soát)

Chạy bằng `scripts/fetch_external_corpus.py --out /tmp/eval_external` (ghim commit `e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9`, kiểm tra SHA-256, không commit dữ liệu tải về) và `scripts/eval_detector.py`:

- **Quy mô:** `353` tấn công (`329` nhãn mạnh / `24` `weak_label`), `248` mẫu lành tính (`240` request ghép từ `burp-parameter-names.txt` + `common-api-endpoints-mazen160.txt` của SecLists MIT + `8` mẫu thủ công — **không phải** lưu lượng production thật).

| Chỉ số | Trước cải tiến luật | Sau cải tiến luật |
| --- | ---: | ---: |
| `TP / FP / TN / FN` | `138 / 0 / 248 / 215` | **`269 / 0 / 248 / 84`** |
| `Precision` | `1.0000` | `1.0000` |
| `Recall` (tất cả 353 mẫu) | `0.3909` | **`0.7620`** |
| `Recall` (329 mẫu nhãn mạnh) | `138/329 = 0.4195` | **`269/329 = 0.8176`** |
| `F1` | `0.5621` | **`0.8650`** |
| `FPR` (248 mẫu lành tính) | `0.0000` | **`0.0000`** |
| `AvgLatency` | `0.097 ms` | `0.108 ms` |
| `CMDi` (80 mẫu) | `0/80 (0.0000)` | **`80/80 (1.0000)`** |
| `SQLi` (100 mẫu; 78 nhãn mạnh) | `30/100 (0.3000)` | **`60/100 (0.6000)`** |
| `Path Traversal` (100 mẫu; 99 nhãn mạnh) | `60/100 (0.6000)` | **`70/100 (0.7000)`** |
| `XSS` (73 mẫu; 72 nhãn mạnh) | `48/73 (0.6575)` | **`59/73 (0.8082)`** |

- **Kiểm tra chéo không tăng FP sau thu hẹp rule chống FP:** `eval` (`406/406`, `420/420` mẫu lành tính gồm 36 mẫu văn bản/tài liệu kỹ thuật mới & 3 mẫu từng bị báo nhầm, `FPR=0.0000`, `0.143ms`), `holdout` (`105/105`, `102/102` lành tính, `FPR=0.0000`, `0.149ms`), `holdout_blind` (`46/48`, `48/48` lành tính, `R=0.9583`, `FPR=0.0000`, `0.196ms` — **không tinh chỉnh theo mẫu `holdout_blind`**).
- **Test hồi quy & đối chứng lành tính:** `backend/tests/test_detector_external_recall.py` (5/5 pass, gồm test riêng cho 3 FP đã báo: `execute immediate`/`declare victory`, `$(( 1 + 2 ))`, `.bashrc.backup.txt`).
- **So sánh `rule` / `ml` / `hybrid`:** Chưa chạy trong sandbox này vì thiếu `pip`/`scikit-learn`/`joblib` để huấn luyện `payload_clf.joblib` (không dùng số ước lượng). Xem phân tích tụt recall ML ở mục 5.

### Phân tích nguyên nhân 84 lỗi FN còn lại (`detector_eval_external_errors.csv`, chế độ `rule`)

| Nhóm nguyên nhân | Số lượng | Ghi chú / lý do chưa mở rộng thêm luật |
| --- | ---: | --- |
| `SQLi`: `weak_label` (`bare_keyword_or_token`: 17, `too_short_token`: 3, `ldap_filter_in_sqli_list`: 2) | 22 | Từ đơn lẻ (`update`, `delete`, `like`, `insert`, `0`), chuỗi ngắn hoặc LDAP lẫn trong `Generic-SQLi.txt` — viết luật sẽ làm tăng FPR. |
| `Path Traversal`: đường dẫn nhạy cảm tuyệt đối không có `..` (`/apache/logs/...`, `c:\apache\logs\...`, `/bin/php.ini`) | 19 | Khác traversal có `..`; cần allowlist endpoint nếu muốn chặn theo path. |
| `Path Traversal`: tên tệp config/log khác (`config.asp`, `config.js`, `_config.php`, `../config.php`) | 10 | Có thể trùng path hợp lệ của ứng dụng; chỉ nên bật theo cấu hình riêng. |
| `SQLi`: fragment khác (`3.10E+17`, `(sqlvuln)`, `||6`, `PRINT @@variable`, `admin' or '`, ...) | 10 | Fragment thiếu ngữ cảnh cú pháp đầy đủ. |
| `XSS`: payload rối mã / mảnh cắt cụt (`''!--"<XSS>`, `<? echo('<SCR)';`, `<HTML><BODY>`, ...) | 8 | Không đủ chữ ký thực thi rõ ràng. |
| `SQLi`: blind/function probe (`elt(...)`, `isNULL(1/0)`, `or (EXISTS)`, `%20'sleep%2050'`) | 5 | Ứng viên phù hợp cho lớp ML (`detect_only`) hỗ trợ. |
| `XSS`: thẻ HTML không phải `<script>` (`<link>`, `<meta>`, `<xml>`, `<br>`) | 5 | Tránh báo nhầm thẻ HTML hợp lệ. |
| `SQLi`: mệnh đề SQL / comment (`x' AND email IS NULL; --`, `@var select @var...`) | 3 | Rất dễ nhầm nếu nới lỏng không có ngữ cảnh `SELECT`/`WHERE`. |
| `Path Traversal`: `weak_label` (`corrupted_encoding_fragment`) | 1 | Dòng hỏng mã hóa (`=3D ...`). |
| `XSS`: `weak_label` (`truncated_fragment`) | 1 | Mảnh cắt cụt (`a="get";`). |

## 4. Cảnh báo & Hạn chế dữ liệu

1. **Corpus nội bộ (`eval`, `holdout`, `holdout_blind`) do nhóm tự biên soạn:** Điểm Precision/Recall/F1 = `1.0000` trên `eval` không đại diện cho hiệu năng ngoài thực tế.
2. **`holdout_blind` đã được xem lỗi (2 FN) — coi là ĐÃ dùng một lần:** Không dùng lại để chỉnh luật hay tham số ML; cần tạo một bộ blind hoàn toàn mới cho các vòng đánh giá sau.
3. **SecLists đã trở thành tập phát triển (rủi ro overfit):** Nhiều cải tiến rule ở mục 3 được thiết kế sau khi phân tích chính các dòng FN của SecLists, nên recall external `0.7620` (nhãn mạnh `0.8176`) không còn là đánh giá mù độc lập. Đề xuất kiểm chứng bổ sung bằng nguồn payload **chưa dùng khi viết rule** như **PayloadsAllTheThings** hoặc bộ test **OWASP CRS**, kết hợp lưu lượng production thật.
4. **Dữ liệu ML ít -> rủi ro overfit cao:** Theo dõi cả kết quả trên tập ngoài và lưu lượng lành tính thật trước khi chuyển từ `detect_only` sang chặn tự động.
5. **Hạn chế mẫu lành tính ngoài:** 248 mẫu lành tính hiện tại là request tổng hợp từ danh sách tên tham số/endpoint công khai (SecLists MIT) và 8 mẫu thủ công — **không phải** lưu lượng HTTP sản xuất thật.

## 5. Phân tích tụt chất lượng ML sau khi thêm 36 mẫu văn bản lành tính & Biện pháp khắc phục

Sau khi bổ sung 36 mẫu văn bản/tài liệu kỹ thuật lành tính vào `backend/tests/eval/benign.json` (`384 -> 420`), lần huấn luyện lại trước đó (trên môi trường ngoài) ghi nhận recall ML trên SecLists giảm từ `0.807 -> 0.547` (hybrid `0.921 -> 0.839`), xuất hiện 1 FP trên `holdout_blind` (`FPR 0 -> 0.021`) và 2 FP trên `holdout`, trong khi bộ luật giữ nguyên `FPR = 0.0000`.

- **Nguyên nhân gốc trong `scripts/train_ml.py` trước đây:**
  1. Pipeline chỉ dùng `TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5))` thuần túy nên dễ bị lệch trọng số bởi n-gram từ vựng khi thêm các câu tiếng Anh/tài liệu kỹ thuật dài.
  2. `--max-fpr` mặc định là `0.05` (cho phép tối đa 5 FP trên 102 mẫu lành tính của `holdout`).
  3. Không có Stratified K-Fold CV trên tập huấn luyện (`eval`), chọn ngưỡng hoàn toàn trên 207 mẫu `holdout`.
- **Các thay đổi mã nguồn đã áp dụng:**
  1. Thêm `backend/app/engine/ml_features.py` (thuần stdlib, pickle-safe): 12 đặc trưng cấu trúc bị chặn (`log_len`, `special_ratio`, `quote_norm`, `pct_encoded_ratio`, `digit_ratio`, `upper_ratio`, `whitespace_ratio`, `operator_density`, `angle_bracket_ratio`, `word_count_norm`, `avg_word_len_norm`, `entropy_norm`) và `count_url_decode_rounds()`.
  2. Cập nhật `scripts/train_ml.py`: dùng `FeatureUnion(tfidf[min_df=2, sublinear_tf=True], struct)`, bổ sung Stratified 5-fold CV (`--cv-folds 5`), hạ mặc định `--max-fpr` về **`0.0`**, ưu tiên ngưỡng cao hơn khi hòa (`_select_thresholds`), dải review thận trọng (`review_thr = max(0.35, block_thr - 0.30)`), và ghi cờ `recommended_enabled=false` kèm cảnh báo stderr nếu CV/val vượt `max_fpr`.
  3. Cập nhật `MlClassifier.get_top_ngrams()` hỗ trợ pipeline `FeatureUnion`.
  4. **Đồng bộ ngưỡng `0.98`/`0.68` (chọn cách (b) có kiểm tra toàn vẹn + đặt fallback an toàn `0.98`/`0.68`):**
     - `MlClassifier` tự đọc `block_threshold` / `review_threshold` từ `.meta.json` đi kèm **chỉ khi** `meta.sha256` khớp SHA-256 thực của mô hình (`hmac.compare_digest`), đồng thời cho phép biến môi trường `ML_BLOCK_THRESHOLD` / `ML_REVIEW_THRESHOLD` ghi đè khi được đặt rõ ràng.
     - Cập nhật giá trị mặc định rơi về (`config.py`, `.env.example`, `docker-compose.yml`, `test_docker_nginx_hardening.py`) thành **`0.98` / `0.68`**, giữ nguyên **`ML_ENABLED=false`** và **`ML_MODE=detect_only`**.
     - *Ghi nhận số đo trên máy kiểm thử do người dùng cung cấp (chưa tái lập trong container này vì thiếu `scikit-learn`/`joblib`):* ở `0.90` hybrid có FP (`holdout` 4, `holdout_blind` 1, `external` 3); ở `0.98` `FPR = 0` trên cả 4 corpus (recall hybrid: `eval 1.000`, `holdout 1.000`, `holdout_blind 0.979`, `external 0.802`). **ML đứng riêng ở `0.98` có recall thấp** (`blind ~0.375`, `external ~0.428`), giá trị nằm ở việc bổ sung cho bộ luật.
- **Trạng thái kiểm chứng trong container này:** Đã kiểm thử đơn vị (pure stdlib) cho đặc trưng cấu trúc, `count_url_decode_rounds`, `_select_thresholds`, `get_top_ngrams`, và đọc/từ chối ngưỡng `.meta.json` theo SHA-256 + env override. **Chưa thể huấn luyện lại mô hình và xuất CSV `_ml`/`_hybrid` mới** tại đây vì thiếu `pip`/`scikit-learn`/`joblib` — cần chạy `scripts/train_ml.py`, `scripts/fetch_external_corpus.py`, rồi `scripts/eval_detector.py --compare --model-sha256 <sha256>` trong môi trường đã cài `backend/requirements.txt`.

