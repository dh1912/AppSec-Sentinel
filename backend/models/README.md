# ML Model Artifacts (`backend/models/`)

Thư mục này chứa artefact mô hình phân loại payload (`payload_clf.joblib`), tệp checksum (`payload_clf.joblib.sha256`), và siêu dữ liệu huấn luyện (`payload_clf.meta.json`) được sinh bởi:

```bash
python3 scripts/train_ml.py
```

## Bảo toàn toàn vẹn (Supply-chain Integrity)
- `MlClassifier` (`backend/app/engine/ml_classifier.py`) **bắt buộc** xác minh SHA-256 khớp `ML_MODEL_SHA256` trước khi gọi `joblib.load(...)` (vì `joblib` sử dụng `pickle`).
- Mặc định `ML_ENABLED=false` và `ML_MODE=detect_only` (chỉ cảnh báo, không tự chặn IP).
- Nếu thiếu tệp mô hình, thiếu/sai SHA-256, hoặc lỗi thư viện, hệ thống ghi cảnh báo và chạy fail-safe (chỉ dùng bộ luật).

## Tái tạo mô hình và lấy SHA-256
`scikit-learn==1.9.1` và `joblib==1.6.0` đã được ghim trong `backend/requirements.txt`. Repo không commit sẵn tệp nhị phân `payload_clf.joblib` để tránh phụ thuộc artifact pickle chưa xác minh nguồn gốc. Để huấn luyện lại và lấy mã băm:

```bash
pip install -r backend/requirements.txt
python3 scripts/train_ml.py
cat backend/models/payload_clf.joblib.sha256
```

Sau đó đặt `ML_ENABLED=true`, `ML_MODEL_SHA256=<64-hex-digest>` (và giữ `ML_MODE=detect_only` khi mới bật) trong `.env` rồi khởi động lại `sentinel-api`. Khi dùng Docker Compose, đặt artifact trong `backend/models/` trước khi `docker compose build` (image đã `COPY models ./models`) hoặc mount read-only `./models:/app/models:ro`.
