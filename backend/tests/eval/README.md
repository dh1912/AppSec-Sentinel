# Independent Detector Evaluation Corpus (`backend/tests/eval/`)

Tập dữ liệu này được tách **hoàn toàn độc lập** với `backend/tests/holdout/`:

- **`backend/tests/holdout/`**: Dùng cho kiểm thử hồi quy (`test_detector_corpus.py`), giữ nguyên để đảm bảo các lỗi lịch sử không tái phát.
- **`backend/tests/eval/`**: Chỉ dùng để **đánh giá khách quan** chất lượng phát hiện bằng `scripts/eval_detector.py`. **KHÔNG** tinh chỉnh rule bằng cách hard-code khớp theo mẫu cụ thể trong thư mục này.

## Quy mô & Thành phần

- `attacks.json`: 342 mẫu tấn công đa dạng thuộc 5 nhóm (`SQLi`, `XSS`, `Path Traversal`, `CMDi`, `SSRF`), bao gồm các biến thể né tránh: URL-encode kép, comment SQL (`/**/`, `/*!50000...*/`), hoa/thường lẫn lộn, Unicode full-width, null byte, HTML entity, JSON escape (`\uXXXX`, `\xXX`).
- `benign.json`: 320 mẫu sạch đa dạng: văn bản tiếng Anh/Việt chứa từ khóa SQL/CLI (`select a seat`, `drop by`, `sleep`, `union`), đường dẫn tệp hợp lệ, URL công khai hợp lệ, đoạn mã CSS/JS/Python/CLI, và lưu lượng REST JSON/query bình thường.

## Nguồn & Giấy phép

Toàn bộ mẫu trong `attacks.json` và `benign.json` đều là dữ liệu tổng hợp **tự biên soạn** phục vụ kiểm thử bảo mật nội bộ của AppSec Sentinel (không sao chép dataset bên thứ ba hạn chế bản quyền).
