# External Detector Evaluation Corpus (`backend/tests/eval_external/`)

Thư mục này dùng để lưu **corpus công khai từ bên thứ ba** khi đánh giá mở rộng `DetectionEngine` bằng `scripts/eval_detector.py --corpus external`.

## Chính sách bản quyền & Git
- Không commit dữ liệu bên thứ ba có giấy phép hạn chế vào repository.
- Các tệp `attacks.json`, `benign.json`, `manifest.json` chỉ được tải về cục bộ hoặc trong CI bằng script:
  ```bash
  python3 scripts/fetch_external_corpus.py
  python3 scripts/eval_detector.py --corpus external --min-recall 0.0 --max-fp-rate 1.0 --csv docs/benchmarks/detector_eval_external.csv
  ```
- Nguồn cấu hình mặc định trong `scripts/fetch_external_corpus.py`:
  - `danielmiessler/SecLists` (giấy phép **MIT**), ghim commit `e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9` (đã khóa SHA-256):
    - `Fuzzing/Databases/SQLi/Generic-SQLi.txt`
    - `Fuzzing/XSS/robot-friendly/XSS-RSNAKE.txt`
    - `Fuzzing/LFI/LFI-Jhaddix.txt`
    - `Fuzzing/command-injection-commix.txt`
- **Hạn chế mẫu lành tính (`benign.json`):** Hiện dùng 8 mẫu tổng hợp tự biên soạn trong `BENIGN_BASELINE` (không phải lưu lượng sản xuất thực tế). Chỉ số FPR đo trên bộ này chỉ mang tính smoke check ban đầu, không đại diện cho môi trường thực.
