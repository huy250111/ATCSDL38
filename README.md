# Demo Hoàn Chỉnh — Đề tài 38: Phát hiện Người dùng Bất hợp pháp trong CSDL (Oracle 23ai + Python)

Bộ mã nguồn thực nghiệm đồng bộ 100% với thiết kế của báo cáo BTL môn **An toàn Cơ sở dữ liệu** (Khoa ATTT — Học viện Kỹ thuật Mật mã), đồng thời khắc phục toàn bộ lỗi cú pháp Oracle 23ai và bổ sung 2 kịch bản mở rộng (`S10: QUERY_BURST` và `S11: Web Connection Pool CLIENT_IDENTIFIER`).

## Cấu trúc thư mục

```text
demo_atcsdl/
├── docker-compose.yml                  # Dựng nhanh Oracle Database 23ai Free (FREEPDB1)
├── requirements.txt                    # Chỉ cần oracledb nếu kết nối trực tiếp Oracle thật
├── oracle_sql/                         # Bộ 5 script SQL Oracle 23ai đã chuẩn hóa & sửa lỗi
│   ├── 01_setup_users_sod.sql          # Tạo đủ 5 user SoD + APP_USER (đã bỏ smart quotes)
│   ├── 02_create_schema_and_data.sql   # DDL 8 bảng LAB_ADMIN + dữ liệu mẫu + GRANT SoD
│   ├── 03_enable_auditing.sql          # 3 Unified Audit Policies (fix cú pháp ON từng bảng + TRUNCATE TABLE) + 3 DBMS_FGA
│   ├── 04_run_scenarios.sql            # Chạy đủ 16 kịch bản (N01-N05, S01-S09, S10, S11)
│   └── 05_flush_and_export_audit.sql   # FLUSH_UNIFIED_AUDIT_TRAIL + SELECT 18 cột (thêm CLIENT_IDENTIFIER)
├── detector/
│   ├── config.py                       # Cấu hình Whitelist, trọng số G1-G7, ngưỡng 4 mức, phạm vi PHANCONG
│   ├── engine.py                       # Chuẩn hóa -> Khử trùng lặp Standard+FGA (<=2s) -> Cửa sổ trượt -> Chấm điểm G1-G7 -> Hồ sơ 5W -> Precision/Recall/F1
│   ├── oracle_connector.py             # Đọc trực tiếp từ Oracle 23ai (python-oracledb) hoặc tệp CSV
│   └── simulator.py                    # Mô phỏng Oracle 23ai trên SQLite 8 bảng + kiểm tra GRANT/ORA-01031 + sinh cặp log trùng Standard+FGA
├── run_demo.py                         # CLI chạy thực nghiệm & xuất CSV/JSON
├── web_app.py                          # Giao diện Web Dashboard tương tác (0 phụ thuộc ngoài!)
└── tests/test_engine.py                # Bộ Unit Test kiểm chứng toàn bộ thuật toán
```

## Cách 1: Chạy Demo ngay lập tức (KHÔNG cần cài Oracle hay pip install)

### 1. Chạy kiểm thử tự động (Unit Tests)
```bash
cd /home/dohuy/Documents/ATCSDL/demo_atcsdl
python3 -m unittest discover -s tests -v
```

### 2. Chạy CLI thực nghiệm toàn bộ 16 kịch bản & xuất báo cáo
```bash
python3 run_demo.py
```
Kết quả sẽ in ra bảng đối chiếu điểm rủi ro, Ma trận nhầm lẫn (TP/FP/TN/FN, Precision/Recall/F1), hồ sơ 5W đối chiếu `S02` vs `S07`, đồng thời xuất:
- `output/sample_unified_audit_trail.csv` (nhật ký 18 cột chuẩn Oracle `UNIFIED_AUDIT_TRAIL`)
- `output/detection_report.json` (báo cáo JSON đầy đủ cảnh báo & 5W)

### 3. Mở Web Dashboard tương tác để trình chiếu bảo vệ BTL
```bash
python3 web_app.py --port 8080
```
Mở trình duyệt tại **http://127.0.0.1:8080**:
- **Tab 1**: Xem KPI, Ma trận nhầm lẫn, bảng cảnh báo, nhấp từng dòng mở hồ sơ pháp chứng **5W** & phân rã điểm **G1–G7**.
- **Tab 2**: Chạy **SQL trực tiếp** (chọn 1-click preset hoặc tự gõ SQL) để thấy Oracle cho chạy (`RC=0`) nhưng bộ phát hiện Python vẫn bắt được nội gián, đồng thời xem trực quan cặp dòng trùng `Standard + FineGrainedAudit` được khử trùng lặp.
- **Tab 3**: Tải lên tệp `.csv` xuất từ Oracle SQL Developer để phân tích trực tiếp.
- **Tab 4**: Xem dữ liệu thực tế trong 8 bảng `LAB_ADMIN` và bảng trọng số G1–G7.

## Cách 2: Chạy thực tế trên Oracle Database 23ai Free (FREEPDB1)

1. Khởi chạy Oracle 23ai Free bằng Docker:
   ```bash
   docker compose up -d
   ```
2. Chạy lần lượt 5 script trong thư mục `oracle_sql/` (đúng thứ tự `01 -> 02 -> 03 -> 04 -> 05` để tránh lỗi `ORA-00942`):
   - `01_setup_users_sod.sql` (kết nối `SYS AS SYSDBA`)
   - `02_create_schema_and_data.sql` (kết nối `LAB_ADMIN`)
   - `03_enable_auditing.sql` (kết nối `SEC_AUDITOR`)
   - `04_run_scenarios.sql` (chạy trên SQL*Plus / SQLcl)
   - `05_flush_and_export_audit.sql` (kết nối `SEC_AUDITOR` để xả bộ đệm & xuất CSV)
3. Phân tích nhật ký thật từ Oracle 23ai bằng 1 trong 2 cách:
   - Qua tệp CSV xuất từ SQL Developer:
     ```bash
     python3 run_demo.py --mode csv --csv path/to/oracle_export.csv
     ```
   - Kết nối trực tiếp bằng `python-oracledb`:
     ```bash
     pip install -r requirements.txt
     python3 run_demo.py --mode oracle --dsn localhost:1521/FREEPDB1 --user SEC_AUDITOR --password "AuditPass#2026"
     ```
