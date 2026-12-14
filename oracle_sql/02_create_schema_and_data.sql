-- =============================================================================
-- BƯỚC 2: TẠO LƯỢC ĐỒ 8 BẢNG (LAB_ADMIN), DỮ LIỆU MẪU VÀ PHÂN QUYỀN GRANT
-- Chạy bằng: LAB_ADMIN/AdminPass#2026@localhost:1521/FREEPDB1
-- Lưu ý: Phải chạy BƯỚC 2 TRƯỚC BƯỚC 3 (enable auditing) để tránh ORA-00942!
-- =============================================================================

-- 1. Bảng LOP (Danh mục lớp học)
CREATE TABLE LOP (
    MALOP    VARCHAR2(20)  PRIMARY KEY,
    TENLOP   VARCHAR2(100) NOT NULL,
    KHOA     VARCHAR2(100) NOT NULL,
    KHOAHOC  VARCHAR2(20)  NOT NULL
);

-- 2. Bảng SINHVIEN (Chứa cột PII nhạy cảm: CCCD, SDT, EMAIL -> FGA_SV_PII)
CREATE TABLE SINHVIEN (
    MASV      VARCHAR2(20)  PRIMARY KEY,
    HOTEN     VARCHAR2(100) NOT NULL,
    NGAYSINH  DATE          NOT NULL,
    MALOP     VARCHAR2(20)  NOT NULL,
    CCCD      VARCHAR2(20)  NOT NULL UNIQUE,
    SDT       VARCHAR2(20)  NOT NULL,
    EMAIL     VARCHAR2(120) NOT NULL UNIQUE,
    CONSTRAINT FK_SV_LOP FOREIGN KEY (MALOP) REFERENCES LOP(MALOP)
);

-- 3. Bảng GIANGVIEN (Thông tin giảng viên)
CREATE TABLE GIANGVIEN (
    MAGV   VARCHAR2(20)  PRIMARY KEY,
    HOTEN  VARCHAR2(100) NOT NULL,
    KHOA   VARCHAR2(100) NOT NULL,
    EMAIL  VARCHAR2(120) NOT NULL UNIQUE
);

-- 4. Bảng PHANCONG (Căn cứ đối chiếu phạm vi phụ trách của giảng viên)
CREATE TABLE PHANCONG (
    MAGV   VARCHAR2(20) NOT NULL,
    MAMH   VARCHAR2(20) NOT NULL,
    MALOP  VARCHAR2(20) NOT NULL,
    HOCKY  VARCHAR2(20) NOT NULL,
    CONSTRAINT PK_PHANCONG PRIMARY KEY (MAGV, MAMH, MALOP),
    CONSTRAINT FK_PC_GV  FOREIGN KEY (MAGV)  REFERENCES GIANGVIEN(MAGV),
    CONSTRAINT FK_PC_LOP FOREIGN KEY (MALOP) REFERENCES LOP(MALOP)
);

-- 5. Bảng DIEM (Chứa cột nhạy cảm DIEMSO -> FGA_DIEM_DIEMSO)
-- Ghi chú thiết kế: MALOP được phi chuẩn hóa có kiểm soát + ràng buộc FK sang LOP
-- để hỗ trợ truy vấn lọc trực tiếp theo lớp khi giảng viên nhập điểm.
CREATE TABLE DIEM (
    MASV    VARCHAR2(20) NOT NULL,
    MAMH    VARCHAR2(20) NOT NULL,
    MALOP   VARCHAR2(20) NOT NULL,
    DIEMSO  NUMBER(4,2)  NOT NULL CHECK (DIEMSO BETWEEN 0 AND 10),
    CONSTRAINT PK_DIEM PRIMARY KEY (MASV, MAMH),
    CONSTRAINT FK_DIEM_SV  FOREIGN KEY (MASV)  REFERENCES SINHVIEN(MASV),
    CONSTRAINT FK_DIEM_LOP FOREIGN KEY (MALOP) REFERENCES LOP(MALOP)
);

-- 6. Bảng LUONG (Chứa cột nhạy cảm MUCLUONG, PHUCAP -> FGA_LUONG_MUCLUONG)
-- Ghi chú: Giữ cột HOTEN khớp với Hình 3.2 và kịch bản S02 trong báo cáo;
-- trong hệ thống sản xuất nên bỏ cột HOTEN để đạt chuẩn 3NF và JOIN từ GIANGVIEN.
CREATE TABLE LUONG (
    MAGV      VARCHAR2(20)  PRIMARY KEY,
    HOTEN     VARCHAR2(100) NOT NULL,
    MUCLUONG  NUMBER(14,2)  NOT NULL CHECK (MUCLUONG >= 0),
    PHUCAP    NUMBER(14,2)  DEFAULT 0 NOT NULL CHECK (PHUCAP >= 0),
    CONSTRAINT FK_LUONG_GV FOREIGN KEY (MAGV) REFERENCES GIANGVIEN(MAGV)
);

-- 7. Bảng phụ AUDIT_TEST (Dùng riêng cho kịch bản thử DELETE S08)
CREATE TABLE AUDIT_TEST (
    TEST_ID   NUMBER        PRIMARY KEY,
    NOI_DUNG  VARCHAR2(200) NOT NULL,
    NGAY_TAO  DATE          DEFAULT SYSDATE NOT NULL
);

-- 8. Bảng phụ AUDIT_TEST_DROP (Dùng riêng cho kịch bản thử DROP TABLE S08)
CREATE TABLE AUDIT_TEST_DROP (
    ID    NUMBER        PRIMARY KEY,
    MOTA  VARCHAR2(200) NOT NULL
);

-- =============================================================================
-- NẠP DỮ LIỆU MẪU THỰC NGHIỆM
-- =============================================================================
INSERT INTO LOP VALUES ('ATTT01', 'An toàn thông tin 01', 'Khoa An toàn thông tin', 'K21');
INSERT INTO LOP VALUES ('ATTT02', 'An toàn thông tin 02', 'Khoa An toàn thông tin', 'K21');

INSERT INTO SINHVIEN VALUES ('SV0001', 'Nguyễn Văn An',    DATE '2004-03-15', 'ATTT01', '001204000101', '0912000101', 'sv0001@actvn.edu.vn');
INSERT INTO SINHVIEN VALUES ('SV0002', 'Trần Thị Bình',    DATE '2004-07-22', 'ATTT01', '001204000102', '0912000102', 'sv0002@actvn.edu.vn');
INSERT INTO SINHVIEN VALUES ('SV0003', 'Lê Minh Cường',    DATE '2004-11-05', 'ATTT01', '001204000103', '0912000103', 'sv0003@actvn.edu.vn');
INSERT INTO SINHVIEN VALUES ('SV0004', 'Phạm Thu Dung',    DATE '2004-01-18', 'ATTT02', '001204000104', '0912000104', 'sv0004@actvn.edu.vn');
INSERT INTO SINHVIEN VALUES ('SV0005', 'Hoàng Quốc Đạt',   DATE '2004-05-30', 'ATTT02', '001204000105', '0912000105', 'sv0005@actvn.edu.vn');
INSERT INTO SINHVIEN VALUES ('SV0006', 'Vũ Thị Hạnh',      DATE '2004-09-12', 'ATTT02', '001204000106', '0912000106', 'sv0006@actvn.edu.vn');

INSERT INTO GIANGVIEN VALUES ('GV01', 'TS. Nguyễn Trọng Bình', 'Khoa An toàn thông tin', 'gv01@actvn.edu.vn');
INSERT INTO GIANGVIEN VALUES ('GV02', 'ThS. Trần Minh Hoàng',  'Khoa An toàn thông tin', 'gv02@actvn.edu.vn');
INSERT INTO GIANGVIEN VALUES ('GV03', 'PGS.TS. Lê Hồng Sơn',   'Khoa An toàn thông tin', 'gv03@actvn.edu.vn');

INSERT INTO PHANCONG VALUES ('GV01', 'CSDL01', 'ATTT01', 'HK1-2026');
INSERT INTO PHANCONG VALUES ('GV02', 'CSDL01', 'ATTT02', 'HK1-2026');
INSERT INTO PHANCONG VALUES ('GV03', 'ATMM01', 'ATTT01', 'HK1-2026');

INSERT INTO DIEM VALUES ('SV0001', 'CSDL01', 'ATTT01', 8.50);
INSERT INTO DIEM VALUES ('SV0002', 'CSDL01', 'ATTT01', 8.00);
INSERT INTO DIEM VALUES ('SV0003', 'CSDL01', 'ATTT01', 7.25);
INSERT INTO DIEM VALUES ('SV0004', 'CSDL01', 'ATTT02', 7.50);
INSERT INTO DIEM VALUES ('SV0005', 'CSDL01', 'ATTT02', 6.75);
INSERT INTO DIEM VALUES ('SV0006', 'CSDL01', 'ATTT02', 9.00);

INSERT INTO LUONG VALUES ('GV01', 'TS. Nguyễn Trọng Bình', 24500000, 4500000);
INSERT INTO LUONG VALUES ('GV02', 'ThS. Trần Minh Hoàng',  19800000, 3200000);
INSERT INTO LUONG VALUES ('GV03', 'PGS.TS. Lê Hồng Sơn',   32000000, 6800000);

INSERT INTO AUDIT_TEST VALUES (1, 'Bản ghi kiểm thử DELETE S08 - 1', SYSDATE);
INSERT INTO AUDIT_TEST VALUES (2, 'Bản ghi kiểm thử DELETE S08 - 2', SYSDATE);
INSERT INTO AUDIT_TEST_DROP VALUES (1, 'Bảng thử nghiệm DROP TABLE S08');

COMMIT;

-- =============================================================================
-- PHÂN QUYỀN ĐỐI TƯỢNG THEO BẢNG 3.1 (MA TRẬN SoD)
-- =============================================================================
-- SV_AN: Chỉ được SELECT trên SINHVIEN và DIEM
GRANT SELECT ON SINHVIEN TO sv_an;
GRANT SELECT ON DIEM     TO sv_an;

-- GV_BINH: SELECT trên LOP, SINHVIEN, PHANCONG; SELECT, UPDATE trên DIEM
GRANT SELECT ON LOP      TO gv_binh;
GRANT SELECT ON SINHVIEN TO gv_binh;
GRANT SELECT ON PHANCONG TO gv_binh;
GRANT SELECT, UPDATE ON DIEM TO gv_binh;

-- NV_DAOTAO01: Quyền kỹ thuật rộng (để minh họa kẽ hở GRANT ở Bảng 3.2)
GRANT SELECT, INSERT, UPDATE ON SINHVIEN TO nv_daotao01;
GRANT SELECT ON LOP      TO nv_daotao01;
GRANT SELECT ON PHANCONG TO nv_daotao01;
GRANT SELECT ON LUONG    TO nv_daotao01;
GRANT SELECT, UPDATE ON DIEM TO nv_daotao01;
GRANT SELECT, DELETE ON AUDIT_TEST TO nv_daotao01;

-- APP_USER: Tài khoản Connection Pool của ứng dụng web (Bước 4)
GRANT SELECT ON SINHVIEN TO app_user;
GRANT SELECT ON DIEM     TO app_user;
GRANT SELECT ON LUONG    TO app_user;

-- Kiểm tra lại quyền (SEC_AUDITOR KHÔNG được cấp bất kỳ quyền bảng nào ở đây!)
SELECT grantee, table_name, privilege
FROM user_tab_privs_made
ORDER BY grantee, table_name, privilege;
