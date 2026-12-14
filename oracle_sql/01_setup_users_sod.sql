-- =============================================================================
-- BƯỚC 1: KHỞI TẠO 5 TÀI KHOẢN THEO NGUYÊN TẮC PHÂN TÁCH NHIỆM VỤ (SoD)
-- Chạy bằng: SYS AS SYSDBA trên Oracle Database 23ai Free
-- Đã sửa lỗi từ báo cáo:
--   1. Thay dấu ngoặc kép thông minh (“”) bằng dấu ngoặc kép chuẩn ASCII ("").
--   2. Bổ sung đầy đủ 3 tài khoản nghiệp vụ (SV_AN, GV_BINH, NV_DAOTAO01)
--      và tài khoản ứng dụng minh họa Connection Pool (APP_USER).
-- =============================================================================

-- Chuyển sang Pluggable Database FREEPDB1 để tránh lỗi ORA-65096 (local user)
ALTER SESSION SET CONTAINER = FREEPDB1;

-- Kiểm tra trạng thái Pure Unified Auditing (trên 23ai luôn là TRUE)
SELECT PARAMETER, VALUE FROM V$OPTION WHERE PARAMETER = 'Unified Auditing';

-- Dọn dẹp nếu chạy lại script từ đầu (bỏ qua lỗi nếu user chưa tồn tại)
BEGIN
    FOR u IN (
        SELECT username FROM dba_users
        WHERE username IN ('LAB_ADMIN', 'SEC_AUDITOR', 'SV_AN', 'GV_BINH', 'NV_DAOTAO01', 'APP_USER')
    ) LOOP
        EXECUTE IMMEDIATE 'DROP USER ' || u.username || ' CASCADE';
    END LOOP;
END;
/

-- 1. LAB_ADMIN: Quản trị lược đồ dữ liệu (KHÔNG cấp DBA, KHÔNG có AUDIT_ADMIN/AUDIT_VIEWER)
CREATE USER lab_admin IDENTIFIED BY "AdminPass#2026"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP
    QUOTA UNLIMITED ON USERS;

GRANT CREATE SESSION, CREATE TABLE, CREATE VIEW, CREATE SEQUENCE TO lab_admin;

-- 2. SEC_AUDITOR: Cán bộ kiểm toán an ninh (KHÔNG cấp SELECT/DML trên bảng nghiệp vụ)
CREATE USER sec_auditor IDENTIFIED BY "AuditPass#2026"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP;

GRANT CREATE SESSION, AUDIT_ADMIN, AUDIT_VIEWER TO sec_auditor;
GRANT EXECUTE ON SYS.DBMS_FGA TO sec_auditor;
GRANT EXECUTE ON SYS.DBMS_AUDIT_MGMT TO sec_auditor;

-- 3. SV_AN: Sinh viên (MASV = 'SV0001')
CREATE USER sv_an IDENTIFIED BY "SvAnPass#2026"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP;
GRANT CREATE SESSION TO sv_an;

-- 4. GV_BINH: Giảng viên (MAGV = 'GV01', phụ trách lớp ATTT01 - môn CSDL01)
CREATE USER gv_binh IDENTIFIED BY "GvBinhPass#2026"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP;
GRANT CREATE SESSION TO gv_binh;

-- 5. NV_DAOTAO01: Nhân viên phòng đào tạo (được cấp quyền kỹ thuật rộng để mô phỏng nội gián)
CREATE USER nv_daotao01 IDENTIFIED BY "NvDaoTao#2026"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP;
GRANT CREATE SESSION TO nv_daotao01;

-- 6. APP_USER (Tùy chọn - Bước 4): Tài khoản kết nối chung cho Web Connection Pool
CREATE USER app_user IDENTIFIED BY "AppPool#2026"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP;
GRANT CREATE SESSION TO app_user;
GRANT EXECUTE ON SYS.DBMS_SESSION TO app_user;

-- Kiểm tra danh sách user và vai trò SoD
SELECT username, account_status, default_tablespace
FROM dba_users
WHERE username IN ('LAB_ADMIN', 'SEC_AUDITOR', 'SV_AN', 'GV_BINH', 'NV_DAOTAO01', 'APP_USER')
ORDER BY username;
