-- =============================================================================
-- BƯỚC 3: CẤU HÌNH 3 CHÍNH SÁCH UNIFIED AUDITING + 3 CHÍNH SÁCH DBMS_FGA
-- Chạy bằng: SEC_AUDITOR/AuditPass#2026@localhost:1521/FREEPDB1
--
-- ĐÃ SỬA 2 LỖI CÚ PHÁP QUAN TRỌNG SO VỚI BÁO CÁO MỤC 4.1:
--   1. Trong Oracle Unified Auditing, KHÔNG được viết gộp
--      "ACTIONS SELECT, INSERT, UPDATE, DELETE ON lab_admin.SINHVIEN"
--      (Oracle sẽ hiểu SELECT/INSERT/UPDATE là system-wide và báo ORA-46364
--      hoặc ghi log toàn hệ thống). Phải ghi rõ "ON schema.table" cho TỪNG action!
--   2. Bổ sung "TRUNCATE TABLE" vào POL_PRIV_DDL để khớp với nhóm luật G5
--      (Bảng 3.5: "Phát hiện lệnh DELETE, DROP TABLE, TRUNCATE TABLE").
-- =============================================================================

-- Dọn dẹp policy cũ nếu chạy lại
BEGIN
    FOR p IN (
        SELECT policy_name FROM audit_unified_enabled_policies
        WHERE policy_name IN ('POL_AUTH_SESSION', 'POL_PRIV_DDL', 'POL_OBJ_DML')
    ) LOOP
        EXECUTE IMMEDIATE 'NOAUDIT POLICY ' || p.policy_name;
    END LOOP;
EXCEPTION WHEN OTHERS THEN NULL;
END;
/

BEGIN
    FOR p IN (
        SELECT DISTINCT policy_name FROM audit_unified_policies
        WHERE policy_name IN ('POL_AUTH_SESSION', 'POL_PRIV_DDL', 'POL_OBJ_DML')
    ) LOOP
        EXECUTE IMMEDIATE 'DROP AUDIT POLICY ' || p.policy_name;
    END LOOP;
EXCEPTION WHEN OTHERS THEN NULL;
END;
/

BEGIN
    FOR f IN (
        SELECT object_schema, object_name, policy_name FROM dba_audit_policies
        WHERE policy_name IN ('FGA_LUONG_MUCLUONG', 'FGA_DIEM_DIEMSO', 'FGA_SV_PII')
    ) LOOP
        DBMS_FGA.DROP_POLICY(f.object_schema, f.object_name, f.policy_name);
    END LOOP;
EXCEPTION WHEN OTHERS THEN NULL;
END;
/

-- 1. Chính sách POL_AUTH_SESSION: Đăng nhập / Đăng xuất (thành công & ORA-01017)
CREATE AUDIT POLICY pol_auth_session
    ACTIONS LOGON, LOGOFF;
AUDIT POLICY pol_auth_session EXCEPT SYS;

-- 2. Chính sách POL_PRIV_DDL: Thay đổi đặc quyền và cấu trúc DDL (gồm TRUNCATE TABLE)
CREATE AUDIT POLICY pol_priv_ddl
    ACTIONS GRANT, REVOKE,
            CREATE USER, ALTER USER, DROP USER,
            CREATE TABLE, ALTER TABLE, DROP TABLE, TRUNCATE TABLE;
AUDIT POLICY pol_priv_ddl EXCEPT SYS;

-- 3. Chính sách POL_OBJ_DML: Ghi rõ từng hành động kèm ON <schema.table>
CREATE AUDIT POLICY pol_obj_dml
    ACTIONS SELECT ON lab_admin.SINHVIEN,
            INSERT ON lab_admin.SINHVIEN,
            UPDATE ON lab_admin.SINHVIEN,
            DELETE ON lab_admin.SINHVIEN,
            SELECT ON lab_admin.DIEM,
            INSERT ON lab_admin.DIEM,
            UPDATE ON lab_admin.DIEM,
            DELETE ON lab_admin.DIEM,
            SELECT ON lab_admin.LUONG,
            INSERT ON lab_admin.LUONG,
            UPDATE ON lab_admin.LUONG,
            DELETE ON lab_admin.LUONG,
            SELECT ON lab_admin.AUDIT_TEST,
            INSERT ON lab_admin.AUDIT_TEST,
            UPDATE ON lab_admin.AUDIT_TEST,
            DELETE ON lab_admin.AUDIT_TEST,
            SELECT ON lab_admin.AUDIT_TEST_DROP,
            INSERT ON lab_admin.AUDIT_TEST_DROP,
            UPDATE ON lab_admin.AUDIT_TEST_DROP,
            DELETE ON lab_admin.AUDIT_TEST_DROP,
            SELECT ON lab_admin.LOP,
            SELECT ON lab_admin.GIANGVIEN,
            SELECT ON lab_admin.PHANCONG;
AUDIT POLICY pol_obj_dml EXCEPT SYS;

-- 4. Ba chính sách DBMS_FGA trên các cột nhạy cảm (PII, Điểm số, Lương)
BEGIN
    DBMS_FGA.ADD_POLICY(
        object_schema   => 'LAB_ADMIN',
        object_name     => 'LUONG',
        policy_name     => 'FGA_LUONG_MUCLUONG',
        audit_column    => 'MUCLUONG,PHUCAP',
        statement_types => 'SELECT,UPDATE,DELETE',
        enable          => TRUE
    );

    DBMS_FGA.ADD_POLICY(
        object_schema   => 'LAB_ADMIN',
        object_name     => 'DIEM',
        policy_name     => 'FGA_DIEM_DIEMSO',
        audit_column    => 'DIEMSO',
        statement_types => 'SELECT,INSERT,UPDATE,DELETE',
        enable          => TRUE
    );

    DBMS_FGA.ADD_POLICY(
        object_schema   => 'LAB_ADMIN',
        object_name     => 'SINHVIEN',
        policy_name     => 'FGA_SV_PII',
        audit_column    => 'CCCD,SDT,EMAIL',
        statement_types => 'SELECT',
        enable          => TRUE
    );
END;
/

-- Kiểm tra các chính sách đã bật thành công
SELECT policy_name, enabled_option, entity_name, success, failure
FROM audit_unified_enabled_policies
WHERE policy_name IN ('POL_AUTH_SESSION', 'POL_PRIV_DDL', 'POL_OBJ_DML', 'ORA_LOGON_FAILURES', 'ORA_SECURECONFIG')
ORDER BY policy_name;

SELECT object_schema, object_name, policy_name, policy_column, enabled, sel, ins, upd, del
FROM dba_audit_policies
WHERE object_schema = 'LAB_ADMIN'
ORDER BY policy_name;
