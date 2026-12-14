-- =============================================================================
-- BƯỚC 5: XẢ BỘ ĐỆM UNIFIED AUDIT TRAIL VÀ TRÍCH XUẤT 18 CỘT CHUẨN HÓA
-- Chạy bằng: SEC_AUDITOR/AuditPass#2026@localhost:1521/FREEPDB1
--
-- ĐÃ SỬA 3 ĐIỂM SO VỚI BÁO CÁO MỤC 4.1 BƯỚC 3:
--   1. Sửa dấu ngoặc kép thông minh (”T”) -> chuẩn ASCII ("T") tránh ORA-01821.
--   2. Bổ sung cột CLIENT_IDENTIFIER (thành 18 cột) để ăn khớp với Bước 4 (Web Pool).
--   3. Bổ sung 'CREATE TABLE', 'ALTER TABLE', 'TRUNCATE TABLE' vào bộ lọc WHERE.
-- =============================================================================

-- Xả bộ đệm SGA (Queued-Write Mode) xuống AUDSYS.AUD$UNIFIED trước khi đọc
EXEC SYS.DBMS_AUDIT_MGMT.FLUSH_UNIFIED_AUDIT_TRAIL;

-- Truy vấn 18 cột (tương thích trực tiếp với detector/oracle_connector.py)
SELECT
    ROW_NUMBER() OVER (ORDER BY EVENT_TIMESTAMP ASC, ENTRY_ID ASC) AS EVENT_ID,
    TO_CHAR(EVENT_TIMESTAMP, 'YYYY-MM-DD"T"HH24:MI:SS') AS EVENT_TIMESTAMP,
    ENTRY_ID,
    SESSIONID,
    AUDIT_TYPE,
    DBUSERNAME,
    CLIENT_IDENTIFIER,
    OS_USERNAME,
    USERHOST,
    CLIENT_PROGRAM_NAME,
    ACTION_NAME,
    OBJECT_SCHEMA,
    OBJECT_NAME,
    TARGET_USER,
    RETURN_CODE,
    UNIFIED_AUDIT_POLICIES,
    FGA_POLICY_NAME,
    REPLACE(REPLACE(DBMS_LOB.SUBSTR(SQL_TEXT, 4000, 1), CHR(13), ' '), CHR(10), ' ') AS SQL_TEXT
FROM UNIFIED_AUDIT_TRAIL
WHERE EVENT_TIMESTAMP >= SYSTIMESTAMP - INTERVAL '120' MINUTE
  AND (
      OBJECT_SCHEMA = 'LAB_ADMIN'
      OR ACTION_NAME IN (
          'LOGON', 'LOGOFF',
          'GRANT', 'REVOKE',
          'CREATE USER', 'ALTER USER', 'DROP USER',
          'CREATE TABLE', 'ALTER TABLE', 'DROP TABLE', 'TRUNCATE TABLE'
      )
  )
ORDER BY EVENT_TIMESTAMP ASC, ENTRY_ID ASC;
