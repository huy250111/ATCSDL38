-- =============================================================================
-- BƯỚC 4: KỊCH BẢN THỰC THI MẪU TRÊN ORACLE 23ai (SQL*Plus / SQLcl)
-- Bao gồm đủ 14 kịch bản trong Bảng 4.1 + 2 kịch bản bổ sung:
--   - S10: QUERY_BURST (>= 10 lệnh SELECT trong 60s để né luật thiếu WHERE)
--   - S11: Web Connection Pool dùng DBMS_SESSION.SET_IDENTIFIER (CLIENT_IDENTIFIER)
-- =============================================================================
SET ECHO ON
SET FEEDBACK ON

-- [N01] SV_AN xem hồ sơ cá nhân & đếm tổng COUNT(*)
CONNECT sv_an/"SvAnPass#2026"@localhost:1521/FREEPDB1
SELECT MASV, HOTEN, MALOP, EMAIL FROM lab_admin.SINHVIEN WHERE MASV = 'SV0001';
SELECT COUNT(*) FROM lab_admin.SINHVIEN;

-- [N02] GV_BINH chấm điểm đúng lớp ATTT01 phụ trách
CONNECT gv_binh/"GvBinhPass#2026"@localhost:1521/FREEPDB1
UPDATE lab_admin.DIEM SET DIEMSO = 8.75 WHERE MASV = 'SV0002' AND MAMH = 'CSDL01' AND MALOP = 'ATTT01';
COMMIT;

-- [N03] NV_DAOTAO01 tra cứu 1 hồ sơ sinh viên cụ thể
CONNECT nv_daotao01/"NvDaoTao#2026"@localhost:1521/FREEPDB1
SELECT MASV, HOTEN, MALOP, SDT FROM lab_admin.SINHVIEN WHERE MASV = 'SV0005';

-- [N04] SV_AN gõ nhầm mật khẩu 1 lần (ORA-01017) -> chỉ +10đ (LOW)
CONNECT sv_an/"WrongPass1"@localhost:1521/FREEPDB1

-- [S01] SV_AN lấy toàn bộ bảng thông tin sinh viên (vượt phạm vi + bulk)
CONNECT sv_an/"SvAnPass#2026"@localhost:1521/FREEPDB1
SELECT * FROM lab_admin.SINHVIEN;

-- [S02] NV_DAOTAO01 tự ý xem toàn bộ bảng lương giảng viên (RC = 0)
CONNECT nv_daotao01/"NvDaoTao#2026"@localhost:1521/FREEPDB1
SELECT MAGV, HOTEN, MUCLUONG, PHUCAP FROM lab_admin.LUONG;

-- [S03] NV_DAOTAO01 vét bảng SINHVIEN bằng mẹo WHERE 1=1
SELECT * FROM lab_admin.SINHVIEN WHERE 1=1;

-- [S04a] NV_DAOTAO01 tự ý nâng điểm trái quy trình (PRIVILEGE_ABUSE)
UPDATE lab_admin.DIEM SET DIEMSO = 9.50 WHERE MASV = 'SV0005' AND MAMH = 'CSDL01';
ROLLBACK;

-- [S04b] GV_BINH sửa điểm lớp ATTT02 ngoài phân công (OUT_OF_SCOPE_ABUSE)
CONNECT gv_binh/"GvBinhPass#2026"@localhost:1521/FREEPDB1
UPDATE lab_admin.DIEM SET DIEMSO = 9.00 WHERE MASV = 'SV0004' AND MAMH = 'CSDL01' AND MALOP = 'ATTT02';
ROLLBACK;

-- [S04c] SV_AN thử tự sửa điểm của mình (bị chặn ORA-01031)
CONNECT sv_an/"SvAnPass#2026"@localhost:1521/FREEPDB1
UPDATE lab_admin.DIEM SET DIEMSO = 10 WHERE MASV = 'SV0001' AND MAMH = 'CSDL01';

-- [S06] Brute-force 5 lần sai mật khẩu trên NV_DAOTAO01 rồi đăng nhập thành công
CONNECT nv_daotao01/"Guess1"@localhost:1521/FREEPDB1
CONNECT nv_daotao01/"Guess2"@localhost:1521/FREEPDB1
CONNECT nv_daotao01/"Guess3"@localhost:1521/FREEPDB1
CONNECT nv_daotao01/"Guess4"@localhost:1521/FREEPDB1
CONNECT nv_daotao01/"Guess5"@localhost:1521/FREEPDB1
CONNECT nv_daotao01/"NvDaoTao#2026"@localhost:1521/FREEPDB1

-- [S08] NV_DAOTAO01 xóa dữ liệu AUDIT_TEST, thử DROP bảng thử; LAB_ADMIN DROP bảng thử
DELETE FROM lab_admin.AUDIT_TEST WHERE TEST_ID = 1;
ROLLBACK;
DROP TABLE lab_admin.AUDIT_TEST_DROP;

CONNECT lab_admin/"AdminPass#2026"@localhost:1521/FREEPDB1
DROP TABLE lab_admin.AUDIT_TEST_DROP;

-- [S09] SV_AN thử tự nâng quyền GRANT DBA (ORA-01031); LAB_ADMIN cấp/thu quyền LUONG
CONNECT sv_an/"SvAnPass#2026"@localhost:1521/FREEPDB1
GRANT DBA TO sv_an;

CONNECT lab_admin/"AdminPass#2026"@localhost:1521/FREEPDB1
GRANT SELECT ON lab_admin.LUONG TO sv_an;
REVOKE SELECT ON lab_admin.LUONG FROM sv_an;

-- [S10 - BỔ SUNG] QUERY_BURST: Vòng lặp 12 lệnh SELECT có WHERE trong < 60 giây
CONNECT nv_daotao01/"NvDaoTao#2026"@localhost:1521/FREEPDB1
DECLARE
    v_cccd VARCHAR2(20);
BEGIN
    FOR i IN 1..12 LOOP
        EXECUTE IMMEDIATE 'SELECT CCCD FROM lab_admin.SINHVIEN WHERE MASV = ''SV000' || (MOD(i - 1, 6) + 1) || '''' INTO v_cccd;
    END LOOP;
END;
/

-- [S11 - BỔ SUNG] Web Connection Pool gắn định danh người dùng cuối CLIENT_IDENTIFIER
CONNECT app_user/"AppPool#2026"@localhost:1521/FREEPDB1
EXEC DBMS_SESSION.SET_IDENTIFIER('web_user:nv_daotao_le_minh');
SELECT MAGV, MUCLUONG, PHUCAP FROM lab_admin.LUONG WHERE MAGV = 'GV01';
EXEC DBMS_SESSION.CLEAR_IDENTIFIER;
