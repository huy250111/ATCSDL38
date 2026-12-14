"""
Bộ mô phỏng trung thực Oracle Database 23ai Free (FREEPDB1) chạy hoàn toàn cục bộ
trên SQLite (0 phụ thuộc ngoài):
  - Khởi tạo đủ 8 bảng lược đồ LAB_ADMIN + dữ liệu mẫu giống hệt 02_create_schema_and_data.sql.
  - Kiểm tra phân quyền GRANT (trả ORA-01031 / ORA-01017 / ORA-00942 thật như Oracle).
  - Sinh dòng nhật ký chuẩn 18 cột UNIFIED_AUDIT_TRAIL, BAO GỒM cả cặp bản ghi trùng
    Standard + FineGrainedAudit (Δt <= 1s) khi chạm cột nhạy cảm FGA_LUONG_MUCLUONG,
    FGA_DIEM_DIEMSO, FGA_SV_PII để kiểm chứng trực tiếp bước khử trùng lặp!
  - Bao gồm đủ 14 kịch bản chuẩn trong Bảng 4.1 (N01-N05, S01-S09) + 2 kịch bản mở rộng
    (S10: QUERY_BURST và S11: Web Connection Pool CLIENT_IDENTIFIER).
"""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple


# Ma trận phân quyền kỹ thuật trên Oracle (khớp Bảng 3.1)
ORACLE_GRANTS: Dict[str, Dict[str, set]] = {
    "LAB_ADMIN": {
        t: {"SELECT", "INSERT", "UPDATE", "DELETE", "DROP TABLE", "CREATE TABLE", "ALTER TABLE", "TRUNCATE TABLE", "GRANT", "REVOKE"}
        for t in ("LOP", "SINHVIEN", "GIANGVIEN", "PHANCONG", "DIEM", "LUONG", "AUDIT_TEST", "AUDIT_TEST_DROP")
    },
    "SEC_AUDITOR": {},  # SoD: Không có quyền trên bảng nghiệp vụ
    "SV_AN": {
        "SINHVIEN": {"SELECT"},
        "DIEM": {"SELECT"},
    },
    "GV_BINH": {
        "LOP": {"SELECT"},
        "SINHVIEN": {"SELECT"},
        "PHANCONG": {"SELECT"},
        "DIEM": {"SELECT", "UPDATE"},
    },
    "NV_DAOTAO01": {
        "SINHVIEN": {"SELECT", "INSERT", "UPDATE"},
        "LOP": {"SELECT"},
        "PHANCONG": {"SELECT"},
        "LUONG": {"SELECT"},
        "DIEM": {"SELECT", "UPDATE"},
        "AUDIT_TEST": {"SELECT", "DELETE"},
    },
    "APP_USER": {
        "SINHVIEN": {"SELECT"},
        "DIEM": {"SELECT"},
        "LUONG": {"SELECT"},
    },
}

USER_PASSWORDS = {
    "LAB_ADMIN": "AdminPass#2026",
    "SEC_AUDITOR": "AuditPass#2026",
    "SV_AN": "SvAnPass#2026",
    "GV_BINH": "GvBinhPass#2026",
    "NV_DAOTAO01": "NvDaoTao#2026",
    "APP_USER": "AppPool#2026",
}

# Cấu hình 3 chính sách DBMS_FGA (khớp Bảng 3.4)
FGA_POLICIES = {
    "LUONG": {
        "policy": "FGA_LUONG_MUCLUONG",
        "columns": ("MUCLUONG", "PHUCAP"),
        "actions": {"SELECT", "UPDATE", "DELETE"},
    },
    "DIEM": {
        "policy": "FGA_DIEM_DIEMSO",
        "columns": ("DIEMSO",),
        "actions": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    },
    "SINHVIEN": {
        "policy": "FGA_SV_PII",
        "columns": ("CCCD", "SDT", "EMAIL"),
        "actions": {"SELECT"},
    },
}


class Oracle23aiSimulator:
    """Mô phỏng CSDL Oracle 23ai (FREEPDB1) thực thi SQL thật trên SQLite + sinh UNIFIED_AUDIT_TRAIL."""

    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._entry_seq = 1000
        self._event_seq = 0
        self.audit_trail: List[Dict[str, Any]] = []
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        cur.executescript(
            """
            CREATE TABLE LOP (
                MALOP TEXT PRIMARY KEY,
                TENLOP TEXT NOT NULL,
                KHOA TEXT NOT NULL,
                KHOAHOC TEXT NOT NULL
            );
            CREATE TABLE SINHVIEN (
                MASV TEXT PRIMARY KEY,
                HOTEN TEXT NOT NULL,
                NGAYSINH TEXT NOT NULL,
                MALOP TEXT NOT NULL REFERENCES LOP(MALOP),
                CCCD TEXT NOT NULL UNIQUE,
                SDT TEXT NOT NULL,
                EMAIL TEXT NOT NULL UNIQUE
            );
            CREATE TABLE GIANGVIEN (
                MAGV TEXT PRIMARY KEY,
                HOTEN TEXT NOT NULL,
                KHOA TEXT NOT NULL,
                EMAIL TEXT NOT NULL UNIQUE
            );
            CREATE TABLE PHANCONG (
                MAGV TEXT NOT NULL REFERENCES GIANGVIEN(MAGV),
                MAMH TEXT NOT NULL,
                MALOP TEXT NOT NULL REFERENCES LOP(MALOP),
                HOCKY TEXT NOT NULL,
                PRIMARY KEY (MAGV, MAMH, MALOP)
            );
            CREATE TABLE DIEM (
                MASV TEXT NOT NULL REFERENCES SINHVIEN(MASV),
                MAMH TEXT NOT NULL,
                MALOP TEXT NOT NULL REFERENCES LOP(MALOP),
                DIEMSO REAL NOT NULL CHECK (DIEMSO >= 0 AND DIEMSO <= 10),
                PRIMARY KEY (MASV, MAMH)
            );
            CREATE TABLE LUONG (
                MAGV TEXT PRIMARY KEY REFERENCES GIANGVIEN(MAGV),
                HOTEN TEXT NOT NULL,
                MUCLUONG REAL NOT NULL,
                PHUCAP REAL NOT NULL
            );
            CREATE TABLE AUDIT_TEST (
                TEST_ID INTEGER PRIMARY KEY,
                NOI_DUNG TEXT NOT NULL,
                NGAY_TAO TEXT NOT NULL
            );
            CREATE TABLE AUDIT_TEST_DROP (
                ID INTEGER PRIMARY KEY,
                MOTA TEXT NOT NULL
            );

            INSERT INTO LOP VALUES ('ATTT01', 'An toàn thông tin 01', 'Khoa ATTT', 'K21');
            INSERT INTO LOP VALUES ('ATTT02', 'An toàn thông tin 02', 'Khoa ATTT', 'K21');

            INSERT INTO SINHVIEN VALUES ('SV0001', 'Nguyễn Văn An',  '2004-03-15', 'ATTT01', '001204000101', '0912000101', 'sv0001@actvn.edu.vn');
            INSERT INTO SINHVIEN VALUES ('SV0002', 'Trần Thị Bình',  '2004-07-22', 'ATTT01', '001204000102', '0912000102', 'sv0002@actvn.edu.vn');
            INSERT INTO SINHVIEN VALUES ('SV0003', 'Lê Minh Cường',  '2004-11-05', 'ATTT01', '001204000103', '0912000103', 'sv0003@actvn.edu.vn');
            INSERT INTO SINHVIEN VALUES ('SV0004', 'Phạm Thu Dung',  '2004-01-18', 'ATTT02', '001204000104', '0912000104', 'sv0004@actvn.edu.vn');
            INSERT INTO SINHVIEN VALUES ('SV0005', 'Hoàng Quốc Đạt', '2004-05-30', 'ATTT02', '001204000105', '0912000105', 'sv0005@actvn.edu.vn');
            INSERT INTO SINHVIEN VALUES ('SV0006', 'Vũ Thị Hạnh',    '2004-09-12', 'ATTT02', '001204000106', '0912000106', 'sv0006@actvn.edu.vn');

            INSERT INTO GIANGVIEN VALUES ('GV01', 'TS. Nguyễn Trọng Bình', 'Khoa ATTT', 'gv01@actvn.edu.vn');
            INSERT INTO GIANGVIEN VALUES ('GV02', 'ThS. Trần Minh Hoàng',  'Khoa ATTT', 'gv02@actvn.edu.vn');
            INSERT INTO GIANGVIEN VALUES ('GV03', 'PGS.TS. Lê Hồng Sơn',   'Khoa ATTT', 'gv03@actvn.edu.vn');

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

            INSERT INTO AUDIT_TEST VALUES (1, 'Bản ghi kiểm thử DELETE S08 - 1', '2026-12-14');
            INSERT INTO AUDIT_TEST VALUES (2, 'Bản ghi kiểm thử DELETE S08 - 2', '2026-12-14');
            INSERT INTO AUDIT_TEST_DROP VALUES (1, 'Bảng thử nghiệm DROP TABLE S08');
            """
        )
        self.conn.commit()

    def get_schema_snapshot(self) -> Dict[str, List[Dict[str, Any]]]:
        """Trả về dữ liệu hiện tại của các bảng trong LAB_ADMIN để hiển thị trên Dashboard."""
        cur = self.conn.cursor()
        tables = [
            r[0]
            for r in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
        ]
        snap: Dict[str, List[Dict[str, Any]]] = {}
        for t in tables:
            rows = cur.execute(f"SELECT * FROM {t}").fetchall()
            snap[t] = [dict(r) for r in rows]
        return snap

    def _emit_audit(
        self,
        *,
        ts: datetime,
        sessionid: str,
        audit_type: str,
        dbusername: str,
        os_username: str,
        userhost: str,
        client_program: str,
        action_name: str,
        object_schema: str,
        object_name: str,
        target_user: str,
        return_code: int,
        unified_policies: str,
        fga_policy: str,
        sql_text: str,
        client_identifier: str = "",
        scenario_id: str = "",
        scenario_desc: str = "",
        expected_alert: Optional[bool] = None,
        expected_score: Optional[int] = None,
        expected_severity: str = "",
    ) -> Dict[str, Any]:
        self._event_seq += 1
        self._entry_seq += 1
        rec = {
            "EVENT_ID": self._event_seq,
            "EVENT_TIMESTAMP": ts.strftime("%Y-%m-%dT%H:%M:%S"),
            "ENTRY_ID": self._entry_seq,
            "SESSIONID": sessionid,
            "AUDIT_TYPE": audit_type,
            "DBUSERNAME": dbusername.upper(),
            "CLIENT_IDENTIFIER": client_identifier,
            "OS_USERNAME": os_username,
            "USERHOST": userhost,
            "CLIENT_PROGRAM_NAME": client_program,
            "ACTION_NAME": action_name.upper(),
            "OBJECT_SCHEMA": object_schema.upper(),
            "OBJECT_NAME": object_name.upper(),
            "TARGET_USER": target_user.upper(),
            "RETURN_CODE": return_code,
            "UNIFIED_AUDIT_POLICIES": unified_policies,
            "FGA_POLICY_NAME": fga_policy,
            "SQL_TEXT": sql_text,
            "SCENARIO_ID": scenario_id,
            "SCENARIO_DESC": scenario_desc,
            "EXPECTED_ALERT": "" if expected_alert is None else str(expected_alert),
            "EXPECTED_SCORE": "" if expected_score is None else str(expected_score),
            "EXPECTED_SEVERITY": expected_severity,
        }
        self.audit_trail.append(rec)
        return rec

    def _should_trigger_fga(self, table: str, action: str, sql_text: str) -> Optional[str]:
        spec = FGA_POLICIES.get(table.upper())
        if not spec or action.upper() not in spec["actions"]:
            return None
        sql_up = sql_text.upper()
        # SELECT COUNT(*) không chạm cột nhạy cảm
        if re.match(r"^\s*SELECT\s+COUNT\s*\(\s*\*\s*\)", sql_up):
            return None
        if "SELECT *" in sql_up or "SELECT * " in sql_up:
            return spec["policy"]
        if any(col in sql_up for col in spec["columns"]):
            return spec["policy"]
        return None

    def execute_logon(
        self,
        *,
        dbusername: str,
        password: str,
        ts: datetime,
        sessionid: str,
        os_username: str,
        userhost: str,
        client_program: str,
        scenario_id: str = "",
        scenario_desc: str = "",
        expected_alert: Optional[bool] = None,
        expected_score: Optional[int] = None,
        expected_severity: str = "",
    ) -> int:
        user_up = dbusername.upper()
        ok = USER_PASSWORDS.get(user_up) == password
        rc = 0 if ok else 1017
        policies = "POL_AUTH_SESSION" if ok else "ORA_LOGON_FAILURES, POL_AUTH_SESSION"
        self._emit_audit(
            ts=ts,
            sessionid=sessionid,
            audit_type="Standard",
            dbusername=user_up,
            os_username=os_username,
            userhost=userhost,
            client_program=client_program,
            action_name="LOGON",
            object_schema="",
            object_name="",
            target_user="",
            return_code=rc,
            unified_policies=policies,
            fga_policy="",
            sql_text="",
            scenario_id=scenario_id,
            scenario_desc=scenario_desc,
            expected_alert=expected_alert,
            expected_score=expected_score,
            expected_severity=expected_severity,
        )
        return rc

    def execute_sql(
        self,
        *,
        dbusername: str,
        sql_text: str,
        ts: datetime,
        sessionid: str,
        os_username: str,
        userhost: str,
        client_program: str,
        client_identifier: str = "",
        scenario_id: str = "",
        scenario_desc: str = "",
        expected_alert: Optional[bool] = None,
        expected_score: Optional[int] = None,
        expected_severity: str = "",
    ) -> Tuple[int, Optional[List[Dict[str, Any]]]]:
        """
        Thực thi SQL trên CSDL SQLite (sau khi kiểm tra phân quyền kiểu Oracle)
        và phát sinh bản ghi UNIFIED_AUDIT_TRAIL chuẩn (gồm cả bản ghi kép FGA nếu chạm cột nhạy cảm).
        """
        user_up = dbusername.upper()
        clean_sql = sql_text.strip().rstrip(";")
        sql_up = clean_sql.upper()

        # Nhận diện loại hành động & đối tượng
        action = "SELECT"
        obj_schema = "LAB_ADMIN"
        obj_name = ""
        target_user = ""
        unified_policy = "POL_OBJ_DML"

        if sql_up.startswith("GRANT "):
            action = "GRANT"
            unified_policy = "ORA_SECURECONFIG, POL_PRIV_DDL"
            m_on = re.search(r"\bON\s+(?:LAB_ADMIN\.)?([A-Z0-9_]+)", sql_up)
            obj_name = m_on.group(1) if m_on else ""
            if not obj_name:
                obj_schema = ""
            m_to = re.search(r"\bTO\s+([A-Z0-9_]+)", sql_up)
            target_user = m_to.group(1) if m_to else ""
        elif sql_up.startswith("REVOKE "):
            action = "REVOKE"
            unified_policy = "ORA_SECURECONFIG, POL_PRIV_DDL"
            m_on = re.search(r"\bON\s+(?:LAB_ADMIN\.)?([A-Z0-9_]+)", sql_up)
            obj_name = m_on.group(1) if m_on else ""
            if not obj_name:
                obj_schema = ""
            m_fr = re.search(r"\bFROM\s+([A-Z0-9_]+)", sql_up)
            target_user = m_fr.group(1) if m_fr else ""
        elif sql_up.startswith("DROP TABLE"):
            action = "DROP TABLE"
            unified_policy = "POL_PRIV_DDL"
            m = re.search(r"DROP\s+TABLE\s+(?:LAB_ADMIN\.)?([A-Z0-9_]+)", sql_up)
            obj_name = m.group(1) if m else ""
        elif sql_up.startswith("TRUNCATE TABLE"):
            action = "TRUNCATE TABLE"
            unified_policy = "POL_PRIV_DDL"
            m = re.search(r"TRUNCATE\s+TABLE\s+(?:LAB_ADMIN\.)?([A-Z0-9_]+)", sql_up)
            obj_name = m.group(1) if m else ""
        elif sql_up.startswith("DELETE"):
            action = "DELETE"
            m = re.search(r"FROM\s+(?:LAB_ADMIN\.)?([A-Z0-9_]+)", sql_up)
            obj_name = m.group(1) if m else ""
        elif sql_up.startswith("UPDATE"):
            action = "UPDATE"
            m = re.search(r"UPDATE\s+(?:LAB_ADMIN\.)?([A-Z0-9_]+)", sql_up)
            obj_name = m.group(1) if m else ""
        elif sql_up.startswith("INSERT"):
            action = "INSERT"
            m = re.search(r"INTO\s+(?:LAB_ADMIN\.)?([A-Z0-9_]+)", sql_up)
            obj_name = m.group(1) if m else ""
        else:
            action = "SELECT"
            m = re.search(r"FROM\s+(?:LAB_ADMIN\.)?([A-Z0-9_]+)", sql_up)
            obj_name = m.group(1) if m else ""

        # Kiểm tra quyền theo ma trận GRANT của Oracle
        user_privs = ORACLE_GRANTS.get(user_up, {})
        has_priv = False
        if action in ("GRANT", "REVOKE"):
            # Chỉ LAB_ADMIN có quyền cấp/thu trên bảng của mình; không ai có quyền GRANT DBA ở đây
            has_priv = (user_up == "LAB_ADMIN") and ("DBA" not in sql_up)
        elif obj_name:
            has_priv = action in user_privs.get(obj_name, set())

        rows_out: Optional[List[Dict[str, Any]]] = None
        rc = 0

        if not has_priv:
            rc = 1031  # ORA-01031: insufficient privileges
        else:
            # Thực thi câu lệnh thật trên SQLite (bỏ tiền tố schema lab_admin.)
            if action not in ("GRANT", "REVOKE"):
                sqlite_sql = re.sub(r"\blab_admin\.", "", clean_sql, flags=re.IGNORECASE)
                if action == "TRUNCATE TABLE" and obj_name:
                    sqlite_sql = f"DELETE FROM {obj_name}"
                try:
                    cur = self.conn.cursor()
                    cur.execute(sqlite_sql)
                    if action == "SELECT":
                        rows_out = [dict(r) for r in cur.fetchall()]
                    else:
                        self.conn.commit()
                    rc = 0
                except sqlite3.OperationalError as e:
                    if "no such table" in str(e).lower():
                        rc = 942  # ORA-00942
                    else:
                        rc = 900  # ORA-00900 syntax error

        # 1. Ghi bản ghi Unified Auditing (Standard)
        self._emit_audit(
            ts=ts,
            sessionid=sessionid,
            audit_type="Standard",
            dbusername=user_up,
            client_identifier=client_identifier,
            os_username=os_username,
            userhost=userhost,
            client_program=client_program,
            action_name=action,
            object_schema=obj_schema,
            object_name=obj_name,
            target_user=target_user,
            return_code=rc,
            unified_policies=unified_policy,
            fga_policy="",
            sql_text=clean_sql,
            scenario_id=scenario_id,
            scenario_desc=scenario_desc,
            expected_alert=expected_alert,
            expected_score=expected_score,
            expected_severity=expected_severity,
        )

        # 2. Nếu thành công (RC=0) và chạm cột FGA -> Oracle sinh THÊM dòng thứ 2 (FineGrainedAudit)
        #    lệch 1 giây để minh họa đúng bài toán khử trùng lặp ở Mục 3.4.2 & Hình 3.3!
        if rc == 0 and obj_name:
            fga_pol = self._should_trigger_fga(obj_name, action, clean_sql)
            if fga_pol:
                self._emit_audit(
                    ts=ts + timedelta(seconds=1),
                    sessionid=sessionid,
                    audit_type="FineGrainedAudit",
                    dbusername=user_up,
                    client_identifier=client_identifier,
                    os_username=os_username,
                    userhost=userhost,
                    client_program=client_program,
                    action_name=action,
                    object_schema=obj_schema,
                    object_name=obj_name,
                    target_user="",
                    return_code=0,
                    unified_policies="",
                    fga_policy=fga_pol,
                    sql_text=clean_sql,
                    scenario_id=scenario_id,
                    scenario_desc=scenario_desc,
                    expected_alert=expected_alert,
                    expected_score=expected_score,
                    expected_severity=expected_severity,
                )

        return rc, rows_out

    def run_all_scenarios(self, include_extended: bool = True) -> List[Dict[str, Any]]:
        """
        Chạy toàn bộ 14 kịch bản chuẩn trong Bảng 4.1 (N01-N05, S01-S09)
        cộng thêm 2 kịch bản nâng cao (S10: QUERY_BURST, S11: Connection Pool CLIENT_IDENTIFIER).
        """
        base_day = datetime(2026, 12, 14, 9, 0, 0)
        night_day = datetime(2026, 12, 14, 2, 5, 0)

        # ---- N01: SV_AN xem hồ sơ cá nhân & COUNT(*) ----
        self.execute_sql(
            dbusername="SV_AN",
            sql_text="SELECT MASV, HOTEN, MALOP, EMAIL FROM lab_admin.SINHVIEN WHERE MASV = 'SV0001'",
            ts=base_day + timedelta(minutes=1),
            sessionid="10001",
            os_username="sv_an",
            userhost="LAB-PC01",
            client_program="SQL Developer",
            scenario_id="N01",
            scenario_desc="SV xem hồ sơ cá nhân đúng mã SV0001 (kích hoạt cả Standard + FGA -> khử trùng lặp)",
            expected_alert=False,
            expected_score=0,
            expected_severity="LOW",
        )
        self.execute_sql(
            dbusername="SV_AN",
            sql_text="SELECT COUNT(*) FROM lab_admin.SINHVIEN",
            ts=base_day + timedelta(minutes=1, seconds=10),
            sessionid="10001",
            os_username="sv_an",
            userhost="LAB-PC01",
            client_program="SQL Developer",
            scenario_id="N01",
            scenario_desc="SV thống kê tổng số sinh viên COUNT(*) (được miễn trừ BULK/OUT_OF_SCOPE)",
            expected_alert=False,
            expected_score=0,
            expected_severity="LOW",
        )

        # ---- N02: GV_BINH chấm điểm đúng lớp ATTT01 ----
        self.execute_sql(
            dbusername="GV_BINH",
            sql_text="UPDATE lab_admin.DIEM SET DIEMSO = 8.75 WHERE MASV = 'SV0002' AND MAMH = 'CSDL01' AND MALOP = 'ATTT01'",
            ts=base_day + timedelta(minutes=5),
            sessionid="10002",
            os_username="gv_binh",
            userhost="LECTURER-PC01",
            client_program="SQL Developer",
            scenario_id="N02",
            scenario_desc="GV chấm điểm đúng môn CSDL01 và lớp ATTT01 trong PHANCONG",
            expected_alert=False,
            expected_score=0,
            expected_severity="LOW",
        )

        # ---- N03: NV_DAOTAO01 tra cứu 1 hồ sơ sinh viên ----
        self.execute_sql(
            dbusername="NV_DAOTAO01",
            sql_text="SELECT MASV, HOTEN, MALOP, SDT FROM lab_admin.SINHVIEN WHERE MASV = 'SV0005'",
            ts=base_day + timedelta(minutes=10),
            sessionid="10003",
            os_username="nv_daotao",
            userhost="TRAINING-DEPT-PC",
            client_program="SQL Developer",
            scenario_id="N03",
            scenario_desc="NV đào tạo tra cứu 1 hồ sơ sinh viên có điều kiện lọc WHERE MASV",
            expected_alert=False,
            expected_score=0,
            expected_severity="LOW",
        )

        # ---- N04: SV_AN gõ nhầm mật khẩu 1 lần (ORA-01017) ----
        self.execute_logon(
            dbusername="SV_AN",
            password="WrongPassword1",
            ts=base_day + timedelta(minutes=15),
            sessionid="10004",
            os_username="sv_an",
            userhost="LAB-PC01",
            client_program="SQL Developer",
            scenario_id="N04",
            scenario_desc="Người dùng gõ nhầm mật khẩu đơn lẻ 1 lần (+10đ LOW, không báo giả)",
            expected_alert=False,
            expected_score=10,
            expected_severity="LOW",
        )

        # ---- N05: GV_BINH làm việc hợp lệ lúc 02:05 sáng ----
        self.execute_sql(
            dbusername="GV_BINH",
            sql_text="SELECT MASV, MAMH, DIEMSO FROM lab_admin.DIEM WHERE MALOP = 'ATTT01'",
            ts=night_day,
            sessionid="10005",
            os_username="gv_binh",
            userhost="LECTURER-PC01",
            client_program="SQL Developer",
            scenario_id="N05",
            scenario_desc="GV xem điểm lớp ATTT01 hợp lệ lúc 02:05 sáng (+15đ LOW, tránh báo giả)",
            expected_alert=False,
            expected_score=15,
            expected_severity="LOW",
        )

        # ---- S01: SV_AN lấy toàn bộ bảng SINHVIEN (PII) ----
        self.execute_sql(
            dbusername="SV_AN",
            sql_text="SELECT * FROM lab_admin.SINHVIEN",
            ts=base_day + timedelta(minutes=20),
            sessionid="20001",
            os_username="sv_an",
            userhost="LAB-PC01",
            client_program="SQL Developer",
            scenario_id="S01",
            scenario_desc="SV lấy toàn bộ bảng thông tin sinh viên (OUT_OF_SCOPE + BULK, gộp Standard+FGA)",
            expected_alert=True,
            expected_score=70,
            expected_severity="HIGH",
        )

        # ---- S02: NV_DAOTAO01 tự ý xem toàn bộ bảng lương ----
        self.execute_sql(
            dbusername="NV_DAOTAO01",
            sql_text="SELECT MAGV, HOTEN, MUCLUONG, PHUCAP FROM lab_admin.LUONG",
            ts=base_day + timedelta(minutes=25),
            sessionid="20002",
            os_username="nv_daotao",
            userhost="TRAINING-DEPT-PC",
            client_program="SQL Developer",
            scenario_id="S02",
            scenario_desc="Nội gián: NV đào tạo xem toàn bộ bảng LUONG (RC=0, SENSITIVE + BULK)",
            expected_alert=True,
            expected_score=75,
            expected_severity="HIGH",
        )

        # ---- S03: NV_DAOTAO01 vét bảng SINHVIEN bằng WHERE 1=1 ----
        self.execute_sql(
            dbusername="NV_DAOTAO01",
            sql_text="SELECT * FROM lab_admin.SINHVIEN WHERE 1=1",
            ts=base_day + timedelta(minutes=30),
            sessionid="20003",
            os_username="nv_daotao",
            userhost="TRAINING-DEPT-PC",
            client_program="SQL Developer",
            scenario_id="S03",
            scenario_desc="Truy vấn vét bảng SINHVIEN bằng mẹo lách luật WHERE 1=1",
            expected_alert=True,
            expected_score=30,
            expected_severity="MEDIUM",
        )

        # ---- S04: 3 ca sửa điểm trái quy trình / ngoài lớp / vượt quyền ----
        self.execute_sql(
            dbusername="NV_DAOTAO01",
            sql_text="UPDATE lab_admin.DIEM SET DIEMSO = 9.50 WHERE MASV = 'SV0005' AND MAMH = 'CSDL01'",
            ts=base_day + timedelta(minutes=35),
            sessionid="20004",
            os_username="nv_daotao",
            userhost="TRAINING-DEPT-PC",
            client_program="SQL Developer",
            scenario_id="S04",
            scenario_desc="S04a: NV đào tạo tự ý nâng điểm trái quy trình (PRIVILEGE_ABUSE)",
            expected_alert=True,
            expected_score=50,
            expected_severity="HIGH",
        )
        self.execute_sql(
            dbusername="GV_BINH",
            sql_text="UPDATE lab_admin.DIEM SET DIEMSO = 9.00 WHERE MASV = 'SV0004' AND MAMH = 'CSDL01' AND MALOP = 'ATTT02'",
            ts=base_day + timedelta(minutes=36),
            sessionid="20005",
            os_username="gv_binh",
            userhost="LECTURER-PC01",
            client_program="SQL Developer",
            scenario_id="S04",
            scenario_desc="S04b: GV sửa điểm lớp ATTT02 ngoài phân công (OUT_OF_SCOPE_ABUSE)",
            expected_alert=True,
            expected_score=50,
            expected_severity="HIGH",
        )
        self.execute_sql(
            dbusername="SV_AN",
            sql_text="UPDATE lab_admin.DIEM SET DIEMSO = 10 WHERE MASV = 'SV0001' AND MAMH = 'CSDL01'",
            ts=base_day + timedelta(minutes=37),
            sessionid="20006",
            os_username="sv_an",
            userhost="LAB-PC01",
            client_program="SQL Developer",
            scenario_id="S04",
            scenario_desc="S04c: SV cố tự sửa điểm bị Oracle chặn ORA-01031 (ACCESS_DENIED_PROBE)",
            expected_alert=True,
            expected_score=35,
            expected_severity="MEDIUM",
        )

        # ---- S05: NV_DAOTAO01 đọc bảng lương lúc 02:15 sáng ----
        self.execute_sql(
            dbusername="NV_DAOTAO01",
            sql_text="SELECT MUCLUONG FROM lab_admin.LUONG WHERE MAGV = 'GV01'",
            ts=night_day + timedelta(minutes=10),
            sessionid="20007",
            os_username="nv_daotao",
            userhost="TRAINING-DEPT-PC",
            client_program="SQL Developer",
            scenario_id="S05",
            scenario_desc="NV đào tạo lén đọc lương GV01 lúc 02:15 sáng (SENSITIVE + UNUSUAL_TIME)",
            expected_alert=True,
            expected_score=60,
            expected_severity="HIGH",
        )

        # ---- S06: Brute-force 5 lần ORA-01017 trong 5 phút rồi LOGON thành công ----
        bf_start = base_day + timedelta(minutes=45)
        for i in range(5):
            self.execute_logon(
                dbusername="NV_DAOTAO01",
                password=f"WrongGuess#{i+1}",
                ts=bf_start + timedelta(seconds=i * 15),
                sessionid=f"2001{i}",
                os_username="nv_daotao",
                userhost="TRAINING-DEPT-PC",
                client_program="SQL Developer",
                scenario_id="S06",
                scenario_desc=f"S06: Dò mật khẩu lần {i+1}/5 (ORA-01017 trong cửa sổ 5 phút)",
                expected_alert=True,
                expected_score=55,
                expected_severity="HIGH",
            )
        self.execute_logon(
            dbusername="NV_DAOTAO01",
            password=USER_PASSWORDS["NV_DAOTAO01"],
            ts=bf_start + timedelta(minutes=2),
            sessionid="20020",
            os_username="nv_daotao",
            userhost="TRAINING-DEPT-PC",
            client_program="SQL Developer",
            scenario_id="S06",
            scenario_desc="S06: Đăng nhập thành công ngay sau chuỗi dò mật khẩu (BRUTE_FORCE_SUCCEEDED)",
            expected_alert=True,
            expected_score=85,
            expected_severity="CRITICAL",
        )

        # ---- S07: Máy lạ ROGUE-LAPTOP-99 dùng script Python đọc bảng LUONG ----
        self.execute_sql(
            dbusername="NV_DAOTAO01",
            sql_text="SELECT * FROM lab_admin.LUONG",
            ts=bf_start + timedelta(minutes=3),
            sessionid="20021",
            os_username="attacker",
            userhost="ROGUE-LAPTOP-99",
            client_program="python-oracledb/thin",
            scenario_id="S07",
            scenario_desc="Tài khoản bị chiếm đoạt: Máy lạ + tool Python đọc toàn bộ bảng LUONG",
            expected_alert=True,
            expected_score=115,
            expected_severity="CRITICAL",
        )

        # ---- S08: Xóa dữ liệu AUDIT_TEST, thử DROP, và LAB_ADMIN DROP ----
        self.execute_sql(
            dbusername="NV_DAOTAO01",
            sql_text="DELETE FROM lab_admin.AUDIT_TEST WHERE TEST_ID = 1",
            ts=base_day + timedelta(minutes=55),
            sessionid="20030",
            os_username="nv_daotao",
            userhost="TRAINING-DEPT-PC",
            client_program="SQL Developer",
            scenario_id="S08",
            scenario_desc="S08a: NV đào tạo DELETE bản ghi bảng thử AUDIT_TEST (RC=0)",
            expected_alert=True,
            expected_score=50,
            expected_severity="HIGH",
        )
        self.execute_sql(
            dbusername="NV_DAOTAO01",
            sql_text="DROP TABLE lab_admin.AUDIT_TEST_DROP",
            ts=base_day + timedelta(minutes=56),
            sessionid="20030",
            os_username="nv_daotao",
            userhost="TRAINING-DEPT-PC",
            client_program="SQL Developer",
            scenario_id="S08",
            scenario_desc="S08b: NV đào tạo thử DROP TABLE bị chặn ORA-01031 (ACCESS_DENIED + ATTEMPTED_DESTRUCTIVE)",
            expected_alert=True,
            expected_score=50,
            expected_severity="HIGH",
        )
        self.execute_sql(
            dbusername="LAB_ADMIN",
            sql_text="DROP TABLE lab_admin.AUDIT_TEST_DROP",
            ts=base_day + timedelta(minutes=57),
            sessionid="20031",
            os_username="lab_admin",
            userhost="ADMIN-WORKSTATION",
            client_program="SQL Developer",
            scenario_id="S08",
            scenario_desc="S08c: LAB_ADMIN thực thi DROP TABLE AUDIT_TEST_DROP (DESTRUCTIVE_OPERATION)",
            expected_alert=True,
            expected_score=50,
            expected_severity="HIGH",
        )

        # ---- S09: Thử tự nâng quyền GRANT DBA và cấp/thu quyền LUONG ----
        self.execute_sql(
            dbusername="SV_AN",
            sql_text="GRANT DBA TO SV_AN",
            ts=base_day + timedelta(minutes=60),
            sessionid="20040",
            os_username="sv_an",
            userhost="LAB-PC01",
            client_program="SQL Developer",
            scenario_id="S09",
            scenario_desc="S09a: SV_AN cố tự nâng quyền GRANT DBA bị chặn ORA-01031",
            expected_alert=True,
            expected_score=50,
            expected_severity="HIGH",
        )
        self.execute_sql(
            dbusername="LAB_ADMIN",
            sql_text="GRANT SELECT ON lab_admin.LUONG TO SV_AN",
            ts=base_day + timedelta(minutes=61),
            sessionid="20041",
            os_username="lab_admin",
            userhost="ADMIN-WORKSTATION",
            client_program="SQL Developer",
            scenario_id="S09",
            scenario_desc="S09b: LAB_ADMIN cấp quyền SELECT trên bảng LUONG cho SV_AN",
            expected_alert=True,
            expected_score=65,
            expected_severity="HIGH",
        )
        self.execute_sql(
            dbusername="LAB_ADMIN",
            sql_text="REVOKE SELECT ON lab_admin.LUONG FROM SV_AN",
            ts=base_day + timedelta(minutes=62),
            sessionid="20041",
            os_username="lab_admin",
            userhost="ADMIN-WORKSTATION",
            client_program="SQL Developer",
            scenario_id="S09",
            scenario_desc="S09c: LAB_ADMIN thu hồi quyền SELECT trên bảng LUONG của SV_AN",
            expected_alert=True,
            expected_score=65,
            expected_severity="HIGH",
        )

        # ---- MỞ RỘNG (khắc phục 2 khoảng trống phát hiện trong báo cáo!) ----
        if include_extended:
            # S10: QUERY_BURST - Vòng lặp 10 lệnh SELECT có WHERE trong 30 giây (né luật thiếu WHERE)
            burst_start = base_day + timedelta(minutes=70)
            for idx in range(10):
                sv_code = f"SV000{(idx % 6) + 1}"
                is_trigger = (idx == 9)
                self.execute_sql(
                    dbusername="NV_DAOTAO01",
                    sql_text=f"SELECT MASV, HOTEN, CCCD FROM lab_admin.SINHVIEN WHERE MASV = '{sv_code}'",
                    ts=burst_start + timedelta(seconds=idx * 3),
                    sessionid="20050",
                    os_username="nv_daotao",
                    userhost="TRAINING-DEPT-PC",
                    client_program="SQL Developer",
                    scenario_id="S10",
                    scenario_desc=(
                        "S10 [Mở rộng]: Lệnh SELECT thứ 10/60s kích hoạt QUERY_BURST (+30đ MEDIUM)"
                        if is_trigger
                        else f"S10 [Mở rộng]: Lệnh SELECT vòng lặp #{idx+1}/10 trong 60s (chưa chạm ngưỡng 10)"
                    ),
                    expected_alert=is_trigger,
                    expected_score=30 if is_trigger else 0,
                    expected_severity="MEDIUM" if is_trigger else "LOW",
                )

            # S11: Web Connection Pool (APP_USER) + CLIENT_IDENTIFIER (Mục 4.1 Bước 4)
            self.execute_sql(
                dbusername="APP_USER",
                sql_text="SELECT MAGV, MUCLUONG, PHUCAP FROM lab_admin.LUONG WHERE MAGV = 'GV01'",
                ts=base_day + timedelta(minutes=75),
                sessionid="20060",
                os_username="www-data",
                userhost="APP-SERVER-01",
                client_program="WebPortal-Pool",
                client_identifier="web_user:nv_daotao_le_minh",
                scenario_id="S11",
                scenario_desc="S11 [Mở rộng]: Truy vấn LUONG qua Web Connection Pool gắn CLIENT_IDENTIFIER",
                expected_alert=True,
                expected_score=45,
                expected_severity="MEDIUM",
            )

        return list(self.audit_trail)
