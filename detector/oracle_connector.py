"""
Trình kết nối lấy vết kiểm toán từ:
  1. Oracle Database 23ai Free (FREEPDB1) trực tiếp qua python-oracledb (gọi FLUSH_UNIFIED_AUDIT_TRAIL).
  2. Tệp CSV xuất từ Oracle SQL Developer / SQLcl.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, List


ORACLE_EXPORT_SQL = """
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
WHERE EVENT_TIMESTAMP >= SYSTIMESTAMP - NUMTODSINTERVAL(:minutes, 'MINUTE')
  AND (
      OBJECT_SCHEMA = 'LAB_ADMIN'
      OR ACTION_NAME IN (
          'LOGON', 'LOGOFF',
          'GRANT', 'REVOKE',
          'CREATE USER', 'ALTER USER', 'DROP USER',
          'CREATE TABLE', 'ALTER TABLE', 'DROP TABLE', 'TRUNCATE TABLE'
      )
  )
ORDER BY EVENT_TIMESTAMP ASC, ENTRY_ID ASC
""".strip()


def load_audit_csv(csv_path: str | Path) -> List[Dict[str, Any]]:
    path = Path(csv_path)
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        return [dict(row) for row in reader]


def load_audit_csv_text(csv_text: str) -> List[Dict[str, Any]]:
    lines = csv_text.splitlines()
    reader = csv.DictReader(lines)
    return [dict(row) for row in reader]


def fetch_from_oracle(
    dsn: str,
    user: str = "SEC_AUDITOR",
    password: str = "AuditPass#2026",
    lookback_minutes: int = 120,
    flush_before_read: bool = True,
) -> List[Dict[str, Any]]:
    """
    Kết nối trực tiếp Oracle 23ai bằng tài khoản SEC_AUDITOR (thin mode),
    xả bộ nhớ đệm Queued-Write bằng DBMS_AUDIT_MGMT.FLUSH_UNIFIED_AUDIT_TRAIL,
    rồi trích xuất 18 cột từ UNIFIED_AUDIT_TRAIL.
    """
    try:
        import oracledb  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Chưa cài đặt thư viện 'oracledb'. Hãy chạy: pip install oracledb\n"
            "Hoặc dùng chế độ mô phỏng tích hợp / nhập tệp CSV mà không cần Oracle!"
        ) from exc

    rows: List[Dict[str, Any]] = []
    with oracledb.connect(user=user, password=password, dsn=dsn) as conn:
        with conn.cursor() as cur:
            if flush_before_read:
                cur.execute("BEGIN SYS.DBMS_AUDIT_MGMT.FLUSH_UNIFIED_AUDIT_TRAIL; END;")
            cur.execute(ORACLE_EXPORT_SQL, {"minutes": lookback_minutes})
            columns = [col[0] for col in cur.description]
            for tup in cur.fetchall():
                rows.append(dict(zip(columns, tup)))
    return rows


def save_audit_csv(rows: List[Dict[str, Any]], output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return path
    fieldnames = list(rows[0].keys())
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path
