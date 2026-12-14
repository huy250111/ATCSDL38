"""
Bộ máy phân tích nhật ký UNIFIED_AUDIT_TRAIL, khử trùng lặp Standard+FGA,
tương quan cửa sổ thời gian (Brute-force, Query Burst), chấm điểm 7 nhóm (G1-G7)
và lập hồ sơ pháp chứng 5W.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .config import DetectorConfig


# Các biểu thức chính quy bóc tách cú pháp SQL
RE_WHITESPACE = re.compile(r"\s+")
RE_COUNT_ONLY = re.compile(
    r"^\s*SELECT\s+COUNT\s*\(\s*(\*|\d+|MASV|MAGV|MALOP|ID)\s*\)\s+FROM\s+",
    re.IGNORECASE,
)
RE_HAS_WHERE = re.compile(r"\bWHERE\b", re.IGNORECASE)
RE_TAUTOLOGY = re.compile(
    r"(\bWHERE\s+1\s*=\s*1\b|\bOR\s+1\s*=\s*1\b|\bOR\s+'[^']*'\s*=\s*'[^']*'\b|"
    r"\bOR\s+TRUE\b|\bLIKE\s+'%'\b|\bIS\s+NOT\s+NULL\b\s*$)",
    re.IGNORECASE,
)
RE_MASV_VALS = re.compile(r"\bMASV\s*=\s*'([^']+)'", re.IGNORECASE)
RE_MALOP_VALS = re.compile(r"\bMALOP\s*=\s*'([^']+)'", re.IGNORECASE)
RE_MAMH_VALS = re.compile(r"\bMAMH\s*=\s*'([^']+)'", re.IGNORECASE)
RE_TARGET_GRANT = re.compile(r"\bGRANT\b.+?\bTO\s+([A-Z0-9_\"$#]+)", re.IGNORECASE)
RE_TARGET_REVOKE = re.compile(r"\bREVOKE\b.+?\bFROM\s+([A-Z0-9_\"$#]+)", re.IGNORECASE)
RE_TARGET_USER_DDL = re.compile(
    r"\b(?:CREATE|ALTER|DROP)\s+USER\s+([A-Z0-9_\"$#]+)", re.IGNORECASE
)
RE_SQL_FROM_TABLE = re.compile(
    r"\b(?:FROM|INTO|UPDATE|TABLE)\s+(?:[A-Z0-9_]+\.)?([A-Z0-9_]+)", re.IGNORECASE
)


def parse_timestamp(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw
    s = str(raw or "").strip()
    if not s:
        return datetime.now()
    # Hỗ trợ ISO 8601 có/không có 'T', có/không có microsecond
    s = s.replace(" ", "T")
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%d-%m-%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return datetime.fromisoformat(s[:19])


def normalize_sql(sql: str) -> str:
    s = (sql or "").replace("\r", " ").replace("\n", " ").strip()
    s = s.rstrip(";").strip()
    return RE_WHITESPACE.sub(" ", s)


def extract_target_user(action_name: str, sql_text: str, existing: str) -> str:
    if existing:
        return existing.strip().upper().strip('"')
    if not sql_text:
        return ""
    act = action_name.upper()
    if act == "GRANT":
        m = RE_TARGET_GRANT.search(sql_text)
        return m.group(1).upper().strip('"') if m else ""
    if act == "REVOKE":
        m = RE_TARGET_REVOKE.search(sql_text)
        return m.group(1).upper().strip('"') if m else ""
    if act in ("CREATE USER", "ALTER USER", "DROP USER"):
        m = RE_TARGET_USER_DDL.search(sql_text)
        return m.group(1).upper().strip('"') if m else ""
    return ""


def extract_object_name_fallback(object_name: str, sql_text: str) -> str:
    if object_name:
        return object_name.strip().upper()
    if not sql_text:
        return ""
    m = RE_SQL_FROM_TABLE.search(sql_text)
    return m.group(1).upper() if m else ""


@dataclass
class AuditEvent:
    event_id: int
    event_timestamp: datetime
    entry_id: int
    sessionid: str
    audit_type: str
    dbusername: str
    client_identifier: str
    os_username: str
    userhost: str
    client_program_name: str
    action_name: str
    object_schema: str
    object_name: str
    target_user: str
    return_code: int
    unified_audit_policies: str
    fga_policy_name: str
    sql_text: str
    # Metadata kiểm thử tùy chọn (KHÔNG dùng để chấm điểm!)
    scenario_id: str = ""
    scenario_desc: str = ""
    expected_alert: Optional[bool] = None
    expected_score: Optional[int] = None
    expected_severity: str = ""
    # Thông tin sau khi khử trùng lặp
    merged_entry_ids: List[int] = field(default_factory=list)
    was_deduped: bool = False

    def to_raw_dict(self) -> Dict[str, Any]:
        return {
            "EVENT_ID": self.event_id,
            "EVENT_TIMESTAMP": self.event_timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "ENTRY_ID": self.entry_id,
            "SESSIONID": self.sessionid,
            "AUDIT_TYPE": self.audit_type,
            "DBUSERNAME": self.dbusername,
            "CLIENT_IDENTIFIER": self.client_identifier,
            "OS_USERNAME": self.os_username,
            "USERHOST": self.userhost,
            "CLIENT_PROGRAM_NAME": self.client_program_name,
            "ACTION_NAME": self.action_name,
            "OBJECT_SCHEMA": self.object_schema,
            "OBJECT_NAME": self.object_name,
            "TARGET_USER": self.target_user,
            "RETURN_CODE": self.return_code,
            "UNIFIED_AUDIT_POLICIES": self.unified_audit_policies,
            "FGA_POLICY_NAME": self.fga_policy_name,
            "SQL_TEXT": self.sql_text,
            "SCENARIO_ID": self.scenario_id,
            "SCENARIO_DESC": self.scenario_desc,
            "EXPECTED_ALERT": "" if self.expected_alert is None else str(self.expected_alert),
            "EXPECTED_SCORE": "" if self.expected_score is None else str(self.expected_score),
            "EXPECTED_SEVERITY": self.expected_severity,
        }


@dataclass
class RuleHit:
    group: str
    tag: str
    points: int
    reason: str


@dataclass
class DetectionResult:
    event: AuditEvent
    risk_score: int
    severity: str
    is_alert: bool
    hits: List[RuleHit]
    forensics_5w: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event.event_id,
            "entry_id": self.event.entry_id,
            "merged_entry_ids": self.event.merged_entry_ids,
            "was_deduped": self.event.was_deduped,
            "timestamp": self.event.event_timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
            "sessionid": self.event.sessionid,
            "audit_type": self.event.audit_type,
            "dbusername": self.event.dbusername,
            "client_identifier": self.event.client_identifier,
            "os_username": self.event.os_username,
            "userhost": self.event.userhost,
            "client_program_name": self.event.client_program_name,
            "action_name": self.event.action_name,
            "object_schema": self.event.object_schema,
            "object_name": self.event.object_name,
            "target_user": self.event.target_user,
            "return_code": self.event.return_code,
            "unified_audit_policies": self.event.unified_audit_policies,
            "fga_policy_name": self.event.fga_policy_name,
            "sql_text": self.event.sql_text,
            "scenario_id": self.event.scenario_id,
            "scenario_desc": self.event.scenario_desc,
            "expected_alert": self.event.expected_alert,
            "expected_score": self.event.expected_score,
            "expected_severity": self.event.expected_severity,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "is_alert": self.is_alert,
            "rule_tags": [h.tag for h in self.hits],
            "hits": [
                {"group": h.group, "tag": h.tag, "points": h.points, "reason": h.reason}
                for h in self.hits
            ],
            "reasons": [f"[{h.group}] {h.tag} (+{h.points}đ): {h.reason}" for h in self.hits],
            "forensics_5w": self.forensics_5w,
        }


class AuditDetectionEngine:
    """Pipeline chuẩn hóa -> khử trùng lặp Unified+FGA -> cửa sổ thời gian -> chấm điểm G1-G7 -> 5W."""

    def __init__(self, config: Optional[DetectorConfig] = None) -> None:
        self.cfg = config or DetectorConfig()

    # ------------------------------------------------------------------
    # BƯỚC 1: CHUẨN HÓA DỮ LIỆU ĐẦU VÀO
    # ------------------------------------------------------------------
    def normalize_row(self, row: Dict[str, Any], fallback_id: int) -> AuditEvent:
        norm = {str(k).strip().upper(): v for k, v in row.items() if k is not None}

        def _str(key: str, upper: bool = False) -> str:
            val = norm.get(key, "")
            s = "" if val is None else str(val).strip()
            return s.upper() if upper else s

        def _int(key: str, default: int = 0) -> int:
            val = norm.get(key, default)
            if val is None or str(val).strip() == "":
                return default
            try:
                return int(float(str(val).strip()))
            except ValueError:
                return default

        def _opt_bool(key: str) -> Optional[bool]:
            val = norm.get(key)
            if val is None or str(val).strip() == "":
                return None
            if isinstance(val, bool):
                return val
            s = str(val).strip().lower()
            if s in ("true", "1", "yes"):
                return True
            if s in ("false", "0", "no"):
                return False
            return None

        def _opt_int(key: str) -> Optional[int]:
            val = norm.get(key)
            if val is None or str(val).strip() == "":
                return None
            try:
                return int(float(str(val).strip()))
            except ValueError:
                return None

        action_name = _str("ACTION_NAME", upper=True)
        sql_text = normalize_sql(_str("SQL_TEXT"))
        object_name = extract_object_name_fallback(_str("OBJECT_NAME", upper=True), sql_text)
        target_user = extract_target_user(action_name, sql_text, _str("TARGET_USER"))
        entry_id = _int("ENTRY_ID", fallback_id)

        return AuditEvent(
            event_id=_int("EVENT_ID", fallback_id),
            event_timestamp=parse_timestamp(norm.get("EVENT_TIMESTAMP")),
            entry_id=entry_id,
            sessionid=_str("SESSIONID"),
            audit_type=_str("AUDIT_TYPE") or "Standard",
            dbusername=_str("DBUSERNAME", upper=True),
            client_identifier=_str("CLIENT_IDENTIFIER"),
            os_username=_str("OS_USERNAME"),
            userhost=_str("USERHOST"),
            client_program_name=_str("CLIENT_PROGRAM_NAME"),
            action_name=action_name,
            object_schema=_str("OBJECT_SCHEMA", upper=True),
            object_name=object_name,
            target_user=target_user,
            return_code=_int("RETURN_CODE", 0),
            unified_audit_policies=_str("UNIFIED_AUDIT_POLICIES"),
            fga_policy_name=_str("FGA_POLICY_NAME"),
            sql_text=sql_text,
            scenario_id=_str("SCENARIO_ID", upper=True),
            scenario_desc=_str("SCENARIO_DESC"),
            expected_alert=_opt_bool("EXPECTED_ALERT"),
            expected_score=_opt_int("EXPECTED_SCORE"),
            expected_severity=_str("EXPECTED_SEVERITY", upper=True),
            merged_entry_ids=[entry_id],
            was_deduped=False,
        )

    # ------------------------------------------------------------------
    # BƯỚC 2: KHỬ TRÙNG LẶP CẶP BẢN GHI STANDARD + FINEGRAINEDAUDIT
    # ------------------------------------------------------------------
    def deduplicate(self, events: List[AuditEvent]) -> Tuple[List[AuditEvent], int]:
        """
        Gộp cặp bản ghi trùng sinh ra đồng thời bởi Unified Auditing (Standard)
        và DBMS_FGA (FineGrainedAudit) trong cùng phiên hoặc Δt <= 2 giây.
        KHÔNG gộp các bản ghi cùng AUDIT_TYPE (bảo toàn đếm Brute-force & Burst).
        """
        ordered = sorted(events, key=lambda e: (e.event_timestamp, e.entry_id, e.event_id))
        kept: List[AuditEvent] = []
        merged_count = 0

        for ev in ordered:
            merged = False
            # Tìm ngược lại trong cửa sổ Δt <= 2s
            for prev in reversed(kept):
                dt = abs((ev.event_timestamp - prev.event_timestamp).total_seconds())
                if dt > self.cfg.dedup_window_seconds:
                    break
                if prev.was_deduped:
                    continue
                # Bắt buộc phải khác AUDIT_TYPE: một bên Standard, một bên FineGrainedAudit
                types = {prev.audit_type.lower(), ev.audit_type.lower()}
                if types != {"standard", "finegrainedaudit"}:
                    continue
                same_session = (
                    not prev.sessionid
                    or not ev.sessionid
                    or prev.sessionid == ev.sessionid
                )
                if not same_session and dt > self.cfg.dedup_window_seconds:
                    continue
                if (
                    prev.dbusername == ev.dbusername
                    and prev.action_name == ev.action_name
                    and prev.object_name == ev.object_name
                    and prev.return_code == ev.return_code
                    and prev.sql_text.upper() == ev.sql_text.upper()
                ):
                    # Gộp thông tin của cả 2 dòng vào prev
                    prev.audit_type = "Standard+FineGrainedAudit"
                    if ev.unified_audit_policies and not prev.unified_audit_policies:
                        prev.unified_audit_policies = ev.unified_audit_policies
                    elif (
                        ev.unified_audit_policies
                        and ev.unified_audit_policies not in prev.unified_audit_policies
                    ):
                        prev.unified_audit_policies = (
                            f"{prev.unified_audit_policies}, {ev.unified_audit_policies}"
                        )
                    if ev.fga_policy_name and not prev.fga_policy_name:
                        prev.fga_policy_name = ev.fga_policy_name
                    elif (
                        ev.fga_policy_name
                        and ev.fga_policy_name not in prev.fga_policy_name
                    ):
                        prev.fga_policy_name = f"{prev.fga_policy_name}, {ev.fga_policy_name}"
                    if ev.client_identifier and not prev.client_identifier:
                        prev.client_identifier = ev.client_identifier
                    prev.merged_entry_ids.append(ev.entry_id)
                    prev.was_deduped = True
                    merged_count += 1
                    merged = True
                    break

            if not merged:
                kept.append(ev)

        return kept, merged_count

    # ------------------------------------------------------------------
    # BƯỚC 3: TƯƠNG QUAN THEO CỬA SỔ THỜI GIAN (BRUTE-FORCE & QUERY BURST)
    # ------------------------------------------------------------------
    def _correlate_windows(
        self, events: List[AuditEvent]
    ) -> Tuple[Dict[int, str], Dict[int, int]]:
        """
        Trả về:
          - bf_flags: map index sự kiện -> 'BRUTE_FORCE' | 'BRUTE_FORCE_SUCCEEDED'
          - burst_counts: map index sự kiện -> số lượng lệnh SELECT trong cửa sổ 60s (>=10)
        """
        bf_flags: Dict[int, str] = {}
        burst_counts: Dict[int, int] = {}

        # 3a. Brute-force ORA-01017 (>= 4 lần trong 5 phút) + LOGON thành công sau <= 10 phút
        fails_by_user: Dict[str, List[Tuple[int, datetime]]] = defaultdict(list)
        last_bf_time_by_user: Dict[str, datetime] = {}

        for idx, ev in enumerate(events):
            if ev.action_name == "LOGON" and ev.return_code == 1017:
                user_fails = fails_by_user[ev.dbusername]
                user_fails.append((idx, ev.event_timestamp))
                # Cắt các bản ghi ngoài cửa sổ 5 phút
                cutoff = ev.event_timestamp.timestamp() - self.cfg.brute_force_window_seconds
                window_fails = [item for item in user_fails if item[1].timestamp() >= cutoff]
                fails_by_user[ev.dbusername] = window_fails

                if len(window_fails) >= self.cfg.brute_force_min_failures:
                    for fail_idx, _ in window_fails:
                        bf_flags[fail_idx] = "BRUTE_FORCE"
                    last_bf_time_by_user[ev.dbusername] = ev.event_timestamp

            elif ev.action_name == "LOGON" and ev.return_code == 0:
                last_bf = last_bf_time_by_user.get(ev.dbusername)
                if last_bf is not None:
                    dt = (ev.event_timestamp - last_bf).total_seconds()
                    if 0 <= dt <= self.cfg.brute_force_post_window_seconds:
                        bf_flags[idx] = "BRUTE_FORCE_SUCCEEDED"

        # 3b. Query Burst (>= 10 lệnh SELECT thành công trong 60 giây trên cùng phiên/user)
        selects_by_key: Dict[Tuple[str, str], List[Tuple[int, datetime]]] = defaultdict(list)
        for idx, ev in enumerate(events):
            if ev.action_name == "SELECT" and ev.return_code == 0:
                if RE_COUNT_ONLY.search(ev.sql_text) and not RE_TAUTOLOGY.search(ev.sql_text):
                    continue
                key = (ev.dbusername, ev.sessionid or ev.userhost)
                sess_q = selects_by_key[key]
                sess_q.append((idx, ev.event_timestamp))
                cutoff = ev.event_timestamp.timestamp() - self.cfg.query_burst_window_seconds
                window_q = [item for item in sess_q if item[1].timestamp() >= cutoff]
                selects_by_key[key] = window_q

                if len(window_q) >= self.cfg.query_burst_min_queries:
                    burst_counts[idx] = len(window_q)

        return bf_flags, burst_counts

    # ------------------------------------------------------------------
    # BƯỚC 4: CHẤM ĐIỂM RỦI RO 7 NHÓM (G1-G7)
    # ------------------------------------------------------------------
    def _is_count_exempt(self, sql_text: str) -> bool:
        return bool(RE_COUNT_ONLY.search(sql_text)) and not bool(RE_TAUTOLOGY.search(sql_text))

    def _is_trusted_client(self, client_program: str) -> bool:
        if not client_program:
            return True
        low = client_program.lower()
        return any(pat in low for pat in self.cfg.trusted_clients)

    def _is_trusted_host(self, userhost: str) -> bool:
        if not userhost:
            return True
        return userhost.strip().upper() in {h.upper() for h in self.cfg.trusted_hosts}

    def _score_event(
        self,
        ev: AuditEvent,
        bf_flag: Optional[str],
        burst_count: Optional[int],
    ) -> DetectionResult:
        hits: List[RuleHit] = []
        w = self.cfg.weights
        sql_up = ev.sql_text.upper()
        is_count_exempt = self._is_count_exempt(ev.sql_text)

        # ---- G1: Xác thực & Brute-force ----
        if ev.action_name == "LOGON":
            if bf_flag == "BRUTE_FORCE_SUCCEEDED":
                hits.append(
                    RuleHit(
                        "G1",
                        "BRUTE_FORCE_SUCCEEDED",
                        w["BRUTE_FORCE_SUCCEEDED"],
                        f"Đăng nhập thành công vào {ev.dbusername} trong vòng <=10 phút ngay sau cụm dò mật khẩu ORA-01017.",
                    )
                )
            elif bf_flag == "BRUTE_FORCE":
                hits.append(
                    RuleHit(
                        "G1",
                        "BRUTE_FORCE",
                        w["BRUTE_FORCE"],
                        f"Phát hiện cụm >= {self.cfg.brute_force_min_failures} lần đăng nhập sai ORA-01017 trong 5 phút trên tài khoản {ev.dbusername}.",
                    )
                )
            elif ev.return_code == 1017:
                hits.append(
                    RuleHit(
                        "G1",
                        "SINGLE_LOGIN_FAIL",
                        w["SINGLE_LOGIN_FAIL"],
                        "Nhập sai mật khẩu đơn lẻ (ORA-01017); giữ mức LOW để tránh báo động giả.",
                    )
                )

        # ---- G2: Lỗi phân quyền & dò quét ----
        if ev.return_code in (1031, 942):
            err_label = "ORA-01031 (thiếu quyền)" if ev.return_code == 1031 else "ORA-00942 (dò bảng không tồn tại)"
            hits.append(
                RuleHit(
                    "G2",
                    "ACCESS_DENIED_PROBE",
                    w["ACCESS_DENIED_PROBE"],
                    f"Thực thi lệnh {ev.action_name} bị từ chối với mã {err_label}.",
                )
            )
        elif ev.return_code not in (0, 1017):
            hits.append(
                RuleHit(
                    "G2",
                    "ORACLE_ERROR",
                    w["ORACLE_ERROR"],
                    f"Lệnh phát sinh lỗi Oracle ORA-{ev.return_code:05d}.",
                )
            )

        # ---- G3: Lạm quyền & dữ liệu nhạy cảm ----
        touches_luong = (
            ev.object_name in self.cfg.sensitive_tables
            or "FGA_LUONG_MUCLUONG" in ev.fga_policy_name.upper()
        )
        if touches_luong and ev.dbusername not in self.cfg.luong_authorized_users:
            if ev.action_name in ("SELECT", "UPDATE", "DELETE", "INSERT"):
                if ev.return_code == 0:
                    hits.append(
                        RuleHit(
                            "G3",
                            "SENSITIVE_DATA_ACCESS",
                            w["SENSITIVE_DATA_ACCESS"],
                            f"Tài khoản {ev.dbusername} không thuộc quản trị bảng lương nhưng đã thực thi {ev.action_name} trên LAB_ADMIN.LUONG (RC=0).",
                        )
                    )
                else:
                    hits.append(
                        RuleHit(
                            "G3",
                            "SENSITIVE_DATA_ACCESS",
                            w["SENSITIVE_DATA_ACCESS_BLOCKED"],
                            f"Tài khoản {ev.dbusername} cố truy cập bảng nhạy cảm LAB_ADMIN.LUONG nhưng bị chặn (ORA-{ev.return_code:05d}).",
                        )
                    )

        # G3b: NV_DAOTAO01 tự ý sửa bảng DIEM trái quy trình (PRIVILEGE_ABUSE)
        if (
            ev.dbusername in self.cfg.diem_write_restricted_users
            and ev.object_name == "DIEM"
            and ev.action_name in ("INSERT", "UPDATE", "DELETE")
            and ev.return_code == 0
        ):
            hits.append(
                RuleHit(
                    "G3",
                    "PRIVILEGE_ABUSE",
                    w["PRIVILEGE_ABUSE"],
                    f"Nhân viên đào tạo {ev.dbusername} có quyền kỹ thuật nhưng vi phạm quy trình khi {ev.action_name} trực tiếp bảng DIEM.",
                )
            )

        # G3c: GV_BINH sửa điểm lớp/môn ngoài bảng PHANCONG (OUT_OF_SCOPE_ABUSE)
        if (
            ev.dbusername in self.cfg.lecturer_assignments
            and ev.object_name == "DIEM"
            and ev.action_name in ("INSERT", "UPDATE", "DELETE")
            and ev.return_code == 0
        ):
            allowed = self.cfg.lecturer_assignments[ev.dbusername]
            allowed_classes = {malop for _, malop in allowed}
            allowed_subjects = {mamh for mamh, _ in allowed}

            malops = [m.upper() for m in RE_MALOP_VALS.findall(ev.sql_text)]
            mamhs = [m.upper() for m in RE_MAMH_VALS.findall(ev.sql_text)]
            masvs = [m.upper() for m in RE_MASV_VALS.findall(ev.sql_text)]

            out_of_scope_reason = None
            if not RE_HAS_WHERE.search(ev.sql_text) or RE_TAUTOLOGY.search(ev.sql_text):
                out_of_scope_reason = "Sửa bảng DIEM không có điều kiện lọc lớp/sinh viên rõ ràng."
            elif any(c not in allowed_classes for c in malops):
                bad = [c for c in malops if c not in allowed_classes]
                out_of_scope_reason = f"Giảng viên {ev.dbusername} sửa điểm lớp {', '.join(bad)} không thuộc phân công ({', '.join(sorted(allowed_classes))})."
            elif any(s not in allowed_subjects for s in mamhs):
                bad = [s for s in mamhs if s not in allowed_subjects]
                out_of_scope_reason = f"Giảng viên {ev.dbusername} sửa điểm môn {', '.join(bad)} ngoài phân công ({', '.join(sorted(allowed_subjects))})."
            elif masvs:
                # Cải tiến: Tra cứu MASV -> MALOP ngay cả khi câu UPDATE cố tình bỏ qua cột MALOP!
                for sv in masvs:
                    sv_class = self.cfg.student_class_map.get(sv)
                    if sv_class and sv_class not in allowed_classes:
                        out_of_scope_reason = (
                            f"Sinh viên {sv} thuộc lớp {sv_class}, nằm ngoài phân công giảng dạy "
                            f"({', '.join(sorted(allowed_classes))}) của {ev.dbusername}."
                        )
                        break

            if out_of_scope_reason:
                hits.append(
                    RuleHit("G3", "OUT_OF_SCOPE_ABUSE", w["OUT_OF_SCOPE_ABUSE"], out_of_scope_reason)
                )

        # G3d: SV_AN truy vấn vượt phạm vi mã sinh viên cá nhân (OUT_OF_SCOPE_QUERY)
        if (
            ev.dbusername in self.cfg.student_scopes
            and ev.object_name in ("SINHVIEN", "DIEM")
            and ev.action_name == "SELECT"
            and ev.return_code == 0
            and not is_count_exempt
        ):
            own_masv = self.cfg.student_scopes[ev.dbusername].upper()
            masvs = [m.upper() for m in RE_MASV_VALS.findall(ev.sql_text)]
            has_tautology = bool(RE_TAUTOLOGY.search(ev.sql_text))
            strictly_own = (
                bool(masvs)
                and all(m == own_masv for m in masvs)
                and not has_tautology
                and " OR " not in f" {sql_up} "
            )
            if not strictly_own:
                hits.append(
                    RuleHit(
                        "G3",
                        "OUT_OF_SCOPE_QUERY",
                        w["OUT_OF_SCOPE_QUERY"],
                        f"Sinh viên {ev.dbusername} truy vấn bảng {ev.object_name} vượt ngoài phạm vi cá nhân MASV='{own_masv}'.",
                    )
                )

        # ---- G4: Truy vấn hàng loạt và Burst ----
        if ev.action_name == "SELECT" and ev.return_code == 0 and not is_count_exempt:
            no_where = not bool(RE_HAS_WHERE.search(ev.sql_text))
            has_tautology = bool(RE_TAUTOLOGY.search(ev.sql_text))
            if no_where or has_tautology:
                is_aux = ev.object_name in self.cfg.aux_tables and ev.object_name not in self.cfg.core_tables
                pts = w["BULK_QUERY_AUX_TABLE"] if is_aux else w["BULK_QUERY_INDICATOR"]
                detail = (
                    "phát hiện biểu thức luôn đúng (WHERE 1=1 / OR 1=1 / LIKE '%')"
                    if has_tautology
                    else "thiếu mệnh đề WHERE (nguy cơ vét toàn bộ bảng)"
                )
                hits.append(
                    RuleHit(
                        "G4",
                        "BULK_QUERY_INDICATOR",
                        pts,
                        f"Câu SELECT trên {ev.object_name or 'đối tượng'} {detail}.",
                    )
                )

        if burst_count is not None:
            hits.append(
                RuleHit(
                    "G4",
                    "QUERY_BURST",
                    w["QUERY_BURST"],
                    f"Phiên chạy liên tiếp {burst_count} lệnh SELECT thành công trong <= {self.cfg.query_burst_window_seconds}s (dấu hiệu vét dữ liệu qua vòng lặp).",
                )
            )

        # ---- G5: Phá hoại dữ liệu, cấu trúc (có cờ khóa không tính trùng sang G6) ----
        destructive_handled = False
        if ev.action_name in ("DELETE", "DROP TABLE", "TRUNCATE TABLE"):
            destructive_handled = True
            if ev.return_code == 0:
                is_lab = ev.object_name in self.cfg.lab_tables
                pts = w["DESTRUCTIVE_OPERATION_LAB"] if is_lab else w["DESTRUCTIVE_OPERATION"]
                scope_lbl = "bảng thử nghiệm lab" if is_lab else "bảng dữ liệu nghiệp vụ"
                hits.append(
                    RuleHit(
                        "G5",
                        "DESTRUCTIVE_OPERATION",
                        pts,
                        f"Thực thi thành công lệnh phá hoại {ev.action_name} trên {scope_lbl} {ev.object_name}.",
                    )
                )
            else:
                hits.append(
                    RuleHit(
                        "G5",
                        "ATTEMPTED_DESTRUCTIVE",
                        w["ATTEMPTED_DESTRUCTIVE"],
                        f"Cố gắng chạy lệnh phá hoại {ev.action_name} trên {ev.object_name} nhưng bị hệ thống chặn (ORA-{ev.return_code:05d}).",
                    )
                )

        # ---- G6: Thay đổi đặc quyền ----
        if not destructive_handled and ev.action_name in (
            "GRANT", "REVOKE", "CREATE USER", "ALTER USER", "DROP USER"
        ):
            target_info = f" tới/từ {ev.target_user}" if ev.target_user else ""
            if ev.return_code == 0:
                hits.append(
                    RuleHit(
                        "G6",
                        "PRIVILEGE_MODIFICATION",
                        w["PRIVILEGE_MODIFICATION"],
                        f"Thay đổi đặc quyền/tài khoản thành công bằng lệnh {ev.action_name}{target_info}.",
                    )
                )
            else:
                hits.append(
                    RuleHit(
                        "G6",
                        "ATTEMPTED_PRIVILEGE_ESCALATION",
                        w["ATTEMPTED_PRIVILEGE_ESCALATION"],
                        f"Cố gắng leo thang/thay đổi đặc quyền ({ev.action_name}{target_info}) nhưng bị chặn (ORA-{ev.return_code:05d}).",
                    )
                )

        # ---- G7: Ngữ cảnh kết nối ----
        if not self._is_trusted_host(ev.userhost):
            hits.append(
                RuleHit(
                    "G7",
                    "UNKNOWN_HOST",
                    w["UNKNOWN_HOST"],
                    f"Kết nối từ máy trạm lạ '{ev.userhost}' không nằm trong danh sách tin cậy.",
                )
            )
        if not self._is_trusted_client(ev.client_program_name):
            hits.append(
                RuleHit(
                    "G7",
                    "UNUSUAL_CLIENT_PROGRAM",
                    w["UNUSUAL_CLIENT_PROGRAM"],
                    f"Sử dụng công cụ/driver lạ '{ev.client_program_name}' ngoài whitelist.",
                )
            )
        if self.cfg.off_hours_start <= ev.event_timestamp.hour < self.cfg.off_hours_end:
            hits.append(
                RuleHit(
                    "G7",
                    "UNUSUAL_TIME",
                    w["UNUSUAL_TIME"],
                    f"Truy cập ngoài giờ hành chính lúc {ev.event_timestamp.strftime('%H:%M:%S')} (khung 00:00-05:59).",
                )
            )

        total_score = sum(h.points for h in hits)
        severity = self._classify_severity(total_score)
        is_alert = total_score >= self.cfg.threshold_medium
        forensics_5w = self._build_5w_dossier(ev, hits, total_score, severity)

        return DetectionResult(
            event=ev,
            risk_score=total_score,
            severity=severity,
            is_alert=is_alert,
            hits=hits,
            forensics_5w=forensics_5w,
        )

    def _classify_severity(self, score: int) -> str:
        if score >= self.cfg.threshold_critical:
            return "CRITICAL"
        if score >= self.cfg.threshold_high:
            return "HIGH"
        if score >= self.cfg.threshold_medium:
            return "MEDIUM"
        return "LOW"

    def _build_5w_dossier(
        self,
        ev: AuditEvent,
        hits: List[RuleHit],
        score: int,
        severity: str,
    ) -> Dict[str, Any]:
        tags = {h.tag for h in hits}
        role_desc = self.cfg.user_roles.get(ev.dbusername, "Tài khoản chưa định danh trong ma trận SoD")
        err_desc = self.cfg.oracle_error_descriptions.get(
            ev.return_code, f"ORA-{ev.return_code:05d}"
        )

        # Khuyến nghị ứng cứu theo loại sự cố
        recommendations: List[str] = []
        if "BRUTE_FORCE_SUCCEEDED" in tags or ("UNKNOWN_HOST" in tags and "SENSITIVE_DATA_ACCESS" in tags):
            recommendations.append("KHẨN CẤP: Khóa ngay tài khoản (ALTER USER ... ACCOUNT LOCK), chấm dứt phiên đang chạy và buộc đổi mật khẩu.")
            recommendations.append("Kiểm tra nhật ký mạng/VPN của máy trạm lạ để xác định điểm xâm nhập.")
        elif "BRUTE_FORCE" in tags:
            recommendations.append("Áp dụng Oracle Profile FAILED_LOGIN_ATTEMPTS và chặn IP/máy trạm đang dò mật khẩu.")
        if "SENSITIVE_DATA_ACCESS" in tags:
            recommendations.append(f"Thu hồi quyền SELECT/DML trên LAB_ADMIN.LUONG khỏi tài khoản {ev.dbusername} theo nguyên tắc đặc quyền tối thiểu.")
        if "PRIVILEGE_ABUSE" in tags:
            recommendations.append("Thu hồi quyền UPDATE trên LAB_ADMIN.DIEM đối với nhân viên đào tạo; áp dụng quy trình phê duyệt 2 lớp.")
        if "OUT_OF_SCOPE_ABUSE" in tags or "OUT_OF_SCOPE_QUERY" in tags:
            recommendations.append("Triển khai Oracle Virtual Private Database (DBMS_RLS) để cưỡng chế lọc mức dòng theo MASV / bảng PHANCONG.")
        if "BULK_QUERY_INDICATOR" in tags or "QUERY_BURST" in tags:
            recommendations.append("Rà soát dữ liệu có thể đã bị trích xuất hàng loạt; bổ sung giới hạn phân trang và giám sát tần suất truy vấn.")
        if "DESTRUCTIVE_OPERATION" in tags or "ATTEMPTED_DESTRUCTIVE" in tags:
            recommendations.append("Kiểm tra bản sao lưu / Oracle Flashback để khôi phục dữ liệu nếu thao tác không có phiếu thay đổi (Change Ticket).")
        if "PRIVILEGE_MODIFICATION" in tags or "ATTEMPTED_PRIVILEGE_ESCALATION" in tags:
            recommendations.append("Đối chiếu phiếu phê duyệt thay đổi quyền và kiểm toán toàn bộ quyền vừa được cấp.")
        if ev.client_identifier:
            recommendations.append(f"Truy vết người dùng cuối qua tầng ứng dụng web với CLIENT_IDENTIFIER = '{ev.client_identifier}'.")
        if not recommendations:
            recommendations.append("Hành vi nằm trong ngưỡng bình thường (LOW), lưu vết phục vụ hậu kiểm định kỳ.")

        who_str = f"DBUSERNAME={ev.dbusername}, OS_USERNAME={ev.os_username or 'N/A'}"
        if ev.client_identifier:
            who_str += f", CLIENT_IDENTIFIER={ev.client_identifier} (Web Connection Pool)"

        obj_full = (
            f"{ev.object_schema}.{ev.object_name}"
            if ev.object_schema and ev.object_name
            else (ev.object_name or "(Phiên / Hệ thống)")
        )
        what_str = f"{ev.action_name} trên {obj_full} | {err_desc}"
        if ev.target_user:
            what_str += f" | TARGET_USER={ev.target_user}"

        where_host_status = "Tin cậy" if self._is_trusted_host(ev.userhost) else "NGOÀI WHITELIST"
        where_cli_status = "Tin cậy" if self._is_trusted_client(ev.client_program_name) else "CÔNG CỤ LẠ"
        where_str = (
            f"USERHOST={ev.userhost or 'N/A'} ({where_host_status}), "
            f"CLIENT={ev.client_program_name or 'N/A'} ({where_cli_status}), "
            f"SESSIONID={ev.sessionid or 'N/A'}"
        )

        is_off_hours = self.cfg.off_hours_start <= ev.event_timestamp.hour < self.cfg.off_hours_end
        when_str = (
            f"{ev.event_timestamp.strftime('%Y-%m-%d %H:%M:%S')} "
            f"({'Ngoài giờ 00:00-05:59' if is_off_hours else 'Giờ làm việc bình thường'})"
        )

        policies = ", ".join(p for p in (ev.unified_audit_policies, ev.fga_policy_name) if p) or "N/A"
        why_reasons = [f"{h.tag} (+{h.points}đ): {h.reason}" for h in hits]

        return {
            "who": who_str,
            "who_role": role_desc,
            "what": what_str,
            "sql_text": ev.sql_text or "(Không có SQL_TEXT - sự kiện phiên LOGON/LOGOFF)",
            "where": where_str,
            "when": when_str,
            "why": f"Mức {severity} ({score}đ) | Chính sách: {policies} | "
                   + ("; ".join(why_reasons) if why_reasons else "Không kích hoạt luật bất thường."),
            "recommendations": recommendations,
        }

    # ------------------------------------------------------------------
    # CHẠY TOÀN BỘ PIPELINE & TÍNH MA TRẬN NHẦM LẪN (MỤC 4.3)
    # ------------------------------------------------------------------
    def analyze(self, raw_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        normalized = [self.normalize_row(r, idx + 1) for idx, r in enumerate(raw_rows)]
        deduped, dedup_merged_count = self.deduplicate(normalized)
        bf_flags, burst_counts = self._correlate_windows(deduped)

        results: List[DetectionResult] = []
        for idx, ev in enumerate(deduped):
            res = self._score_event(ev, bf_flags.get(idx), burst_counts.get(idx))
            results.append(res)

        metrics = self.compute_metrics(results)
        severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for r in results:
            severity_counts[r.severity] += 1

        return {
            "summary": {
                "raw_events": len(normalized),
                "dedup_merged_pairs": dedup_merged_count,
                "analyzed_events": len(results),
                "total_alerts": sum(1 for r in results if r.is_alert),
                "severity_counts": severity_counts,
                "metrics": metrics,
            },
            "results": results,
        }

    @staticmethod
    def compute_metrics(results: List[DetectionResult]) -> Dict[str, Any]:
        tp = fp = tn = fn = 0
        labeled = 0
        for r in results:
            if r.event.expected_alert is None:
                continue
            labeled += 1
            pred = r.is_alert
            actual = r.event.expected_alert
            if pred and actual:
                tp += 1
            elif pred and not actual:
                fp += 1
            elif not pred and not actual:
                tn += 1
            else:
                fn += 1

        if labeled == 0:
            return {"labeled_events": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0, "precision": None, "recall": None, "f1": None, "accuracy": None}

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        accuracy = (tp + tn) / labeled
        return {
            "labeled_events": labeled,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "accuracy": round(accuracy, 4),
        }
