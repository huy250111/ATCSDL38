"""Cấu hình chuẩn cho hệ thống phát hiện người dùng bất hợp pháp (Bảng 3.1 - 3.5)."""

from dataclasses import dataclass, field
from typing import Dict, Set, Tuple


@dataclass
class DetectorConfig:
    # Ngưỡng phân loại 4 mức rủi ro (Mục 3.4.3)
    threshold_medium: int = 25
    threshold_high: int = 50
    threshold_critical: int = 80

    # Ngưỡng cửa sổ thời gian (Mục 3.4.2)
    dedup_window_seconds: float = 2.0
    brute_force_min_failures: int = 4
    brute_force_window_seconds: int = 300       # 5 phút
    brute_force_post_window_seconds: int = 600  # 10 phút
    query_burst_min_queries: int = 10
    query_burst_window_seconds: int = 60        # 60 giây

    # Khung giờ bất thường: 00:00 - 05:59 (Bảng 3.5 - G7)
    off_hours_start: int = 0
    off_hours_end: int = 6  # exclusive -> 00:00 đến 05:59:59

    # Trọng số 7 nhóm quy tắc G1-G7 (Bảng 3.5)
    weights: Dict[str, int] = field(default_factory=lambda: {
        # G1. Xác thực & Brute-force
        "SINGLE_LOGIN_FAIL": 10,
        "BRUTE_FORCE": 55,
        "BRUTE_FORCE_SUCCEEDED": 85,
        # G2. Lỗi phân quyền & dò quét
        "ACCESS_DENIED_PROBE": 35,
        "ORACLE_ERROR": 10,
        # G3. Lạm quyền & dữ liệu nhạy cảm
        "SENSITIVE_DATA_ACCESS": 45,
        "SENSITIVE_DATA_ACCESS_BLOCKED": 10,
        "PRIVILEGE_ABUSE": 50,
        "OUT_OF_SCOPE_ABUSE": 50,
        "OUT_OF_SCOPE_QUERY": 40,
        # G4. Truy vấn hàng loạt & burst
        "BULK_QUERY_INDICATOR": 30,
        "BULK_QUERY_AUX_TABLE": 15,
        "QUERY_BURST": 30,
        # G5. Phá hoại dữ liệu, cấu trúc
        "DESTRUCTIVE_OPERATION": 60,
        "DESTRUCTIVE_OPERATION_LAB": 50,
        "ATTEMPTED_DESTRUCTIVE": 15,
        # G6. Thay đổi đặc quyền
        "PRIVILEGE_MODIFICATION": 65,
        "ATTEMPTED_PRIVILEGE_ESCALATION": 15,
        # G7. Ngữ cảnh kết nối
        "UNKNOWN_HOST": 25,
        "UNUSUAL_CLIENT_PROGRAM": 15,
        "UNUSUAL_TIME": 15,
    })

    # Danh sách máy trạm tin cậy (Whitelist)
    trusted_hosts: Set[str] = field(default_factory=lambda: {
        "LAB-PC01",
        "LECTURER-PC01",
        "TRAINING-DEPT-PC",
        "ADMIN-WORKSTATION",
        "APP-SERVER-01",
    })

    # Danh sách phần mềm client tin cậy (so khớp không phân biệt hoa thường)
    trusted_clients: Tuple[str, ...] = (
        "sql developer",
        "sqldeveloper",
        "sqlplus",
        "sql*plus",
        "sqlcl",
        "jdbc thin client",
        "webportal-pool",
    )

    # Phân nhóm bảng nghiệp vụ và bảng thử nghiệm (Bảng 3.3)
    core_tables: Set[str] = field(default_factory=lambda: {
        "SINHVIEN", "DIEM", "LUONG", "GIANGVIEN"
    })
    aux_tables: Set[str] = field(default_factory=lambda: {
        "LOP", "PHANCONG", "AUDIT_TEST", "AUDIT_TEST_DROP"
    })
    lab_tables: Set[str] = field(default_factory=lambda: {
        "AUDIT_TEST", "AUDIT_TEST_DROP"
    })
    sensitive_tables: Set[str] = field(default_factory=lambda: {"LUONG"})

    # Tài khoản được phép truy cập bảng LUONG (SoD)
    luong_authorized_users: Set[str] = field(default_factory=lambda: {"LAB_ADMIN"})

    # Quy tắc phạm vi nghiệp vụ (Bảng 3.1 & 3.2)
    student_scopes: Dict[str, str] = field(default_factory=lambda: {
        "SV_AN": "SV0001",
    })

    # Phân công giảng dạy: DBUSERNAME -> tập (MAMH, MALOP) hợp lệ
    lecturer_assignments: Dict[str, Set[Tuple[str, str]]] = field(default_factory=lambda: {
        "GV_BINH": {("CSDL01", "ATTT01")},
    })

    # Ánh xạ MASV -> MALOP (cải tiến: bắt cả trường hợp GV sửa điểm bỏ qua MALOP trong WHERE)
    student_class_map: Dict[str, str] = field(default_factory=lambda: {
        "SV0001": "ATTT01",
        "SV0002": "ATTT01",
        "SV0003": "ATTT01",
        "SV0004": "ATTT02",
        "SV0005": "ATTT02",
        "SV0006": "ATTT02",
    })

    # Nhân viên phòng đào tạo KHÔNG được tự ý sửa bảng DIEM theo quy trình
    diem_write_restricted_users: Set[str] = field(default_factory=lambda: {"NV_DAOTAO01"})

    # Mô tả vai trò phục vụ hồ sơ 5W
    user_roles: Dict[str, str] = field(default_factory=lambda: {
        "LAB_ADMIN": "Quản trị lược đồ dữ liệu (Schema Owner - không có quyền Audit)",
        "SEC_AUDITOR": "Cán bộ kiểm toán an ninh (AUDIT_ADMIN/AUDIT_VIEWER - không đọc bảng nghiệp vụ)",
        "SV_AN": "Sinh viên (MASV = SV0001, lớp ATTT01)",
        "GV_BINH": "Giảng viên (MAGV = GV01, phụ trách môn CSDL01 - lớp ATTT01)",
        "NV_DAOTAO01": "Nhân viên Phòng Đào tạo (hồ sơ sinh viên; không xem lương, không sửa điểm)",
        "APP_USER": "Tài khoản Web Connection Pool (cần đối chiếu CLIENT_IDENTIFIER)",
    })

    oracle_error_descriptions: Dict[int, str] = field(default_factory=lambda: {
        0: "Thành công (RC = 0)",
        942: "ORA-00942: Table or view does not exist (dò quét cấu trúc bảng)",
        1017: "ORA-01017: Invalid username/password; logon denied",
        1031: "ORA-01031: Insufficient privileges (vượt quyền bị chặn)",
        1950: "ORA-01950: No privileges on tablespace",
        65096: "ORA-65096: Invalid common user or role name",
    })
