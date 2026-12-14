"""Bộ kiểm thử tự động kiểm chứng 100% logic của Bộ máy phát hiện Đề tài 38."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta

from detector.config import DetectorConfig
from detector.engine import AuditDetectionEngine
from detector.simulator import Oracle23aiSimulator


class TestAuditDetectionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AuditDetectionEngine(DetectorConfig())

    def test_all_16_scenarios_match_expected_scores_and_100_percent_f1(self) -> None:
        sim = Oracle23aiSimulator()
        raw = sim.run_all_scenarios(include_extended=True)
        report = self.engine.analyze(raw)

        # Kiểm tra khử trùng lặp hoạt động đúng (Standard + FGA bị gộp lại)
        self.assertGreater(report["summary"]["dedup_merged_pairs"], 0)
        self.assertEqual(
            report["summary"]["raw_events"] - report["summary"]["dedup_merged_pairs"],
            report["summary"]["analyzed_events"],
        )

        # Kiểm tra từng kịch bản khớp chính xác điểm số và mức cảnh báo trong Bảng 4.1
        for res in report["results"]:
            ev = res.event
            if ev.expected_score is not None:
                self.assertEqual(
                    res.risk_score,
                    ev.expected_score,
                    f"Sai điểm ở {ev.scenario_id} ({ev.scenario_desc}): "
                    f"đạt {res.risk_score}, kỳ vọng {ev.expected_score}, hits={[h.tag for h in res.hits]}",
                )
            if ev.expected_severity:
                self.assertEqual(res.severity, ev.expected_severity, f"Sai severity ở {ev.scenario_id}")
            if ev.expected_alert is not None:
                self.assertEqual(res.is_alert, ev.expected_alert, f"Sai trạng thái alert ở {ev.scenario_id}")

        # Kiểm tra Precision = Recall = F1 = 1.00 trên tập kiểm thử chuẩn hóa
        m = report["summary"]["metrics"]
        self.assertEqual(m["fp"], 0)
        self.assertEqual(m["fn"], 0)
        self.assertEqual(m["precision"], 1.0)
        self.assertEqual(m["recall"], 1.0)
        self.assertEqual(m["f1"], 1.0)

    def test_dedup_never_merges_same_audit_type_brute_force(self) -> None:
        """Hai lỗi ORA-01017 trong cùng 1 giây (đều Standard) KHÔNG ĐƯỢC gộp làm một!"""
        ts = datetime(2026, 12, 14, 10, 0, 0)
        rows = []
        for i in range(4):
            rows.append(
                {
                    "EVENT_ID": i + 1,
                    "EVENT_TIMESTAMP": (ts + timedelta(milliseconds=i * 200)).strftime("%Y-%m-%dT%H:%M:%S"),
                    "ENTRY_ID": 100 + i,
                    "SESSIONID": f"S{i}",
                    "AUDIT_TYPE": "Standard",
                    "DBUSERNAME": "NV_DAOTAO01",
                    "USERHOST": "TRAINING-DEPT-PC",
                    "CLIENT_PROGRAM_NAME": "SQL Developer",
                    "ACTION_NAME": "LOGON",
                    "RETURN_CODE": 1017,
                    "UNIFIED_AUDIT_POLICIES": "POL_AUTH_SESSION",
                    "SQL_TEXT": "",
                }
            )
        report = self.engine.analyze(rows)
        self.assertEqual(report["summary"]["dedup_merged_pairs"], 0)
        self.assertEqual(report["summary"]["analyzed_events"], 4)
        for res in report["results"]:
            self.assertIn("BRUTE_FORCE", [h.tag for h in res.hits])
            self.assertEqual(res.risk_score, 55)

    def test_lecturer_bypass_without_malop_caught_via_masv_lookup(self) -> None:
        """Cải tiến bảo mật: GV_BINH sửa điểm SV0004 (lớp ATTT02) nhưng cố tình bỏ MALOP trong WHERE vẫn bị bắt!"""
        sim = Oracle23aiSimulator()
        sim.execute_sql(
            dbusername="GV_BINH",
            sql_text="UPDATE lab_admin.DIEM SET DIEMSO = 9.9 WHERE MASV = 'SV0004' AND MAMH = 'CSDL01'",
            ts=datetime(2026, 12, 14, 10, 15, 0),
            sessionid="8888",
            os_username="gv_binh",
            userhost="LECTURER-PC01",
            client_program="SQL Developer",
        )
        report = self.engine.analyze(sim.audit_trail)
        self.assertEqual(len(report["results"]), 1)
        res = report["results"][0]
        self.assertTrue(res.event.was_deduped)
        self.assertIn("OUT_OF_SCOPE_ABUSE", [h.tag for h in res.hits])
        self.assertEqual(res.risk_score, 50)
        self.assertEqual(res.severity, "HIGH")

    def test_target_user_extracted_from_sql_when_missing(self) -> None:
        """Kiểm tra bước 1 (Mục 3.4.2): tự động tách TARGET_USER từ SQL_TEXT khi Oracle để trống."""
        rows = [
            {
                "EVENT_ID": 1,
                "EVENT_TIMESTAMP": "2026-12-14T10:30:00",
                "ENTRY_ID": 501,
                "SESSIONID": "7777",
                "AUDIT_TYPE": "Standard",
                "DBUSERNAME": "LAB_ADMIN",
                "USERHOST": "ADMIN-WORKSTATION",
                "CLIENT_PROGRAM_NAME": "SQL Developer",
                "ACTION_NAME": "GRANT",
                "OBJECT_SCHEMA": "LAB_ADMIN",
                "OBJECT_NAME": "LUONG",
                "TARGET_USER": "",
                "RETURN_CODE": 0,
                "UNIFIED_AUDIT_POLICIES": "POL_PRIV_DDL",
                "SQL_TEXT": "GRANT SELECT ON lab_admin.LUONG TO sv_an",
            }
        ]
        report = self.engine.analyze(rows)
        res = report["results"][0]
        self.assertEqual(res.event.target_user, "SV_AN")
        self.assertEqual(res.risk_score, 65)
        self.assertIn("PRIVILEGE_MODIFICATION", [h.tag for h in res.hits])

    def test_truncate_table_caught_without_double_counting_g6(self) -> None:
        """Kiểm tra G5 bắt TRUNCATE TABLE trên bảng nghiệp vụ (+60đ) và không tính trùng sang G6."""
        rows = [
            {
                "EVENT_ID": 1,
                "EVENT_TIMESTAMP": "2026-12-14T11:00:00",
                "ENTRY_ID": 601,
                "SESSIONID": "7778",
                "AUDIT_TYPE": "Standard",
                "DBUSERNAME": "LAB_ADMIN",
                "USERHOST": "ADMIN-WORKSTATION",
                "CLIENT_PROGRAM_NAME": "SQL Developer",
                "ACTION_NAME": "TRUNCATE TABLE",
                "OBJECT_SCHEMA": "LAB_ADMIN",
                "OBJECT_NAME": "SINHVIEN",
                "RETURN_CODE": 0,
                "UNIFIED_AUDIT_POLICIES": "POL_PRIV_DDL",
                "SQL_TEXT": "TRUNCATE TABLE lab_admin.SINHVIEN",
            }
        ]
        report = self.engine.analyze(rows)
        res = report["results"][0]
        self.assertEqual(res.risk_score, 60)
        self.assertEqual([h.tag for h in res.hits], ["DESTRUCTIVE_OPERATION"])

    def test_live_night_after_day_returns_new_midnight_score(self) -> None:
        """Chạy lệnh giờ hành chính (10:30) rồi đổi sang nửa đêm (02:15) phải trả đúng điểm tăng +15đ."""
        from web_app import DemoState

        state = DemoState()
        day_out = state.execute_custom_sql(
            {
                "action_mode": "sql",
                "dbusername": "NV_DAOTAO01",
                "os_username": "nv_daotao",
                "userhost": "TRAINING-DEPT-PC",
                "client_program": "SQL Developer",
                "time_mode": "day",
                "sql_text": "SELECT MAGV, HOTEN, MUCLUONG, PHUCAP FROM lab_admin.LUONG",
            }
        )
        day_latest = day_out["latest_live_results"][-1]
        self.assertEqual(day_latest["risk_score"], 75)
        self.assertEqual(day_latest["severity"], "HIGH")
        self.assertNotIn("UNUSUAL_TIME", day_latest["rule_tags"])

        night_out = state.execute_custom_sql(
            {
                "action_mode": "sql",
                "dbusername": "NV_DAOTAO01",
                "os_username": "nv_daotao",
                "userhost": "TRAINING-DEPT-PC",
                "client_program": "SQL Developer",
                "time_mode": "night",
                "sql_text": "SELECT MAGV, HOTEN, MUCLUONG, PHUCAP FROM lab_admin.LUONG",
            }
        )
        night_latest = night_out["latest_live_results"][-1]
        self.assertEqual(night_latest["risk_score"], 90)
        self.assertEqual(night_latest["severity"], "CRITICAL")
        self.assertIn("UNUSUAL_TIME", night_latest["rule_tags"])

    def test_live_night_same_sql_as_s05_does_not_cross_merge_sessions(self) -> None:
        """Chạy LIVE lúc 02:15 cùng SQL với S05 nhưng khác SESSIONID không được gộp chéo với S05."""
        from web_app import DemoState

        state = DemoState()
        out = state.execute_custom_sql(
            {
                "action_mode": "sql",
                "dbusername": "NV_DAOTAO01",
                "os_username": "nv_daotao",
                "userhost": "TRAINING-DEPT-PC",
                "client_program": "SQL Developer",
                "time_mode": "night",
                "sql_text": "SELECT MUCLUONG FROM lab_admin.LUONG WHERE MAGV = 'GV01'",
            }
        )
        self.assertEqual(len(out["latest_live_results"]), 1)
        latest = out["latest_live_results"][0]
        self.assertEqual(latest["scenario_id"], "LIVE")
        self.assertEqual(latest["risk_score"], 60)
        self.assertIn("UNUSUAL_TIME", latest["rule_tags"])


if __name__ == "__main__":
    unittest.main()
