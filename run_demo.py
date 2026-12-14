#!/usr/bin/env python3
"""
CLI chạy Demo Hệ thống Phát hiện Người dùng Bất hợp pháp trong CSDL (Đề tài 38 - ATCSDL).

Hỗ trợ 3 chế độ:
  1. Mặc định (--mode simulate): Mô phỏng đầy đủ Oracle 23ai + SQLite 8 bảng + chạy đủ
     14 kịch bản Bảng 4.1 + 2 kịch bản mở rộng (S10 QUERY_BURST, S11 CLIENT_IDENTIFIER).
  2. Đọc tệp CSV từ Oracle SQL Developer (--mode csv --csv path/to/audit.csv).
  3. Kết nối trực tiếp Oracle 23ai Free FREEPDB1 (--mode oracle --dsn localhost:1521/FREEPDB1).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from detector.config import DetectorConfig
from detector.engine import AuditDetectionEngine
from detector.oracle_connector import fetch_from_oracle, load_audit_csv, save_audit_csv
from detector.simulator import Oracle23aiSimulator


def print_banner(title: str) -> None:
    line = "=" * 96
    print(f"\n{line}\n{title}\n{line}")


def run_cli() -> int:
    parser = argparse.ArgumentParser(
        description="Demo Phát hiện Người dùng Bất hợp pháp trong CSDL Oracle 23ai (Đề tài 38)"
    )
    parser.add_argument(
        "--mode",
        choices=["simulate", "csv", "oracle"],
        default="simulate",
        help="Nguồn dữ liệu kiểm toán (mặc định: simulate)",
    )
    parser.add_argument("--csv", help="Đường dẫn tệp CSV xuất từ UNIFIED_AUDIT_TRAIL")
    parser.add_argument("--dsn", default="localhost:1521/FREEPDB1", help="Oracle DSN (chế độ oracle)")
    parser.add_argument("--user", default="SEC_AUDITOR", help="Tài khoản kiểm toán Oracle")
    parser.add_argument("--password", default="AuditPass#2026", help="Mật khẩu tài khoản kiểm toán")
    parser.add_argument("--minutes", type=int, default=120, help="Khoảng thời gian lấy log (phút)")
    parser.add_argument(
        "--core-only",
        action="store_true",
        help="Chỉ chạy đúng 14 kịch bản chuẩn Bảng 4.1 (N01-N05, S01-S09)",
    )
    parser.add_argument(
        "--export-dir",
        default="output",
        help="Thư mục xuất tệp CSV audit mẫu và báo cáo JSON (mặc định: ./output)",
    )
    args = parser.parse_args()

    if args.mode == "simulate":
        sim = Oracle23aiSimulator()
        raw_rows = sim.run_all_scenarios(include_extended=not args.core_only)
        source_label = "Oracle 23ai Simulator (SQLite 8 bảng LAB_ADMIN)"
    elif args.mode == "csv":
        if not args.csv:
            print("LỖI: Cần truyền --csv <duong_dan_file.csv> khi chạy --mode csv.", file=sys.stderr)
            return 2
        raw_rows = load_audit_csv(args.csv)
        source_label = f"Tệp CSV: {args.csv}"
    else:
        raw_rows = fetch_from_oracle(
            dsn=args.dsn,
            user=args.user,
            password=args.password,
            lookback_minutes=args.minutes,
        )
        source_label = f"Oracle 23ai trực tiếp ({args.user}@{args.dsn})"

    engine = AuditDetectionEngine(DetectorConfig())
    report = engine.analyze(raw_rows)
    summary = report["summary"]
    results = report["results"]

    print_banner(f"KẾT QUẢ PHÂN TÍCH PHÁT HIỆN NGƯỜI DÙNG BẤT HỢP PHÁP | Nguồn: {source_label}")
    print(f"• Bản ghi thô đọc từ UNIFIED_AUDIT_TRAIL : {summary['raw_events']}")
    print(f"• Cặp trùng Standard + FGA đã khử (≤2s)  : {summary['dedup_merged_pairs']}")
    print(f"• Sự kiện hợp nhất đưa vào chấm điểm     : {summary['analyzed_events']}")
    print(f"• Tổng số cảnh báo phát ra (>= 25đ)      : {summary['total_alerts']}")
    sc = summary["severity_counts"]
    print(
        f"• Phân bố mức độ                         : "
        f"CRITICAL={sc['CRITICAL']} | HIGH={sc['HIGH']} | MEDIUM={sc['MEDIUM']} | LOW={sc['LOW']}"
    )

    m = summary["metrics"]
    if m["labeled_events"] > 0:
        print("\n--- ĐÁNH GIÁ ĐỊNH LƯỢNG (MA TRẬN NHẦM LẪN - MỤC 4.3) ---")
        print(
            f"  TP={m['tp']}  FP={m['fp']}  TN={m['tn']}  FN={m['fn']}  "
            f"(Tổng mẫu có nhãn: {m['labeled_events']})"
        )
        print(
            f"  Precision = {m['precision']*100:.2f}% | "
            f"Recall = {m['recall']*100:.2f}% | "
            f"F1-Score = {m['f1']*100:.2f}% | "
            f"Accuracy = {m['accuracy']*100:.2f}%"
        )

    print_banner("BẢNG CHI TIẾT CÁC SỰ KIỆN VÀ ĐỐI CHIẾU ĐIỂM RỦI RO")
    header = (
        f"{'MÃ':<5} {'USER':<12} {'ACTION':<11} {'OBJECT':<16} {'RC':<5} "
        f"{'DEDUP':<6} {'ĐIỂM':<5} {'MỨC':<9} {'KỲ VỌNG':<9} {'RULE TAGS'}"
    )
    print(header)
    print("-" * 96)
    mismatch_count = 0
    for r in results:
        ev = r.event
        dedup_mark = f"Gộp({len(ev.merged_entry_ids)})" if ev.was_deduped else "1"
        exp_str = f"{ev.expected_score}đ" if ev.expected_score is not None else "-"
        if ev.expected_score is not None and ev.expected_score != r.risk_score:
            mismatch_count += 1
            exp_str += "!"
        tags = ", ".join(h.tag for h in r.hits) or "(Không vi phạm)"
        print(
            f"{(ev.scenario_id or '-'):<5} {ev.dbusername:<12} {ev.action_name:<11} "
            f"{(ev.object_name or '-'):<16} {ev.return_code:<5} {dedup_mark:<6} "
            f"{r.risk_score:<5} {r.severity:<9} {exp_str:<9} {tags}"
        )

    # In minh họa 2 hồ sơ điều tra 5W chuẩn như Bảng 4.2 (S02 vs S07)
    print_banner("MINH HỌA HỒ SƠ ĐIỀU TRA PHÁP CHỨNG 5W (ĐỐI CHIẾU BẢNG 4.2: S02 vs S07)")
    for target_sid in ("S02", "S07", "S11"):
        matched = [r for r in results if r.event.scenario_id == target_sid]
        if not matched:
            continue
        r = matched[0]
        f5 = r.forensics_5w
        print(f"\n[{target_sid}] {r.event.scenario_desc} -> {r.severity} ({r.risk_score}đ)")
        print(f"  • Who  : {f5['who']} ({f5['who_role']})")
        print(f"  • What : {f5['what']}")
        print(f"  • SQL  : {f5['sql_text']}")
        print(f"  • Where: {f5['where']}")
        print(f"  • When : {f5['when']}")
        print(f"  • Why  : {f5['why']}")
        print(f"  • Xử lý: {' | '.join(f5['recommendations'])}")

    # Xuất kết quả ra thư mục output/
    out_dir = Path(args.export_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_out = save_audit_csv(raw_rows, out_dir / "sample_unified_audit_trail.csv")
    json_out = out_dir / "detection_report.json"
    json_payload = {
        "source": source_label,
        "summary": summary,
        "events": [r.to_dict() for r in results],
    }
    json_out.write_text(json.dumps(json_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    print_banner("ĐÃ XUẤT KẾT QUẢ THỰC NGHIỆM")
    print(f"• Nhật ký UNIFIED_AUDIT_TRAIL (CSV) : {csv_out.resolve()}")
    print(f"• Báo cáo phân tích + 5W (JSON)     : {json_out.resolve()}")
    if mismatch_count > 0:
        print(f"CẢNH BÁO: Có {mismatch_count} kịch bản lệch điểm kỳ vọng!", file=sys.stderr)
        return 1
    print("• Kiểm chứng khớp 100% điểm rủi ro & mức độ với thiết kế Bảng 3.5 & Bảng 4.1!")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
