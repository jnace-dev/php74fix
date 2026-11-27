"""漏洞验证持久化管理器 — 任务 2.2。

支持 vuln_fix_verify 目录的持久化存储，与 php_vuln_ws2008r2 修复记录分离。
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from php_fix.models import (
    AdjustFixRecord,
    CompatRegresionResult,
    CveInventory,
    CveRecord,
    LatestDiffReport,
    ThoroughnessRecord,
)

# 验证持久化存储根目录
VERIFY_PERSIST_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    ".codeartsdoer",
    "specs",
    "vuln_fix_verify",
)

THOROUGHNESS_RECORDS_FILE = os.path.join(VERIFY_PERSIST_DIR, "thoroughness_records.json")
ADJUST_FIX_RECORDS_FILE = os.path.join(VERIFY_PERSIST_DIR, "adjust_fix_records.json")
ADJUST_AUDIT_LOG_FILE = os.path.join(VERIFY_PERSIST_DIR, "adjust_audit_log.json")
LATEST_DIFF_REPORT_FILE = os.path.join(VERIFY_PERSIST_DIR, "latest_diff_report.json")
CVE_RECORDS_VERIFY_FILE = os.path.join(VERIFY_PERSIST_DIR, "cve_records.json")
REGRESSION_DIR = os.path.join(VERIFY_PERSIST_DIR, "regression")


class VerifyPersistenceManager:
    """验证持久化管理器 — 负责 vuln_fix_verify 目录的 JSON 文件读写。"""

    def __init__(self, persist_dir: str = VERIFY_PERSIST_DIR) -> None:
        self.persist_dir = persist_dir
        self.thoroughness_records_file = os.path.join(persist_dir, "thoroughness_records.json")
        self.adjust_fix_records_file = os.path.join(persist_dir, "adjust_fix_records.json")
        self.adjust_audit_log_file = os.path.join(persist_dir, "adjust_audit_log.json")
        self.latest_diff_report_file = os.path.join(persist_dir, "latest_diff_report.json")
        self.cve_records_file = os.path.join(persist_dir, "cve_records.json")
        self.regression_dir = os.path.join(persist_dir, "regression")

    def ensure_dirs(self) -> None:
        os.makedirs(self.persist_dir, exist_ok=True)
        os.makedirs(self.regression_dir, exist_ok=True)

    # ------------------------------------------------------------------
    # 彻底性验证记录持久化 (spec.md 6.1)
    # ------------------------------------------------------------------

    def load_thoroughness_records(self) -> List[ThoroughnessRecord]:
        if not os.path.isfile(self.thoroughness_records_file):
            return []
        with open(self.thoroughness_records_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        return [ThoroughnessRecord.from_dict(r) for r in data]

    def save_thoroughness_records(self, records: List[ThoroughnessRecord]) -> None:
        self.ensure_dirs()
        data = [r.to_dict() for r in records]
        with open(self.thoroughness_records_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def append_thoroughness_record(self, record: ThoroughnessRecord) -> None:
        self.ensure_dirs()
        records = self.load_thoroughness_records()
        records.append(record)
        self.save_thoroughness_records(records)

    # ------------------------------------------------------------------
    # 调整修复记录持久化 (spec.md 6.2)
    # ------------------------------------------------------------------

    def load_adjust_fix_records(self) -> List[AdjustFixRecord]:
        if not os.path.isfile(self.adjust_fix_records_file):
            return []
        with open(self.adjust_fix_records_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        return [AdjustFixRecord.from_dict(r) for r in data]

    def save_adjust_fix_records(self, records: List[AdjustFixRecord]) -> None:
        self.ensure_dirs()
        data = [r.to_dict() for r in records]
        with open(self.adjust_fix_records_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def append_adjust_fix_record(self, record: AdjustFixRecord) -> None:
        self.ensure_dirs()
        records = self.load_adjust_fix_records()
        records.append(record)
        self.save_adjust_fix_records(records)

    # ------------------------------------------------------------------
    # 调整修复审计日志持久化
    # ------------------------------------------------------------------

    def load_adjust_audit_log(self) -> List[Dict[str, Any]]:
        if not os.path.isfile(self.adjust_audit_log_file):
            return []
        with open(self.adjust_audit_log_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def append_adjust_audit_log(self, record: AdjustFixRecord) -> None:
        self.ensure_dirs()
        logs = self.load_adjust_audit_log()
        logs.append(record.to_dict())
        with open(self.adjust_audit_log_file, "w", encoding="utf-8") as f:
            json.dump(logs, f, ensure_ascii=False, indent=2)

    # ------------------------------------------------------------------
    # latest 比对报告持久化
    # ------------------------------------------------------------------

    def load_latest_diff_report(self) -> LatestDiffReport:
        if not os.path.isfile(self.latest_diff_report_file):
            return LatestDiffReport()
        with open(self.latest_diff_report_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        return LatestDiffReport(
            cve_inventory_ref=data.get("cve_inventory_ref", ""),
            not_backported=data.get("not_backported", []),
            partial_applied=data.get("partial_applied", []),
        )

    def save_latest_diff_report(self, report: LatestDiffReport) -> None:
        self.ensure_dirs()
        with open(self.latest_diff_report_file, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, ensure_ascii=False, indent=2)

    # ------------------------------------------------------------------
    # CVE 记录持久化 (spec.md 6.3)
    # ------------------------------------------------------------------

    def load_cve_records(self) -> CveInventory:
        if not os.path.isfile(self.cve_records_file):
            return CveInventory()
        with open(self.cve_records_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        return CveInventory.from_dict(data)

    def save_cve_records(self, inventory: CveInventory) -> None:
        self.ensure_dirs()
        data = inventory.to_dict()
        with open(self.cve_records_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    # ------------------------------------------------------------------
    # 数据格式校验 (spec.md 6.1/6.2/6.3)
    # ------------------------------------------------------------------

    @staticmethod
    def validate_thoroughness_record(data: Dict[str, Any]) -> bool:
        required = ["cve_id", "verify_category", "attack_surface", "boundary_check",
                    "memory_safety", "info_leak", "thoroughness_result", "basis", "verify_time"]
        for key in required:
            if key not in data or data[key] is None:
                return False
        import re
        if not re.match(r"^CVE-\d{4}-\d{4,}$", str(data["cve_id"])):
            return False
        valid_categories = ["php2session", "压缩组件", "最新版漏洞"]
        if data["verify_category"] not in valid_categories:
            return False
        valid_results = ["已覆盖", "未覆盖", "完整", "缺失", "安全", "不安全", "无泄露", "有泄露", "彻底", "未彻底"]
        for key in ["attack_surface", "boundary_check", "memory_safety", "info_leak", "thoroughness_result"]:
            if data[key] not in valid_results:
                return False
        return True

    @staticmethod
    def validate_adjust_fix_record(data: Dict[str, Any]) -> bool:
        required = ["cve_id", "missing_surface_desc", "adjust_note", "file_path",
                    "modify_type", "reverify_result", "rollback_flag", "adjust_time"]
        for key in required:
            if key not in data or not data[key]:
                return False
        if data["modify_type"] not in ("新增", "修改", "删除"):
            return False
        if data["reverify_result"] not in ("彻底", "未彻底"):
            return False
        if data["rollback_flag"] not in ("可回滚", "不可回滚"):
            return False
        return True

    def init_storage(self) -> None:
        self.ensure_dirs()
        if not os.path.isfile(self.thoroughness_records_file):
            with open(self.thoroughness_records_file, "w", encoding="utf-8") as f:
                json.dump([], f, ensure_ascii=False, indent=2)
        if not os.path.isfile(self.adjust_fix_records_file):
            with open(self.adjust_fix_records_file, "w", encoding="utf-8") as f:
                json.dump([], f, ensure_ascii=False, indent=2)
        if not os.path.isfile(self.adjust_audit_log_file):
            with open(self.adjust_audit_log_file, "w", encoding="utf-8") as f:
                json.dump([], f, ensure_ascii=False, indent=2)
        if not os.path.isfile(self.latest_diff_report_file):
            with open(self.latest_diff_report_file, "w", encoding="utf-8") as f:
                json.dump({"cve_inventory_ref": "", "not_backported": [], "partial_applied": []}, f, ensure_ascii=False, indent=2)