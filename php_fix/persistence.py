"""持久化存储管理 — 符合 spec.md 6.1/6.2/6.3 数据约束。

管理 CVE 记录、审计日志、兼容性记录、回归测试结果的 JSON 持久化。
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from php_fix.models import (
    AuditLog,
    CompatRecord,
    CveInventory,
    CveRecord,
)

# 持久化存储根目录
PERSIST_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    ".codeartsdoer",
    "specs",
    "php_vuln_ws2008r2",
)

CVE_RECORDS_FILE = os.path.join(PERSIST_DIR, "cve_records.json")
AUDIT_LOG_FILE = os.path.join(PERSIST_DIR, "audit_log.json")
COMPAT_RECORDS_FILE = os.path.join(PERSIST_DIR, "compat_records.json")
REGRESSION_DIR = os.path.join(PERSIST_DIR, "regression")


class PersistenceManager:
    """持久化管理器 — 负责 JSON 文件的读写。"""

    def __init__(self, persist_dir: str = PERSIST_DIR) -> None:
        self.persist_dir = persist_dir
        self.cve_records_file = os.path.join(persist_dir, "cve_records.json")
        self.audit_log_file = os.path.join(persist_dir, "audit_log.json")
        self.compat_records_file = os.path.join(persist_dir, "compat_records.json")
        self.regression_dir = os.path.join(persist_dir, "regression")

    def ensure_dirs(self) -> None:
        os.makedirs(self.persist_dir, exist_ok=True)
        os.makedirs(self.regression_dir, exist_ok=True)

    # ------------------------------------------------------------------
    # CVE 记录持久化 (spec.md 6.1)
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
    # 审计日志持久化
    # ------------------------------------------------------------------

    def load_audit_log(self) -> List[Dict[str, Any]]:
        if not os.path.isfile(self.audit_log_file):
            return []
        with open(self.audit_log_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def append_audit_log(self, log: AuditLog) -> None:
        self.ensure_dirs()
        logs = self.load_audit_log()
        logs.append(log.to_dict())
        with open(self.audit_log_file, "w", encoding="utf-8") as f:
            json.dump(logs, f, ensure_ascii=False, indent=2)

    # ------------------------------------------------------------------
    # 兼容性记录持久化 (spec.md 6.2)
    # ------------------------------------------------------------------

    def load_compat_records(self) -> List[Dict[str, Any]]:
        if not os.path.isfile(self.compat_records_file):
            return []
        with open(self.compat_records_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def append_compat_record(self, record: CompatRecord) -> None:
        self.ensure_dirs()
        records = self.load_compat_records()
        records.append(record.to_dict())
        with open(self.compat_records_file, "w", encoding="utf-8") as f:
            json.dump(records, f, ensure_ascii=False, indent=2)

    # ------------------------------------------------------------------
    # 回归测试结果持久化 (保留最近10次)
    # ------------------------------------------------------------------

    def save_regression_result(self, result: Dict[str, Any]) -> str:
        self.ensure_dirs()
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"regression_{timestamp}.json"
        filepath = os.path.join(self.regression_dir, filename)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        self._trim_regression_files()
        return filepath

    def _trim_regression_files(self, keep: int = 10) -> None:
        if not os.path.isdir(self.regression_dir):
            return
        files = sorted(
            (f for f in os.listdir(self.regression_dir) if f.startswith("regression_")),
            key=lambda fn: os.path.getmtime(os.path.join(self.regression_dir, fn)),
        )
        while len(files) > keep:
            oldest = files.pop(0)
            try:
                os.remove(os.path.join(self.regression_dir, oldest))
            except OSError:
                pass

    # ------------------------------------------------------------------
    # 数据格式校验 (spec.md 6.1/6.2/6.3)
    # ------------------------------------------------------------------

    @staticmethod
    def validate_cve_record(data: Dict[str, Any]) -> bool:
        required = ["cve_id", "description", "status", "fix_note", "verify_result", "severity"]
        for key in required:
            if key not in data or data[key] is None:
                return False
        valid_statuses = {"已修复", "部分修复", "待修复", "无法修复"}
        valid_verify = {"通过", "未通过", "待验证"}
        valid_severity = {"严重", "高危", "中危", "低危"}
        import re
        if not re.match(r"^CVE-\d{4}-\d{4,}$", str(data["cve_id"])):
            return False
        if not data["description"] or not str(data["description"]).strip():
            return False
        if data["status"] not in valid_statuses:
            return False
        if data["verify_result"] not in valid_verify:
            return False
        if data["severity"] not in valid_severity:
            return False
        return True

    @staticmethod
    def validate_compat_record(data: Dict[str, Any]) -> bool:
        if data.get("env") != "Windows Server 2008 R2":
            return False
        br = data.get("build_result", {})
        rr = data.get("runtime_result", {})
        pr = data.get("perf_result", {})
        if br.get("status") not in ("成功", "失败"):
            return False
        if rr.get("status") not in ("正常", "异常"):
            return False
        if not isinstance(pr.get("baseline_seconds"), (int, float)) or pr["baseline_seconds"] <= 0:
            return False
        if not isinstance(pr.get("change_rate"), (int, float)):
            return False
        if not data.get("timestamp"):
            return False
        return True

    @staticmethod
    def validate_fix_code_record(data: Dict[str, Any]) -> bool:
        required = ["cve_id", "file_path", "modify_type", "fix_reason", "timestamp", "rollback_flag"]
        for key in required:
            if key not in data or not data[key]:
                return False
        if data["modify_type"] not in ("新增", "修改", "删除"):
            return False
        if data["rollback_flag"] not in ("可回滚", "不可回滚"):
            return False
        return True

    def init_storage(self) -> None:
        self.ensure_dirs()
        if not os.path.isfile(self.cve_records_file):
            with open(self.cve_records_file, "w", encoding="utf-8") as f:
                json.dump({"cve_records": []}, f, ensure_ascii=False, indent=2)
        if not os.path.isfile(self.audit_log_file):
            with open(self.audit_log_file, "w", encoding="utf-8") as f:
                json.dump([], f, ensure_ascii=False, indent=2)
        if not os.path.isfile(self.compat_records_file):
            with open(self.compat_records_file, "w", encoding="utf-8") as f:
                json.dump([], f, ensure_ascii=False, indent=2)