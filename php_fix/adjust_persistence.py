"""持久化管理模块 — 任务 15。

扩展 VerifyPersistenceManager 支持所有验证持久化文件。
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from php_fix.models import AdjustFixRecord, ThoroughnessRecord

VERIFY_PERSIST_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    ".codeartsdoer",
    "specs",
    "vuln_adjust_verify",
)


class AdjustPersistenceManager:
    """调整验证持久化管理器。"""

    def __init__(self, persist_dir: str = VERIFY_PERSIST_DIR) -> None:
        self.persist_dir = persist_dir
        self.thoroughness_file = os.path.join(persist_dir, "thoroughness_records.json")
        self.adjust_file = os.path.join(persist_dir, "adjust_fix_records.json")
        self.audit_file = os.path.join(persist_dir, "adjust_audit_log.json")
        self.compat_file = os.path.join(persist_dir, "compatibility_records.json")
        self.backport_file = os.path.join(persist_dir, "backport_check.json")
        self.cve_file = os.path.join(persist_dir, "cve_records.json")
        self.regression_dir = os.path.join(persist_dir, "regression")

    def ensure_dirs(self) -> None:
        os.makedirs(self.persist_dir, exist_ok=True)
        os.makedirs(self.regression_dir, exist_ok=True)

    def save_thoroughness_records(self, records: List[ThoroughnessRecord]) -> None:
        self.ensure_dirs()
        data = [r.to_dict() for r in records]
        with open(self.thoroughness_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def load_thoroughness_records(self) -> List[Dict[str, Any]]:
        if not os.path.isfile(self.thoroughness_file):
            return []
        with open(self.thoroughness_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def append_adjust_fix_record(self, record: AdjustFixRecord) -> None:
        self.ensure_dirs()
        data = self.load_adjust_fix_records()
        data.append(record.to_dict())
        with open(self.adjust_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def load_adjust_fix_records(self) -> List[Dict[str, Any]]:
        if not os.path.isfile(self.adjust_file):
            return []
        with open(self.adjust_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def append_adjust_audit_log(self, record: AdjustFixRecord) -> None:
        self.ensure_dirs()
        data = self.load_adjust_audit_log()
        data.append(record.to_dict())
        with open(self.audit_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def load_adjust_audit_log(self) -> List[Dict[str, Any]]:
        if not os.path.isfile(self.audit_file):
            return []
        with open(self.audit_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def save_backport_check(self, data: List[Dict[str, Any]]) -> None:
        self.ensure_dirs()
        with open(self.backport_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def save_cve_records(self, data: Dict[str, Any]) -> None:
        self.ensure_dirs()
        with open(self.cve_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)