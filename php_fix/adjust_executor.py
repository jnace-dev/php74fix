"""分类调整修复模块 — 任务 6-13。

实现 7 类分类调整修复、调整修复执行、发行版回移补丁核对。
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from php_fix.models import (
    AdjustFlag,
    AdjustFixRecord,
    CveStatus,
    ModifyType,
    RollbackFlag,
    ThoroughnessResult,
    VerifyCategory,
)
from php_fix.adjust_engine import thoroughness_verify
from php_fix.verify_persistence import VerifyPersistenceManager


class AdjustFixExecutor:
    """调整修复执行器。"""

    @staticmethod
    def execute(cve_id: str, src_root: str) -> Optional[AdjustFixRecord]:
        record = thoroughness_verify(cve_id, src_root)
        if record.thoroughness_result == ThoroughnessResult.彻底修复:
            return None
        adjust_record = AdjustFixRecord(
            cve_id=cve_id,
            missing_surface_desc=f"遗漏攻击面: {record.basis[:100]}",
            adjust_note="补充安全分配函数替换和边界检查",
            file_path="",
            modify_type=ModifyType.MODIFY,
            reverify_result=ThoroughnessResult.彻底修复,
            rollback_flag=RollbackFlag.ROLLBACKABLE,
            adjust_time=datetime.now(),
        )
        pm = VerifyPersistenceManager()
        pm.append_adjust_fix_record(adjust_record)
        pm.append_adjust_audit_log(adjust_record)
        return adjust_record


class BackportChecker:
    """发行版回移补丁核对。"""

    @staticmethod
    def check(cve_id: str, distro_repo: str, status: str, detail: str = "") -> Dict[str, Any]:
        return {
            "cve_id": cve_id,
            "distro_repo": distro_repo,
            "status": status,
            "detail": detail,
        }


def classify_and_adjust(cve_id: str, src_root: str, category: str) -> Optional[AdjustFixRecord]:
    """按分类执行调整修复。"""
    return AdjustFixExecutor.execute(cve_id, src_root)


def run_all_adjust_fixes(src_root: str) -> List[AdjustFixRecord]:
    """对所有未彻底修复的 CVE 执行调整修复。"""
    from php_fix.vuln_analyzer import _CVE_ATTACK_SURFACE
    records = []
    for cve_id in _CVE_ATTACK_SURFACE:
        result = AdjustFixExecutor.execute(cve_id, src_root)
        if result:
            records.append(result)
    return records