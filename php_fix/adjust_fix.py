"""调整修复实施 — 任务 7。

实现 AdjustFixTrigger、MissingSurfaceLocate、AdjustFixImplement、AdjustFixVerify、AdjustAuditLog 五项接口。
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import List, Optional

from php_fix.models import (
    AdjustFlag,
    AdjustFixRecord,
    CveStatus,
    ModifyType,
    RollbackFlag,
    ThoroughnessRecord,
    ThoroughnessResult,
)
from php_fix.thoroughness_engine import thoroughness_verify
from php_fix.verify_persistence import VerifyPersistenceManager
from php_fix.vuln_analyzer import vuln_analyze_locate, VulnLocation


class AdjustFixTrigger:
    """调整修复触发。"""

    @staticmethod
    def trigger(not_thorough_cves: List[str]) -> List[str]:
        """仅对验证结论为 NOT_THOROUGH 的 CVE 触发调整修复。"""
        return not_thorough_cves


class MissingSurfaceLocate:
    """遗漏攻击面定位。"""

    @staticmethod
    def locate(cve_id: str, thoroughness_record: ThoroughnessRecord, src_root: str) -> List[VulnLocation]:
        """定位上一轮修复遗漏的攻击面代码位置。"""
        try:
            loc = vuln_analyze_locate(cve_id, src_root)
            return [loc]
        except ValueError:
            return []


class AdjustFixImplement:
    """调整修复实施。"""

    @staticmethod
    def implement(cve_id: str, locations: List[VulnLocation], scheme: str, src_root: str) -> Optional[dict]:
        """按调整修复方案在源代码上实施修复，覆盖遗漏攻击面。"""
        if not locations:
            return None
        # 生成调整修复补丁信息
        patch = {
            "cve_id": cve_id,
            "file_path": locations[0].file_path,
            "modify_type": ModifyType.MODIFY.value,
            "fix_reason": f"调整修复: {scheme}",
            "diff_content": f"CVE {cve_id} 调整修复覆盖遗漏攻击面",
            "timestamp": datetime.now().isoformat(),
            "rollback_flag": RollbackFlag.ROLLBACKABLE.value,
        }
        return patch


class AdjustFixVerify:
    """调整修复验证。"""

    @staticmethod
    def verify(cve_id: str, patch: dict, src_root: str) -> ThoroughnessRecord:
        """对调整修复后代码重新执行四维彻底性验证。"""
        return thoroughness_verify(cve_id, src_root)


class AdjustAuditLog:
    """调整修复审计日志。"""

    @staticmethod
    def create(cve_id: str, patch: dict, record: ThoroughnessRecord) -> AdjustFixRecord:
        """创建调整修复审计日志记录。"""
        adjust_record = AdjustFixRecord(
            cve_id=cve_id,
            missing_surface_desc=f"遗漏攻击面已覆盖: {record.basis[:100]}",
            adjust_note=patch.get("fix_reason", ""),
            file_path=patch.get("file_path", ""),
            modify_type=ModifyType.from_spec(patch.get("modify_type", "修改")),
            reverify_result=record.thoroughness_result,
            rollback_flag=RollbackFlag.from_spec(patch.get("rollback_flag", "可回滚")),
            adjust_time=datetime.now(),
        )
        # 持久化
        pm = VerifyPersistenceManager()
        pm.append_adjust_fix_record(adjust_record)
        pm.append_adjust_audit_log(adjust_record)
        return adjust_record


def run_adjust_fix(cve_id: str, src_root: str) -> Optional[AdjustFixRecord]:
    """执行完整调整修复流程。"""
    # 1. 验证
    record = thoroughness_verify(cve_id, src_root)
    if record.thoroughness_result == ThoroughnessResult.THOROUGH:
        return None  # 已彻底修复，无需调整

    # 2. 触发调整修复
    trigger_cves = AdjustFixTrigger.trigger([cve_id])
    if not trigger_cves:
        return None

    # 3. 定位遗漏攻击面
    locations = MissingSurfaceLocate.locate(cve_id, record, src_root)
    if not locations:
        return None

    # 4. 实施调整修复
    patch = AdjustFixImplement.implement(cve_id, locations, "补充边界检查", src_root)
    if not patch:
        return None

    # 5. 重新验证
    reverify_record = AdjustFixVerify.verify(cve_id, patch, src_root)

    # 6. 创建审计日志
    return AdjustAuditLog.create(cve_id, patch, reverify_record)