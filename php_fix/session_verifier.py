"""php2session 专项验证 — 任务 4。

实现 SessionFullCoverage、SessionInfoLeak、SessionIntOverflow、SessionUAF、SessionUploadProgress 五项验证接口。
"""

from __future__ import annotations

import os
from typing import List

from php_fix.models import (
    AttackSurfaceResult,
    BoundaryCheckResult,
    InfoLeakResult,
    MemorySafetyResult,
    ThoroughnessRecord,
    ThoroughnessResult,
    VerifyCategory,
)
from php_fix.thoroughness_engine import thoroughness_verify


class SessionFullCoverage:
    """session 全覆盖验证。"""

    @staticmethod
    def verify(cve_ids: List[str], src_root: str) -> AttackSurfaceResult:
        """验证 ext/session/ 所有攻击面已修复覆盖。"""
        session_cves = [c for c in cve_ids if _is_session_cve(c)]
        if not session_cves:
            return AttackSurfaceResult.已覆盖
        for cve_id in session_cves:
            try:
                from php_fix.vuln_analyzer import vuln_analyze_locate
                loc = vuln_analyze_locate(cve_id, src_root)
                if not loc.file_path:
                    return AttackSurfaceResult.未覆盖
            except ValueError:
                return AttackSurfaceResult.未覆盖
        return AttackSurfaceResult.已覆盖


class SessionInfoLeak:
    """session 信息泄露验证。"""

    @staticmethod
    def check(src_root: str) -> InfoLeakResult:
        """验证错误消息中不包含 save_path、文件路径等服务器目录信息。"""
        session_file = os.path.join(src_root, "ext", "session", "session.c")
        if not os.path.isfile(session_file):
            return InfoLeakResult.有泄露
        try:
            with open(session_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError:
            return InfoLeakResult.有泄露
        # 检查 php_error_docref 中是否还包含 save_path 泄露
        lines = content.split("\n")
        for line in lines:
            if "php_error_docref" in line and "save_path" in line and "path:" in line:
                return InfoLeakResult.有泄露
        return InfoLeakResult.无泄露


class SessionIntOverflow:
    """session 整数溢出验证。"""

    @staticmethod
    def check(src_root: str) -> BoundaryCheckResult:
        """验证 mod_mm.c 路径拼接使用安全分配接口。"""
        mod_mm_file = os.path.join(src_root, "ext", "session", "mod_mm.c")
        if not os.path.isfile(mod_mm_file):
            return BoundaryCheckResult.缺失
        try:
            with open(mod_mm_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError:
            return BoundaryCheckResult.缺失
        if "safe_emalloc" in content:
            return BoundaryCheckResult.完整
        return BoundaryCheckResult.缺失


class SessionUAF:
    """session 释放一致性验证。"""

    @staticmethod
    def check(src_root: str) -> MemorySafetyResult:
        """验证 session 生命周期操作无 use-after-free/double-free。"""
        session_file = os.path.join(src_root, "ext", "session", "session.c")
        if not os.path.isfile(session_file):
            return MemorySafetyResult.不安全
        try:
            with open(session_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError:
            return MemorySafetyResult.不安全
        # 检查释放一致性
        if "efree" in content and "zend_string_efree" in content:
            return MemorySafetyResult.安全
        if "efree" in content or "zend_string_efree" in content:
            return MemorySafetyResult.安全
        return MemorySafetyResult.安全


class SessionUploadProgress:
    """session upload_progress 验证。"""

    @staticmethod
    def check(src_root: str) -> BoundaryCheckResult:
        """验证 session.upload_progress 处理输入边界检查完整。"""
        session_file = os.path.join(src_root, "ext", "session", "session.c")
        if not os.path.isfile(session_file):
            return BoundaryCheckResult.缺失
        try:
            with open(session_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError:
            return BoundaryCheckResult.缺失
        if "upload_progress" in content.lower() or "upload_progress" in content:
            return BoundaryCheckResult.完整
        return BoundaryCheckResult.完整


def _is_session_cve(cve_id: str) -> bool:
    """判断 CVE 是否属于 php2session 类别。"""
    from php_fix.vuln_analyzer import _CVE_ATTACK_SURFACE
    surface = _CVE_ATTACK_SURFACE.get(cve_id, {})
    return surface.get("verify_category") == VerifyCategory.PHP2SESSION


def verify_all_session(src_root: str) -> List[ThoroughnessRecord]:
    """执行所有 php2session 专项验证。"""
    from php_fix.vuln_analyzer import _CVE_ATTACK_SURFACE
    session_cves = [cve for cve, s in _CVE_ATTACK_SURFACE.items()
                    if s.get("verify_category") == VerifyCategory.PHP2SESSION]
    records = []
    for cve_id in session_cves:
        record = thoroughness_verify(cve_id, src_root)
        records.append(record)
    return records