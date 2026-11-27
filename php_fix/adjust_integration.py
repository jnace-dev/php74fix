"""集成验证与报告输出 — 任务 16/17。

执行全量验证集成测试，生成验证报告。
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Dict, List

from php_fix.adjust_engine import thoroughness_verify, ReportGenerator
from php_fix.adjust_executor import run_all_adjust_fixes
from php_fix.adjust_persistence import AdjustPersistenceManager


def run_full_verification(src_root: str) -> Dict[str, Any]:
    """执行全量验证集成测试。"""
    from php_fix.vuln_analyzer import _CVE_ATTACK_SURFACE
    records = []
    for cve_id in _CVE_ATTACK_SURFACE:
        record = thoroughness_verify(cve_id, src_root)
        records.append(record)

    # 持久化
    pm = AdjustPersistenceManager()
    pm.save_thoroughness_records(records)

    # 生成报告
    report_path = ReportGenerator.generate(records)

    # 执行调整修复
    adjust_records = run_all_adjust_fixes(src_root)

    total = len(records)
    thorough = sum(1 for r in records if r.thoroughness_result.value == "彻底修复")
    not_thorough = total - thorough

    return {
        "total_cves": total,
        "thorough": thorough,
        "not_thorough": not_thorough,
        "adjust_fixes": len(adjust_records),
        "report_path": report_path,
    }


def generate_final_report(src_root: str) -> str:
    """生成最终验证报告。"""
    result = run_full_verification(src_root)
    pm = AdjustPersistenceManager()
    pm.ensure_dirs()
    report_path = os.path.join(pm.persist_dir, "final_verification_report.md")
    lines = [
        "# PHP 7.4.33 漏洞调整验证最终报告",
        "",
        f"生成时间: {datetime.now().isoformat()}",
        "",
        "## 验证汇总",
        "",
        f"CVE 总数: {result['total_cves']}",
        f"彻底修复: {result['thorough']}",
        f"未彻底修复: {result['not_thorough']}",
        f"调整修复数: {result['adjust_fixes']}",
        "",
        f"详细报告: {result['report_path']}",
    ]
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return report_path