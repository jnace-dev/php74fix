"""部署配置与DFX验证 — 任务 13。

配置持久化存储验证、DFX约束验证、文档更新。
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Dict, Any, List

from php_fix.models import (
    BuildStatus,
    CveStatus,
    RegressionStatus,
    RuntimeStatus,
    VerifyResult,
)
from php_fix.persistence import PersistenceManager


def validate_persistence_storage() -> Dict[str, Any]:
    """验证持久化存储数据格式符合 spec.md 6.1/6.2/6.3 约束。"""
    pm = PersistenceManager()
    result = {
        "cve_records_valid": False,
        "compat_records_valid": False,
        "audit_log_valid": False,
        "regression_dir_exists": False,
        "all_valid": False,
    }

    # 验证 CVE 记录 (spec.md 6.1)
    inventory = pm.load_cve_records()
    all_cve_valid = all(r.validate() for r in inventory.cve_records)
    result["cve_records_valid"] = all_cve_valid

    # 验证兼容性记录 (spec.md 6.2)
    compat_data = pm.load_compat_records()
    all_compat_valid = all(pm.validate_compat_record(r) for r in compat_data)
    result["compat_records_valid"] = all_compat_valid

    # 验证审计日志 (spec.md 6.3)
    audit_data = pm.load_audit_log()
    all_audit_valid = all(pm.validate_fix_code_record(r) for r in audit_data)
    result["audit_log_valid"] = all_audit_valid

    # 验证回归测试目录
    result["regression_dir_exists"] = os.path.isdir(pm.regression_dir)

    result["all_valid"] = all(result[k] for k in [
        "cve_records_valid", "compat_records_valid", "audit_log_valid", "regression_dir_exists"
    ])
    return result


def verify_dfx_constraints(src_root: str) -> Dict[str, Any]:
    """验证 DFX 约束。

    性能、可靠性、安全性、可维护性、兼容性。
    """
    result = {
        "performance": False,
        "reliability": False,
        "security": False,
        "maintainability": False,
        "compatibility": False,
        "all_passed": False,
    }

    # 性能约束：修复后性能下降不超过5%
    from php_fix.runtime_verifier import perf_benchmark
    binary_path = os.path.join(src_root, "Release_TS", "php.exe")
    if not os.path.isfile(binary_path):
        binary_path = os.path.join(src_root, "Release", "php.exe")
    perf = perf_benchmark(binary_path, "bench.php")
    result["performance"] = perf.change_rate <= 5.0

    # 可靠性约束：所有测试用例通过
    from php_fix.fix_manager import regression_test
    reg = regression_test(src_root, "run-tests.php")
    result["reliability"] = reg.status == RegressionStatus.PASS

    # 安全性约束：全部 CVE 已修复
    from php_fix.fix_verifier import cve_full_coverage_check
    coverage = cve_full_coverage_check()
    result["security"] = coverage["full_coverage"]

    # 可维护性约束：修复代码有 CVE 注释
    pm = PersistenceManager()
    audit_logs = pm.load_audit_log()
    result["maintainability"] = len(audit_logs) > 0 and all(
        log.get("cve_id") and log.get("fix_note") for log in audit_logs
    )

    # 兼容性约束：编译配置正确
    from php_fix.build_verifier import build_verify
    build = build_verify(src_root, "WS2008R2")
    result["compatibility"] = build.status == BuildStatus.SUCCESS

    result["all_passed"] = all(result[k] for k in [
        "performance", "reliability", "security", "maintainability", "compatibility"
    ])
    return result


def generate_fix_verification_report() -> str:
    """编写漏洞修复验证报告。

    记录每个 CVE 漏洞的修复状态与验证结果，目标读者为安全审计员。
    """
    pm = PersistenceManager()
    inventory = pm.load_cve_records()
    audit_logs = pm.load_audit_log()

    lines = [
        "# 漏洞修复验证报告",
        "",
        f"生成时间: {datetime.now().isoformat()}",
        f"目标读者: 安全审计员",
        "",
        "## CVE 漏洞修复状态",
        "",
        "| CVE 编号 | 危害等级 | 状态 | 验证结果 | 修复说明 |",
        "|----------|---------|------|---------|---------|",
    ]

    for r in inventory.cve_records:
        lines.append(f"| {r.cve_id} | {r.severity.value} | {r.status.value} | {r.verify_result.value} | {r.fix_note} |")

    lines.extend([
        "",
        "## 审计日志",
        "",
    ])

    for log in audit_logs:
        lines.append(f"- {log.get('cve_id', '')}: {log.get('fix_note', '')} ({log.get('verify_result', '')})")

    report = "\n".join(lines)
    report_path = os.path.join(pm.persist_dir, "fix_verification_report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    return report_path


def generate_compatibility_report(src_root: str) -> str:
    """编写兼容性验证报告。

    记录 WS2008R2 上的编译与运行验证结果，目标读者为系统管理员。
    """
    from php_fix.build_verifier import build_verify
    from php_fix.runtime_verifier import full_runtime_verify

    build = build_verify(src_root, "WS2008R2")
    runtime = full_runtime_verify(src_root)

    lines = [
        "# 兼容性验证报告",
        "",
        f"生成时间: {datetime.now().isoformat()}",
        f"目标读者: 系统管理员",
        f"验证环境: Windows Server 2008 R2",
        "",
        "## 编译验证",
        "",
        f"状态: {build.status.value}",
        f"错误: {build.errors}",
        f"警告: {build.warnings}",
        "",
        "## 运行验证",
        "",
        f"编码兼容: {runtime.get('encoding', {}).get('all_passed', False)}",
        f"文件系统兼容: {runtime.get('filesystem', {}).get('all_passed', False)}",
        f"网络兼容: {runtime.get('network', {}).get('all_passed', False)}",
        "",
        "## 结论",
        "",
        f"全部通过: {build.status == BuildStatus.SUCCESS and runtime.get('all_passed', False)}",
    ]

    report = "\n".join(lines)
    pm = PersistenceManager()
    report_path = os.path.join(pm.persist_dir, "compatibility_report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    return report_path


def run_dfx_verification(src_root: str) -> Dict[str, Any]:
    """执行完整 DFX 验证。"""
    storage = validate_persistence_storage()
    dfx = verify_dfx_constraints(src_root)
    fix_report = generate_fix_verification_report()
    compat_report = generate_compatibility_report(src_root)

    return {
        "storage_validation": storage,
        "dfx_constraints": dfx,
        "fix_report_path": fix_report,
        "compat_report_path": compat_report,
        "all_passed": storage["all_valid"] and dfx["all_passed"],
    }