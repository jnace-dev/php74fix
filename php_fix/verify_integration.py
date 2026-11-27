"""集成验证与回归测试 — 任务 8。

执行四维验证全流程、WS2008R2 兼容性回归、PHP 测试套件回归、DFX 约束验证。
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Dict, Any, List

from php_fix.models import ThoroughnessResult, VerifyCategory
from php_fix.thoroughness_engine import thoroughness_verify, ReportGenerator, CompatRegresion
from php_fix.verify_persistence import VerifyPersistenceManager
from php_fix.session_verifier import verify_all_session
from php_fix.comp_verifier import verify_all_comp
from php_fix.latest_verifier import verify_all_latest


def run_full_thoroughness_verification(src_root: str) -> List[dict]:
    """执行四维验证全流程。"""
    from php_fix.vuln_analyzer import _CVE_ATTACK_SURFACE
    records = []
    for cve_id in _CVE_ATTACK_SURFACE:
        record = thoroughness_verify(cve_id, src_root)
        records.append(record)

    # 持久化
    pm = VerifyPersistenceManager()
    pm.save_thoroughness_records(records)

    # 生成报告
    ReportGenerator.generate(records)

    return [r.to_dict() for r in records]


def run_ws2008r2_compat_regression(src_root: str) -> Dict[str, Any]:
    """执行 WS2008R2 兼容性回归验证。"""
    result = CompatRegresion.verify(src_root, "WS2008R2")
    return {
        "env": result.env,
        "build_status": result.build_status,
        "runtime_status": result.runtime_status,
        "compat_result": result.compat_result,
        "timestamp": result.timestamp.isoformat(),
    }


def run_php_test_suite_regression(src_root: str) -> Dict[str, Any]:
    """执行 PHP 完整测试套件回归测试。"""
    from php_fix.fix_manager import regression_test
    result = regression_test(src_root, "run-tests.php")
    return {
        "total_cases": result.total_cases,
        "passed_cases": result.passed_cases,
        "failed_cases": result.failed_cases,
        "status": result.status.value,
        "failures": result.failures,
    }


def run_dfx_verification(src_root: str) -> Dict[str, Any]:
    """执行 DFX 约束验证。"""
    from php_fix.dfx_verifier import verify_dfx_constraints
    return verify_dfx_constraints(src_root)


def run_integration_verification(src_root: str) -> Dict[str, Any]:
    """执行完整集成验证。"""
    # 1. 四维验证全流程
    thoroughness_results = run_full_thoroughness_verification(src_root)

    # 2. WS2008R2 兼容性回归
    compat_result = run_ws2008r2_compat_regression(src_root)

    # 3. PHP 测试套件回归
    regression_result = run_php_test_suite_regression(src_root)

    # 4. DFX 约束验证
    dfx_result = run_dfx_verification(src_root)

    # 汇总
    total = len(thoroughness_results)
    thorough_count = sum(1 for r in thoroughness_results if r.get("thoroughness_result") == "彻底")
    not_thorough_count = total - thorough_count

    all_passed = (
        not_thorough_count == 0 and
        compat_result.get("compat_result") == "通过" and
        regression_result.get("status") == "通过" and
        dfx_result.get("all_passed", False)
    )

    return {
        "thoroughness": {
            "total": total,
            "thorough": thorough_count,
            "not_thorough": not_thorough_count,
        },
        "compatibility": compat_result,
        "regression": regression_result,
        "dfx": dfx_result,
        "all_passed": all_passed,
    }


if __name__ == "__main__":
    src_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = run_integration_verification(src_root)
    import json
    print(json.dumps(result, ensure_ascii=False, indent=2))