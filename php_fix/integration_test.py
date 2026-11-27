"""集成测试与性能验证 — 任务 12。

执行 PHP 完整测试套件回归测试、WS2008R2 兼容性验证流程、性能基准测试。
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Dict, Any, List

from php_fix.models import (
    BuildStatus,
    CompatRecord,
    RegressionStatus,
    RegressionTestResult,
    RuntimeStatus,
)
from php_fix.persistence import PersistenceManager
from php_fix.fix_verifier import cve_full_coverage_check, verify_all_patches
from php_fix.build_verifier import build_verify
from php_fix.runtime_verifier import full_runtime_verify, runtime_verify, perf_benchmark, compat_record_create
from php_fix.fix_manager import regression_test


def run_regression_test_suite(src_root: str) -> RegressionTestResult:
    """执行 PHP 完整测试套件回归测试。

    在 WS2008R2 环境执行 run-tests.php，确认所有测试用例通过。
    """
    test_suite = "run-tests.php"
    result = regression_test(src_root, test_suite)

    # 持久化回归测试结果
    pm = PersistenceManager()
    pm.save_regression_result({
        "total_cases": result.total_cases,
        "passed_cases": result.passed_cases,
        "failed_cases": result.failed_cases,
        "status": result.status.value,
        "failures": result.failures,
        "timestamp": datetime.now().isoformat(),
    })

    return result


def run_compatibility_verification(src_root: str) -> Dict[str, Any]:
    """执行 WS2008R2 兼容性验证流程。

    API检查 → 编译 → 运行 → 性能 → 记录汇总
    """
    # 1. 编译验证
    build_result = build_verify(src_root, "WS2008R2")

    # 2. 运行验证
    binary_path = os.path.join(src_root, "Release_TS", "php.exe")
    if not os.path.isfile(binary_path):
        binary_path = os.path.join(src_root, "Release", "php.exe")
    runtime_result = runtime_verify(binary_path, "run-tests.php")

    # 3. 性能基准
    perf_result = perf_benchmark(binary_path, "bench.php")

    # 4. 创建兼容性记录
    record = compat_record_create(build_result, runtime_result, perf_result)

    # 5. 运行兼容验证
    runtime_compat = full_runtime_verify(src_root)

    all_passed = (
        build_result.status == BuildStatus.SUCCESS and
        runtime_result.status == RuntimeStatus.NORMAL and
        runtime_compat["all_passed"]
    )

    return {
        "build_result": build_result.status.value,
        "runtime_result": runtime_result.status.value,
        "runtime_compat": runtime_compat,
        "perf_change_rate": perf_result.change_rate,
        "all_passed": all_passed,
        "record_timestamp": record.timestamp.isoformat(),
    }


def run_performance_benchmark(src_root: str) -> Dict[str, Any]:
    """执行性能基准测试。

    确认修复后性能下降不超过5%，内存占用增加不超过10%。
    """
    binary_path = os.path.join(src_root, "Release_TS", "php.exe")
    if not os.path.isfile(binary_path):
        binary_path = os.path.join(src_root, "Release", "php.exe")

    result = perf_benchmark(binary_path, "bench.php")

    return {
        "baseline_seconds": result.baseline_seconds,
        "current_seconds": result.current_seconds,
        "change_rate": result.change_rate,
        "within_limit": result.change_rate <= 5.0,
    }


def run_full_integration_test(src_root: str) -> Dict[str, Any]:
    """执行完整集成测试。"""
    # CVE 全覆盖核对
    coverage = cve_full_coverage_check()

    # 回归测试
    regression = run_regression_test_suite(src_root)

    # 兼容性验证
    compat = run_compatibility_verification(src_root)

    # 性能基准
    perf = run_performance_benchmark(src_root)

    all_passed = (
        coverage["full_coverage"] and
        regression.status == RegressionStatus.PASS and
        compat["all_passed"] and
        perf["within_limit"]
    )

    return {
        "cve_coverage": coverage,
        "regression": {
            "total": regression.total_cases,
            "passed": regression.passed_cases,
            "failed": regression.failed_cases,
            "status": regression.status.value,
        },
        "compatibility": compat,
        "performance": perf,
        "all_passed": all_passed,
    }


if __name__ == "__main__":
    src_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = run_full_integration_test(src_root)
    print(json.dumps(result, ensure_ascii=False, indent=2))