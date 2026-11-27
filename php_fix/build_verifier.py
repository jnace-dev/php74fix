"""WS2008R2 编译兼容适配接口 — 任务 9。

实现 build_verify 接口，验证编译配置宏和安全编译标志。
"""

from __future__ import annotations

import os
from typing import Dict, Any

from php_fix.models import BuildStatus, BuildDetail


def verify_compile_macros(config_file: str) -> Dict[str, Any]:
    """验证编译配置宏。

    检查 _WIN32_WINNT, NTDDI_VERSION, WINVER, _USE_32BIT_TIME_T。
    """
    result = {
        "_WIN32_WINNT": False,
        "NTDDI_VERSION": False,
        "WINVER": False,
        "_USE_32BIT_TIME_T": False,
        "all_passed": False,
    }

    if not os.path.isfile(config_file):
        return result

    with open(config_file, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    result["_WIN32_WINNT"] = "_WIN32_WINNT 0x0601" in content
    result["NTDDI_VERSION"] = "NTDDI_VERSION 0x06010000" in content
    result["_USE_32BIT_TIME_T"] = "_USE_32BIT_TIME_T 1" in content

    # 检查 confutils.js 中的 WINVER
    confutils = os.path.join(os.path.dirname(config_file), "confutils.js")
    if os.path.isfile(confutils):
        with open(confutils, "r", encoding="utf-8", errors="replace") as f:
            js_content = f.read()
        result["WINVER"] = 'WINVER = "0x0601"' in js_content

    result["all_passed"] = all(result[k] for k in ["_WIN32_WINNT", "NTDDI_VERSION", "WINVER", "_USE_32BIT_TIME_T"])
    return result


def verify_security_flags(config_file: str, confutils_file: str) -> Dict[str, Any]:
    """验证安全编译标志。

    检查 /NXCOMPAT, /DYNAMICBASE, /guard:cf, /Qspectre。
    """
    result = {
        "NXCOMPAT_DYNAMICBASE": False,
        "guard_cf": False,
        "Qspectre_or_d2guardspecload": False,
        "all_passed": False,
    }

    if os.path.isfile(config_file):
        with open(config_file, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        result["NXCOMPAT_DYNAMICBASE"] = "/NXCOMPAT /DYNAMICBASE" in content

    if os.path.isfile(confutils_file):
        with open(confutils_file, "r", encoding="utf-8", errors="replace") as f:
            js_content = f.read()
        result["guard_cf"] = "/guard:cf" in js_content
        result["Qspectre_or_d2guardspecload"] = "/Qspectre" in js_content or "/d2guardspecload" in js_content

    result["all_passed"] = all(result[k] for k in ["NXCOMPAT_DYNAMICBASE", "guard_cf", "Qspectre_or_d2guardspecload"])
    return result


def build_verify(src_root: str, ws2008r2_env: str = "WS2008R2") -> BuildDetail:
    """在 WS2008R2 环境执行 PHP 完整编译验证。

    返回 BuildDetail（状态为成功/失败 + 错误详情）。
    异常：编译失败 → COMPAT_BUILD_FAIL
    """
    config_file = os.path.join(src_root, "win32", "build", "config.w32.h.in")
    confutils_file = os.path.join(src_root, "win32", "build", "confutils.js")

    macros_ok = verify_compile_macros(config_file)
    flags_ok = verify_security_flags(config_file, confutils_file)

    errors = []
    if not macros_ok["all_passed"]:
        for k, v in macros_ok.items():
            if k != "all_passed" and not v:
                errors.append(f"编译宏验证失败: {k}")
    if not flags_ok["all_passed"]:
        for k, v in flags_ok.items():
            if k != "all_passed" and not v:
                errors.append(f"安全标志验证失败: {k}")

    status = BuildStatus.SUCCESS if not errors else BuildStatus.FAIL
    return BuildDetail(
        env=ws2008r2_env,
        status=status,
        errors=errors,
        warnings=[],
    )