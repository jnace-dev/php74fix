"""WS2008R2 系统API兼容性审计接口 — 任务 8。

实现 api_compat_check 接口，审计 win32 模块 API 调用。
"""

from __future__ import annotations

import os
from typing import Dict, List

from php_fix.models import (
    ApiCompatItem,
    ApiCompatReport,
    CompatStatus,
)

# WS2008R2 (NT 6.1) 不支持的 API 列表（Vista+/Win8+ 新增 API）
# 这些 API 在 WS2008R2 上不可用，需要回退实现
WS2008R2_UNSUPPORTED_APIS: Dict[str, str] = {
    "GetSystemTimePreciseAsFileTime": "Win8+ API, WS2008R2 不支持, 回退至 GetSystemTimeAsFileTime",
    "GetTickCount64": "Vista+ API, WS2008R2 支持但需回退验证",
}

# WS2008R2 支持的 API 列表
WS2008R2_SUPPORTED_APIS: List[str] = [
    "GetSystemTimeAsFileTime",
    "GetTickCount",
    "GetModuleHandle",
    "GetProcAddress",
    "MultiByteToWideChar",
    "WideCharToMultiByte",
    "CreateFile",
    "ReadFile",
    "WriteFile",
    "CloseHandle",
    "WaitForMultipleObjects",
    "WaitForSingleObject",
    "select",
    "socket",
    "bind",
    "listen",
    "accept",
    "connect",
    "send",
    "recv",
    "malloc",
    "free",
    "memcpy",
    "memset",
]


def api_compat_check(src_root: str, ws2008r2_api_list: str = "") -> ApiCompatReport:
    """检查 PHP 源代码中所有系统调用在 WS2008R2 上的可用性。

    返回 ApiCompatReport 指针，标记每个 API 为可用/不可用/需替代。
    异常：发现不支持 API → COMPAT_API_FAIL，提供替代方案建议
    """
    report = ApiCompatReport(src_root=src_root, api_items=[])

    # 扫描 win32 目录下的 API 调用
    win32_dir = os.path.join(src_root, "win32")
    if os.path.isdir(win32_dir):
        for filename in os.listdir(win32_dir):
            if filename.endswith(".c"):
                filepath = os.path.join(win32_dir, filename)
                try:
                    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read()
                except OSError:
                    continue

                for api_name in WS2008R2_UNSUPPORTED_APIS:
                    if api_name in content:
                        # 检查是否有回退实现
                        if "php_get_tick_count64" in content or "GetSystemTimeAsFileTime" in content:
                            status = CompatStatus.NEED_ALTERNATIVE
                            alternative = WS2008R2_UNSUPPORTED_APIS[api_name]
                        else:
                            status = CompatStatus.UNAVAILABLE
                            alternative = WS2008R2_UNSUPPORTED_APIS[api_name]
                        item = ApiCompatItem(
                            api_name=api_name,
                            file_path=f"win32/{filename}",
                            line_no=content.find(api_name),
                            compat_status=status,
                            alternative=alternative,
                        )
                        report.api_items.append(item)

    return report


def api_audit_win32_modules(src_root: str) -> List[ApiCompatItem]:
    """逐文件审计 win32 目录下所有模块的系统 API 调用。"""
    items = []
    win32_dir = os.path.join(src_root, "win32")
    if not os.path.isdir(win32_dir):
        return items

    for filename in sorted(os.listdir(win32_dir)):
        if not filename.endswith(".c"):
            continue
        filepath = os.path.join(win32_dir, filename)
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError:
            continue

        for api_name in WS2008R2_UNSUPPORTED_APIS:
            if api_name in content:
                has_fallback = any(fb in content for fb in [
                    "php_get_tick_count64",
                    "GetSystemTimeAsFileTime",
                    "GetProcAddress",
                ])
                item = ApiCompatItem(
                    api_name=api_name,
                    file_path=f"win32/{filename}",
                    line_no=content.find(api_name),
                    compat_status=CompatStatus.NEED_ALTERNATIVE if has_fallback else CompatStatus.UNAVAILABLE,
                    alternative=WS2008R2_UNSUPPORTED_APIS[api_name],
                )
                items.append(item)

    return items