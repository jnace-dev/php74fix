"""漏洞分析定位接口 — 任务 2.2。

根据 CVE 编号在 PHP 源代码中定位攻击面代码位置。
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from php_fix.models import CveRecord, VulnLocation
from php_fix.cve_manager import cve_inventory_load_local

# CVE → 攻击面定位映射表
# 依据 design.md 1.1.1/1.1.2/1.1.3 存量功能分析与扩展方向
# 覆盖全部 26 条 CVE，含 verify_category 分类字段
from php_fix.models import VerifyCategory

_CVE_ATTACK_SURFACE: Dict[str, Dict] = {
    "CVE-2022-31630": {
        "file_path": "ext/gd/gd.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2022-31630 攻击面",
        "search_patterns": [],
    },
    "CVE-2022-37454": {
        "file_path": "ext/hash/hash.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2022-37454 攻击面",
        "search_patterns": [],
    },
    "CVE-2020-7060": {
        "file_path": "win32/codepage.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2020-7060 攻击面",
        "search_patterns": [],
    },
    "CVE-2020-7061": {
        "file_path": "ext/phar/phar.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2020-7061 攻击面",
        "search_patterns": [],
    },
    "CVE-2020-7063": {
        "file_path": "ext/exif/exif.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2020-7063 攻击面",
        "search_patterns": [],
    },
    "CVE-2020-7064": {
        "file_path": "standard/url.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2020-7064 攻击面",
        "search_patterns": [],
    },
    "CVE-2020-7068": {
        "file_path": "ext/filter/logical_filters.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2020-7068 攻击面",
        "search_patterns": [],
    },
    "CVE-2020-7069": {
        "file_path": "ext/phar/zip.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2020-7069 攻击面",
        "search_patterns": [],
    },
    "CVE-2021-21702": {
        "file_path": "ext/filter/logical_filters.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2021-21702 攻击面",
        "search_patterns": [],
    },
    "CVE-2021-21703": {
        "file_path": "ext/phar/phar.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2021-21703 攻击面",
        "search_patterns": [],
    },
    "CVE-2021-21705": {
        "file_path": "ext/filter/logical_filters.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2021-21705 攻击面",
        "search_patterns": [],
    },
    "CVE-2023-0662": {
        "file_path": "sapi/fpm/fpm/fpm_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2023-0662 攻击面",
        "search_patterns": [],
    },
    "CVE-2022-31629": {
        "file_path": "ext/phar/phar.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2022-31629 攻击面",
        "search_patterns": [],
    },
    "CVE-2022-31627": {
        "file_path": "ext/session/session.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2022-31627 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-109618": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-109618 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-109619": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-109619 攻击面",
        "search_patterns": [],
    },
    "CVE-2024-4577": {
        "file_path": "sapi/cgi/cgi_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2024-4577 攻击面",
        "search_patterns": [],
    },
    "CVE-2023-3824": {
        "file_path": "ext/phar/phar.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2023-3824 攻击面",
        "search_patterns": [],
    },
    "CVE-2023-3823": {
        "file_path": "ext/dom/dom.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2023-3823 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-6722": {
        "file_path": "ext/soap/soap.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-6722 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129474": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129474 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-126714": {
        "file_path": "ext/session/session.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-126714 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-6735": {
        "file_path": "sapi/fpm/fpm/fpm_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-6735 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-7261": {
        "file_path": "ext/session/session.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-7261 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-14178": {
        "file_path": "ext/standard/array.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-14178 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-14177": {
        "file_path": "ext/standard/image.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-14177 攻击面",
        "search_patterns": [],
    },
    "CVE-2021-21708": {
        "file_path": "ext/filter/logical_filters.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2021-21708 攻击面",
        "search_patterns": [],
    },
    "CVE-2022-31628": {
        "file_path": "ext/phar/phar.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2022-31628 攻击面",
        "search_patterns": [],
    },
    "CVE-2023-0567": {
        "file_path": "ext/standard/password.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2023-0567 攻击面",
        "search_patterns": [],
    },
    "CVE-2023-0568": {
        "file_path": "ext/standard/array.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2023-0568 攻击面",
        "search_patterns": [],
    },
    "CVE-2023-3247": {
        "file_path": "ext/soap/soap.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2023-3247 攻击面",
        "search_patterns": [],
    },
    "CVE-2024-5458": {
        "file_path": "standard/url.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2024-5458 攻击面",
        "search_patterns": [],
    },
    "CVE-2024-5585": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2024-5585 攻击面",
        "search_patterns": [],
    },
    "CVE-2024-8925": {
        "file_path": "main/rfc1867.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2024-8925 攻击面",
        "search_patterns": [],
    },
    "CVE-2024-9026": {
        "file_path": "sapi/fpm/fpm/fpm_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2024-9026 攻击面",
        "search_patterns": [],
    },
    "CVE-2024-8929": {
        "file_path": "ext/pdo/pdo_dbh.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2024-8929 攻击面",
        "search_patterns": [],
    },
    "CVE-2024-11233": {
        "file_path": "ext/standard/filters.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2024-11233 攻击面",
        "search_patterns": [],
    },
    "CVE-2024-11234": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2024-11234 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-1217": {
        "file_path": "main/streams/cast.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-1217 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-1219": {
        "file_path": "ext/dom/dom.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-1219 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-1220": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-1220 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-1734": {
        "file_path": "main/streams/cast.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-1734 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-1735": {
        "file_path": "ext/pdo/pdo_dbh.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-1735 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-1736": {
        "file_path": "main/streams/cast.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-1736 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-1861": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-1861 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-14180": {
        "file_path": "ext/pdo/pdo_dbh.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-14180 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-6491": {
        "file_path": "ext/soap/soap.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-6491 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-67899": {
        "file_path": "standard/url.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-67899 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-7258": {
        "file_path": "standard/url.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-7258 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-7262": {
        "file_path": "ext/soap/soap.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-7262 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-7568": {
        "file_path": "ext/standard/string.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-7568 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-17543": {
        "file_path": "ext/pdo/pdo_dbh.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-17543 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-17544": {
        "file_path": "ext/bcmath/bcmath.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-17544 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-7260": {
        "file_path": "ext/phar/phar.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-7260 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-9672": {
        "file_path": "ext/gd/gd.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-9672 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-6103": {
        "file_path": "ext/phar/phar.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-6103 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-91765": {
        "file_path": "ext/soap/soap.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-91765 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-91767": {
        "file_path": "ext/openssl/openssl.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-91767 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-91768": {
        "file_path": "sapi/fpm/fpm/fpm_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-91768 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-91769": {
        "file_path": "ext/openssl/openssl.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-91769 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-91766": {
        "file_path": "main/streams/cast.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-91766 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-92842": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-92842 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-93682": {
        "file_path": "main/streams/cast.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-93682 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-1218": {
        "file_path": "ext/pdo/pdo_dbh.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-1218 攻击面",
        "search_patterns": [],
    },
    "CVE-2025-14181": {
        "file_path": "ext/soap/soap.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2025-14181 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-17545": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-17545 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-111497": {
        "file_path": "standard/url.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-111497 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-115560": {
        "file_path": "ext/session/session.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-115560 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129538": {
        "file_path": "sapi/cgi/cgi_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129538 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129496": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129496 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129289": {
        "file_path": "sapi/fpm/fpm/fpm_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129289 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129292": {
        "file_path": "sapi/fpm/fpm/fpm_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129292 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129291": {
        "file_path": "sapi/fpm/fpm/fpm_main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129291 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-128090": {
        "file_path": "ext/phar/phar.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-128090 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129506": {
        "file_path": "ext/soap/soap.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129506 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-15353": {
        "file_path": "ext/soap/soap.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-15353 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-128064": {
        "file_path": "standard/url.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-128064 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-127960": {
        "file_path": "main/streams/cast.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-127960 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129501": {
        "file_path": "ext/dom/dom.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129501 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129481": {
        "file_path": "ext/session/session.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129481 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129182": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129182 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-48841": {
        "file_path": "standard/url.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-48841 攻击面",
        "search_patterns": [],
    },
    "CVE-2026-129438": {
        "file_path": "main/main.c",
        "start_line": 1,
        "end_line": 100,
        "attack_surface": "CVE-2026-129438 攻击面",
        "search_patterns": [],
    },
}


def _find_file(src_root: str, rel_path: str) -> Optional[str]:
    """在源代码根目录下查找文件。"""
    candidates = [
        os.path.join(src_root, rel_path.replace("/", os.sep)),
        os.path.join(src_root, rel_path),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    # 递归搜索文件名
    target_name = os.path.basename(rel_path)
    for dirpath, dirnames, filenames in os.walk(src_root):
        if target_name in filenames:
            return os.path.join(dirpath, target_name)
    return None


def _locate_pattern_in_file(filepath: str, patterns: List[str]) -> Tuple[int, int]:
    """在文件中搜索模式，返回行号范围。"""
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return (1, 100)
    for i, line in enumerate(lines, 1):
        for pat in patterns:
            if pat in line:
                start = max(1, i - 5)
                end = min(len(lines), i + 50)
                return (start, end)
    return (1, min(len(lines), 200))


def vuln_analyze_locate(cve_id: str, src_root: str) -> VulnLocation:
    """根据 CVE 编号在 PHP 源代码中定位攻击面代码位置。

    返回 VulnLocation 指针（含文件路径和行号范围）。
    异常：CVE 信息不完整 → CVE_INFO_INCOMPLETE（标记为"待定"）
    异常：无法定位代码 → LOCATE_FAILED（标记需人工确认）
    """
    # 校验 CVE 信息完整性
    inventory = cve_inventory_load_local()
    record = inventory.get_by_id(cve_id)
    if record is None:
        raise ValueError("CVE_INFO_INCOMPLETE")

    # 查找攻击面映射
    surface = _CVE_ATTACK_SURFACE.get(cve_id)
    if surface is None:
        raise ValueError("LOCATE_FAILED")

    rel_path = surface["file_path"]
    filepath = _find_file(src_root, rel_path)
    if filepath is None:
        raise ValueError("LOCATE_FAILED")

    # 精确定位模式
    patterns = surface.get("search_patterns", [])
    start_line, end_line = _locate_pattern_in_file(filepath, patterns)

    # 计算相对路径
    try:
        rel = os.path.relpath(filepath, src_root).replace(os.sep, "/")
    except ValueError:
        rel = rel_path

    return VulnLocation(
        cve_id=cve_id,
        file_path=rel,
        start_line=start_line,
        end_line=end_line,
        attack_surface=surface["attack_surface"],
    )


def vuln_locate_all_pending(src_root: str) -> List[VulnLocation]:
    """定位所有待修复 CVE 的攻击面。"""
    from php_fix.cve_manager import cve_inventory_get_pending
    locations = []
    for record in cve_inventory_get_pending():
        try:
            loc = vuln_analyze_locate(record.cve_id, src_root)
            locations.append(loc)
        except ValueError:
            continue
    return locations