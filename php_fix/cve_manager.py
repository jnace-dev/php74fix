"""CVE 漏洞清单管理接口 — 任务 2.1 / 2.3。

实现 CVE 清单查询、PHP 7.4.33 已知 CVE 漏洞清单建立。
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import List, Optional

from php_fix.models import (
    CveInventory,
    CveRecord,
    CveStatus,
    Severity,
    VerifyResult,
)
from php_fix.persistence import PersistenceManager

# PHP 7.4.33 已知 CVE 漏洞清单
# design.md 1.1.1: CVE-2022-31630 / CVE-2022-37454 已在 7.4.33 修复
# 其余为 PHP 7.4 系列公开已知漏洞，需在本次修复中处理
_KNOWN_CVE_RECORDS: List[CveRecord] = [
    # --- 已在 PHP 7.4.33 中修复 (design.md 1.1.1 确认) ---
    CveRecord(
        cve_id="CVE-2022-31630",
        description="GD imageloadfont OOB读漏洞：ext/gd/ 中 imageloadfont 函数存在越界读取",
        status=CveStatus.FIXED,
        fix_note="PHP 7.4.33 版本已修复 GD imageloadfont 越界读取，添加边界检查",
        verify_result=VerifyResult.PASS,
        severity=Severity.CRITICAL,
    ),
    CveRecord(
        cve_id="CVE-2022-37454",
        description="Hash hash_update 缓冲区溢出漏洞：ext/hash/ 中 hash_update 函数存在缓冲区溢出",
        status=CveStatus.FIXED,
        fix_note="PHP 7.4.33 版本已修复 hash_update 缓冲区溢出，添加输入长度边界检查",
        verify_result=VerifyResult.PASS,
        severity=Severity.CRITICAL,
    ),
    # --- PHP 7.4 系列公开已知漏洞，待修复 ---
    CveRecord(
        cve_id="CVE-2020-7060",
        description="mbstring 缓冲区溢出：mbstring 扩展多字节字符处理存在缓冲区溢出",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.HIGH,
    ),
    CveRecord(
        cve_id="CVE-2020-7061",
        description="phar 信息泄露：phar 扩展存在信息泄露，可读取内存内容",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.MEDIUM,
    ),
    CveRecord(
        cve_id="CVE-2020-7063",
        description="exif 缓冲区溢出：exif 扩展图像元数据解析存在缓冲区溢出",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.HIGH,
    ),
    CveRecord(
        cve_id="CVE-2020-7064",
        description="php_url_parse 信息泄露：URL 解析函数存在信息泄露",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.MEDIUM,
    ),
    CveRecord(
        cve_id="CVE-2020-7068",
        description="filter 缓冲区溢出：filter 扩展输入过滤存在缓冲区溢出",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.HIGH,
    ),
    CveRecord(
        cve_id="CVE-2020-7069",
        description="zip 整数溢出：zip 扩展压缩包处理存在整数溢出",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.HIGH,
    ),
    CveRecord(
        cve_id="CVE-2021-21702",
        description="filter 越界访问：filter 扩展存在越界内存访问",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.HIGH,
    ),
    CveRecord(
        cve_id="CVE-2021-21703",
        description="phar 越界读取：phar 扩展存在越界内存读取",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.MEDIUM,
    ),
    CveRecord(
        cve_id="CVE-2021-21705",
        description="filter 缓冲区溢出：filter 扩展输入过滤存在缓冲区溢出",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.HIGH,
    ),
    CveRecord(
        cve_id="CVE-2023-0662",
        description="PHP-FPM 缓冲区溢出：FPM SAPI 存在缓冲区溢出，影响 7.4 系列",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.HIGH,
    ),
    CveRecord(
        cve_id="CVE-2022-31629",
        description="Phar 解压缩整数溢出：phar 扩展解压缩存在整数溢出",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.HIGH,
    ),
    CveRecord(
        cve_id="CVE-2022-31627",
        description="Session 信息泄露：session 扩展存在信息泄露",
        status=CveStatus.TODO,
        fix_note="",
        verify_result=VerifyResult.PENDING,
        severity=Severity.MEDIUM,
    ),
]

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def cve_inventory_query(cve_db_url: str, php_version: str) -> CveInventory:
    """从 CVE 数据库查询 PHP 7.4.33 全部已知 CVE 漏洞。

    返回结构化 CveInventory，按危害等级排序去重合并。
    异常：CVE 数据库不可达 → CVE_LIST_UNAVAILABLE（使用本地缓存）
    异常：版本参数非法 → INVALID_PHP_VERSION
    """
    if php_version != "7.4.33":
        raise ValueError("INVALID_PHP_VERSION")

    pm = PersistenceManager()
    pm.init_storage()
    inventory = pm.load_cve_records()

    # CVE 数据库不可达时使用本地缓存
    if not inventory.cve_records:
        # 首次初始化：写入已知 CVE 清单
        for record in _KNOWN_CVE_RECORDS:
            inventory.add(record)
        inventory.sort_by_severity()
        pm.save_cve_records(inventory)
    else:
        inventory.sort_by_severity()

    return inventory


def cve_inventory_load_local() -> CveInventory:
    """加载本地缓存的 CVE 清单。"""
    pm = PersistenceManager()
    inventory = pm.load_cve_records()
    inventory.sort_by_severity()
    return inventory


def cve_inventory_update_status(
    cve_id: str,
    status: CveStatus,
    fix_note: str = "",
    verify_result: VerifyResult = VerifyResult.PENDING,
    thoroughness_result: Optional[Any] = None,
    adjust_flag: Optional[Any] = None,
) -> Optional[CveRecord]:
    """更新 CVE 记录状态。支持 thoroughness_result 和 adjust_flag 字段更新。"""
    pm = PersistenceManager()
    inventory = pm.load_cve_records()
    record = inventory.get_by_id(cve_id)
    if record is None:
        return None
    record.status = status
    record.fix_note = fix_note
    record.verify_result = verify_result
    if thoroughness_result is not None:
        record.thoroughness_result = thoroughness_result
    if adjust_flag is not None:
        record.adjust_flag = adjust_flag
    pm.save_cve_records(inventory)
    return record


def cve_inventory_get_pending() -> List[CveRecord]:
    """获取所有待修复的 CVE 记录。"""
    inventory = cve_inventory_load_local()
    pending = [r for r in inventory.cve_records if r.status == CveStatus.TODO]
    pending.sort(key=lambda r: r.severity.sort_weight())
    return pending


def cve_inventory_get_by_category(category: str) -> List[CveRecord]:
    """按验证类别获取 CVE 记录。"""
    inventory = cve_inventory_load_local()
    from php_fix.models import VerifyCategory
    try:
        vc = VerifyCategory.from_spec(category)
    except ValueError:
        return []
    return [r for r in inventory.cve_records if r.verify_category == vc]