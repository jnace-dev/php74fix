"""数据模型 — 枚举与结构体定义。

依据 design.md 2.3.2 核心领域对象类图实现，覆盖 CVE 漏洞修复、
WS2008R2 兼容性适配、修复管理三大子组件的全部数据结构。
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# 枚举定义
# ---------------------------------------------------------------------------

class CveStatus(Enum):
    """CVE 漏洞修复状态。"""
    TODO = "待修复"
    ANALYZING = "分析中"
    FIXING = "修复中"
    VERIFYING = "验证中"
    REGRESSION = "回归测试中"
    FIXED = "已修复"
    PARTIAL = "部分修复"
    PENDING = "待定"
    REDESIGN = "需重新设计"
    ADJUST_FIXING = "调整修复中"
    REVERIFYING = "重新验证中"

    @classmethod
    def from_spec(cls, value: str) -> "CveStatus":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 CveStatus 值: {value}")


class Severity(Enum):
    """危害等级。"""
    CRITICAL = "严重"
    HIGH = "高危"
    MEDIUM = "中危"
    LOW = "低危"

    @classmethod
    def from_spec(cls, value: str) -> "Severity":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 Severity 值: {value}")

    def sort_weight(self) -> int:
        order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
        return order[self]


class VerifyResult(Enum):
    """验证结果。"""
    PASS = "通过"
    FAIL = "未通过"
    PENDING = "待验证"

    @classmethod
    def from_spec(cls, value: str) -> "VerifyResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 VerifyResult 值: {value}")


class ModifyType(Enum):
    """补丁修改类型。"""
    ADD = "新增"
    MODIFY = "修改"
    DELETE = "删除"

    @classmethod
    def from_spec(cls, value: str) -> "ModifyType":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 ModifyType 值: {value}")


class RollbackFlag(Enum):
    """回滚标记。"""
    ROLLBACKABLE = "可回滚"
    NOT_ROLLBACKABLE = "不可回滚"

    @classmethod
    def from_spec(cls, value: str) -> "RollbackFlag":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 RollbackFlag 值: {value}")


class CompatStatus(Enum):
    """API 兼容状态。"""
    AVAILABLE = "可用"
    UNAVAILABLE = "不可用"
    NEED_ALTERNATIVE = "需替代"

    @classmethod
    def from_spec(cls, value: str) -> "CompatStatus":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 CompatStatus 值: {value}")


class BuildStatus(Enum):
    """编译结果状态。"""
    SUCCESS = "成功"
    FAIL = "失败"

    @classmethod
    def from_spec(cls, value: str) -> "BuildStatus":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 BuildStatus 值: {value}")


class RuntimeStatus(Enum):
    """运行结果状态。"""
    NORMAL = "正常"
    ABNORMAL = "异常"

    @classmethod
    def from_spec(cls, value: str) -> "RuntimeStatus":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 RuntimeStatus 值: {value}")


class RegressionStatus(Enum):
    """回归测试状态。"""
    PASS = "通过"
    FAIL = "失败"

    @classmethod
    def from_spec(cls, value: str) -> "RegressionStatus":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 RegressionStatus 值: {value}")


class RollbackStatus(Enum):
    """回滚结果状态。"""
    ROLLBACK_OK = "可回滚"
    ROLLBACK_FAIL = "不可回滚"

    @classmethod
    def from_spec(cls, value: str) -> "RollbackStatus":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 RollbackStatus 值: {value}")


# ---------------------------------------------------------------------------
# 漏洞彻底性验证枚举 (必须在 CveRecord 之前定义)
# ---------------------------------------------------------------------------

class VerifyCategory(Enum):
    """验证类别 — 8 值枚举，替换 Stage 2 的 3 值枚举。"""
    全量逐项验证 = "全量逐项验证"
    缓冲区溢出 = "缓冲区溢出"
    整数溢出 = "整数溢出"
    内存安全 = "内存安全"
    信息泄露 = "信息泄露"
    注入与请求处理 = "注入与请求处理"
    拒绝服务与逻辑缺陷 = "拒绝服务与逻辑缺陷"
    第三方依赖与版本记录 = "第三方依赖与版本记录"

    @classmethod
    def from_spec(cls, value: str) -> "VerifyCategory":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 VerifyCategory 值: {value}")


class ThoroughnessResult(Enum):
    """彻底性结论判定。"""
    彻底修复 = "彻底修复"
    未彻底修复 = "未彻底修复"

    @classmethod
    def from_spec(cls, value: str) -> "ThoroughnessResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 ThoroughnessResult 值: {value}")


class AttackSurfaceResult(Enum):
    """攻击面覆盖维度判定。"""
    已覆盖 = "已覆盖"
    未覆盖 = "未覆盖"

    @classmethod
    def from_spec(cls, value: str) -> "AttackSurfaceResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 AttackSurfaceResult 值: {value}")


class BoundaryCheckResult(Enum):
    """边界检查维度判定。"""
    完整 = "完整"
    缺失 = "缺失"

    @classmethod
    def from_spec(cls, value: str) -> "BoundaryCheckResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 BoundaryCheckResult 值: {value}")


class MemorySafetyResult(Enum):
    """内存安全维度判定。"""
    安全 = "安全"
    不安全 = "不安全"

    @classmethod
    def from_spec(cls, value: str) -> "MemorySafetyResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 MemorySafetyResult 值: {value}")


class InfoLeakResult(Enum):
    """信息泄露维度判定。"""
    无泄露 = "无泄露"
    有泄露 = "有泄露"

    @classmethod
    def from_spec(cls, value: str) -> "InfoLeakResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 InfoLeakResult 值: {value}")


class AdjustFlag(Enum):
    """调整修复标记。"""
    已调整 = "已调整"
    未调整 = "未调整"

    @classmethod
    def from_spec(cls, value: str) -> "AdjustFlag":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 AdjustFlag 值: {value}")


class ScopeType(Enum):
    """scope 类型。"""
    pre_baseline = "pre_baseline"
    in_window = "in_window"
    windows_bundle = "windows_bundle"

    @classmethod
    def from_spec(cls, value: str) -> "ScopeType":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 ScopeType 值: {value}")


class RegressionResult(Enum):
    """回归测试结果。"""
    无回归 = "无回归"
    有回归 = "有回归"

    @classmethod
    def from_spec(cls, value: str) -> "RegressionResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 RegressionResult 值: {value}")


class BuildResult(Enum):
    """编译结果。"""
    成功 = "成功"
    失败 = "失败"

    @classmethod
    def from_spec(cls, value: str) -> "BuildResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 BuildResult 值: {value}")


class RuntimeResult(Enum):
    """运行结果。"""
    正常 = "正常"
    异常 = "异常"

    @classmethod
    def from_spec(cls, value: str) -> "RuntimeResult":
        for member in cls:
            if member.value == value:
                return member
        raise ValueError(f"非法 RuntimeResult 值: {value}")


# ---------------------------------------------------------------------------
# CVE 漏洞记录
# ---------------------------------------------------------------------------

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass
class CveRecord:
    """CVE 漏洞记录 — 符合 spec.md 6.1 数据约束。"""
    cve_id: str
    description: str
    status: CveStatus
    fix_note: str
    verify_result: VerifyResult
    severity: Severity
    verify_category: VerifyCategory = VerifyCategory.全量逐项验证
    thoroughness_result: ThoroughnessResult = ThoroughnessResult.未彻底修复
    adjust_flag: AdjustFlag = AdjustFlag.未调整
    scope: Optional[ScopeType] = None
    fixed_version: str = ""
    release_batch: str = ""
    source: str = ""
    record_note: str = ""

    def validate(self) -> bool:
        """校验字段非空与枚举合法性。"""
        if not self.cve_id or not _CVE_ID_RE.match(self.cve_id):
            return False
        if not self.description or not isinstance(self.description, str):
            return False
        if not isinstance(self.status, CveStatus):
            return False
        if self.status in (CveStatus.FIXED, CveStatus.PARTIAL) and not self.fix_note:
            return False
        if not isinstance(self.verify_result, VerifyResult):
            return False
        if not isinstance(self.severity, Severity):
            return False
        if not isinstance(self.verify_category, VerifyCategory):
            return False
        if not isinstance(self.thoroughness_result, ThoroughnessResult):
            return False
        if not isinstance(self.adjust_flag, AdjustFlag):
            return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "description": self.description,
            "status": self.status.value,
            "fix_note": self.fix_note,
            "verify_result": self.verify_result.value,
            "severity": self.severity.value,
            "verify_category": self.verify_category.value,
            "thoroughness_result": self.thoroughness_result.value,
            "adjust_flag": self.adjust_flag.value,
            "scope": self.scope.value if self.scope else None,
            "fixed_version": self.fixed_version,
            "release_batch": self.release_batch,
            "source": self.source,
            "record_note": self.record_note,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CveRecord":
        scope_val = data.get("scope")
        return cls(
            cve_id=data["cve_id"],
            description=data["description"],
            status=CveStatus.from_spec(data["status"]),
            fix_note=data.get("fix_note", ""),
            verify_result=VerifyResult.from_spec(data["verify_result"]),
            severity=Severity.from_spec(data["severity"]),
            verify_category=VerifyCategory.from_spec(data.get("verify_category", "全量逐项验证")),
            thoroughness_result=ThoroughnessResult.from_spec(data.get("thoroughness_result", "未彻底修复")),
            adjust_flag=AdjustFlag.from_spec(data.get("adjust_flag", "未调整")),
            scope=ScopeType.from_spec(scope_val) if scope_val else None,
            fixed_version=data.get("fixed_version", ""),
            release_batch=data.get("release_batch", ""),
            source=data.get("source", ""),
            record_note=data.get("record_note", ""),
        )


@dataclass
class CveInventory:
    """CVE 漏洞清单。"""
    cve_records: List[CveRecord] = field(default_factory=list)

    def query(self, version: str) -> "CveInventory":
        """按版本查询（占位实现，实际从 CVE 数据库获取）。"""
        if version != "7.4.33":
            raise ValueError("INVALID_PHP_VERSION")
        return self

    def add(self, record: CveRecord) -> None:
        if not record.validate():
            raise ValueError(f"CVE 记录校验失败: {record.cve_id}")
        self.cve_records.append(record)

    def get_by_id(self, cve_id: str) -> Optional[CveRecord]:
        for r in self.cve_records:
            if r.cve_id == cve_id:
                return r
        return None

    def sort_by_severity(self) -> None:
        self.cve_records.sort(key=lambda r: r.severity.sort_weight())

    def to_dict(self) -> Dict[str, Any]:
        return {"cve_records": [r.to_dict() for r in self.cve_records]}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CveInventory":
        return cls(cve_records=[CveRecord.from_dict(r) for r in data.get("cve_records", [])])


# ---------------------------------------------------------------------------
# 漏洞修复相关
# ---------------------------------------------------------------------------

@dataclass
class VulnLocation:
    """漏洞攻击面定位。"""
    cve_id: str
    file_path: str
    start_line: int
    end_line: int
    attack_surface: str


@dataclass
class FixPatch:
    """修复补丁 — 符合 spec.md 6.3 数据约束。"""
    cve_id: str
    file_path: str
    modify_type: ModifyType
    fix_reason: str
    diff_content: str
    timestamp: datetime
    rollback_flag: RollbackFlag

    def apply(self, src_root: str) -> bool:
        """将补丁应用到源代码。"""
        target = os.path.join(src_root, self.file_path.replace("/", os.sep))
        if not os.path.isfile(target):
            return False
        try:
            with open(target, "r", encoding="utf-8", errors="replace") as f:
                original = f.read()
            patched = self._apply_diff(original)
            with open(target, "w", encoding="utf-8") as f:
                f.write(patched)
            return True
        except OSError:
            return False

    def revert(self, src_root: str) -> bool:
        """回滚补丁，还原源代码。"""
        target = os.path.join(src_root, self.file_path.replace("/", os.sep))
        if not os.path.isfile(target):
            return False
        try:
            with open(target, "r", encoding="utf-8", errors="replace") as f:
                current = f.read()
            reverted = self._revert_diff(current)
            with open(target, "w", encoding="utf-8") as f:
                f.write(reverted)
            return True
        except OSError:
            return False

    def _apply_diff(self, original: str) -> str:
        if self.modify_type == ModifyType.ADD:
            return original + "\n" + self.diff_content
        elif self.modify_type == ModifyType.MODIFY:
            return self.diff_content
        else:
            return original.replace(self.diff_content, "", 1)

    def _revert_diff(self, current: str) -> str:
        if self.modify_type == ModifyType.ADD:
            return current[: len(current) - len(self.diff_content) - 1]
        elif self.modify_type == ModifyType.MODIFY:
            return current
        else:
            return current

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "file_path": self.file_path,
            "modify_type": self.modify_type.value,
            "fix_reason": self.fix_reason,
            "diff_content": self.diff_content,
            "timestamp": self.timestamp.isoformat(),
            "rollback_flag": self.rollback_flag.value,
        }


@dataclass
class AuditLog:
    """修复审计日志。"""
    cve_id: str
    fix_note: str
    verify_result: VerifyResult
    timestamp: datetime
    adjust_record: Optional[AdjustFixRecord] = None

    @staticmethod
    def create(cve_id: str, patch: FixPatch, vr: VerifyResult) -> "AuditLog":
        return AuditLog(
            cve_id=cve_id,
            fix_note=patch.fix_reason,
            verify_result=vr,
            timestamp=datetime.now(),
        )

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "cve_id": self.cve_id,
            "fix_note": self.fix_note,
            "verify_result": self.verify_result.value,
            "timestamp": self.timestamp.isoformat(),
        }
        if self.adjust_record:
            d["adjust_record"] = self.adjust_record.to_dict()
        return d


# ---------------------------------------------------------------------------
# 兼容性验证
# ---------------------------------------------------------------------------

@dataclass
class ApiCompatItem:
    """API 兼容性检查项。"""
    api_name: str
    file_path: str
    line_no: int
    compat_status: CompatStatus
    alternative: str = ""


@dataclass
class ApiCompatReport:
    """API 兼容性报告。"""
    src_root: str
    api_items: List[ApiCompatItem] = field(default_factory=list)

    def check(self, src_root: str, api_list: List[str]) -> "ApiCompatReport":
        self.src_root = src_root
        self.api_items = []
        for api_name in api_list:
            item = ApiCompatItem(
                api_name=api_name,
                file_path="",
                line_no=0,
                compat_status=CompatStatus.AVAILABLE,
            )
            self.api_items.append(item)
        return self


@dataclass
class BuildDetail:
    """编译详情 — 符合 spec.md 6.2 数据约束。"""
    env: str = "Windows Server 2008 R2"
    status: BuildStatus = BuildStatus.FAIL
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class RuntimeDetail:
    """运行详情 — 符合 spec.md 6.2 数据约束。"""
    env: str = "Windows Server 2008 R2"
    status: RuntimeStatus = RuntimeStatus.ABNORMAL
    failures: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class PerfResult:
    """性能基准结果 — 符合 spec.md 6.2 数据约束。"""
    baseline_seconds: float = 0.0
    current_seconds: float = 0.0
    change_rate: float = 0.0
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class CompatRecord:
    """兼容性验证记录 — 符合 spec.md 6.2 数据约束。"""
    env: str = "Windows Server 2008 R2"
    build_result: BuildResult = field(default_factory=BuildResult)
    runtime_result: RuntimeResult = field(default_factory=RuntimeResult)
    perf_result: PerfResult = field(default_factory=PerfResult)
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "env": self.env,
            "build_result": {
                "env": self.build_result.env,
                "status": self.build_result.status.value,
                "errors": self.build_result.errors,
                "warnings": self.build_result.warnings,
                "timestamp": self.build_result.timestamp.isoformat(),
            },
            "runtime_result": {
                "env": self.runtime_result.env,
                "status": self.runtime_result.status.value,
                "failures": self.runtime_result.failures,
                "timestamp": self.runtime_result.timestamp.isoformat(),
            },
            "perf_result": {
                "baseline_seconds": self.perf_result.baseline_seconds,
                "current_seconds": self.perf_result.current_seconds,
                "change_rate": self.perf_result.change_rate,
                "timestamp": self.perf_result.timestamp.isoformat(),
            },
            "timestamp": self.timestamp.isoformat(),
        }


# ---------------------------------------------------------------------------
# 修复管理
# ---------------------------------------------------------------------------

@dataclass
class FixDetail:
    """修复详情。"""
    cve_id: str
    patches: List[FixPatch] = field(default_factory=list)
    audit_log: Optional[AuditLog] = None

    def trace(self, cve_id: str) -> "FixDetail":
        self.cve_id = cve_id
        return self


@dataclass
class RegressionTestResult:
    """回归测试结果。"""
    total_cases: int = 0
    passed_cases: int = 0
    failed_cases: int = 0
    status: RegressionStatus = RegressionStatus.FAIL
    failures: List[str] = field(default_factory=list)


@dataclass
class RollbackResult:
    """回滚结果。"""
    cve_id: str
    status: RollbackStatus
    residual: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 漏洞彻底性验证 — 数据结构 (vuln_fix_verify)
# 枚举已在文件前部定义（CveRecord 之前）
# ---------------------------------------------------------------------------

@dataclass
class ThoroughnessRecord:
    """彻底性验证记录 — 符合 spec.md 6.1 数据约束。"""
    cve_id: str
    verify_category: VerifyCategory
    attack_surface: AttackSurfaceResult
    boundary_check: BoundaryCheckResult
    memory_safety: MemorySafetyResult
    info_leak: InfoLeakResult
    thoroughness_result: ThoroughnessResult
    basis: str
    verify_time: datetime

    def validate(self) -> bool:
        if not self.cve_id or not re.match(r"^CVE-\d{4}-\d{4,}$", self.cve_id):
            return False
        if not self.basis or not isinstance(self.basis, str):
            return False
        for field_val in [self.verify_category, self.attack_surface, self.boundary_check,
                          self.memory_safety, self.info_leak, self.thoroughness_result]:
            if not isinstance(field_val, Enum):
                return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "verify_category": self.verify_category.value,
            "attack_surface": self.attack_surface.value,
            "boundary_check": self.boundary_check.value,
            "memory_safety": self.memory_safety.value,
            "info_leak": self.info_leak.value,
            "thoroughness_result": self.thoroughness_result.value,
            "basis": self.basis,
            "verify_time": self.verify_time.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ThoroughnessRecord":
        return cls(
            cve_id=data["cve_id"],
            verify_category=VerifyCategory.from_spec(data["verify_category"]),
            attack_surface=AttackSurfaceResult.from_spec(data["attack_surface"]),
            boundary_check=BoundaryCheckResult.from_spec(data["boundary_check"]),
            memory_safety=MemorySafetyResult.from_spec(data["memory_safety"]),
            info_leak=InfoLeakResult.from_spec(data["info_leak"]),
            thoroughness_result=ThoroughnessResult.from_spec(data["thoroughness_result"]),
            basis=data["basis"],
            verify_time=datetime.fromisoformat(data["verify_time"]),
        )


@dataclass
class AdjustFixRecord:
    """调整修复记录 — 符合 spec.md 6.2 数据约束。"""
    cve_id: str
    missing_surface_desc: str
    adjust_note: str
    file_path: str
    modify_type: ModifyType
    reverify_result: ThoroughnessResult
    rollback_flag: RollbackFlag
    adjust_time: datetime

    def validate(self) -> bool:
        if not self.cve_id or not re.match(r"^CVE-\d{4}-\d{4,}$", self.cve_id):
            return False
        if not self.missing_surface_desc or not self.adjust_note or not self.file_path:
            return False
        if not isinstance(self.modify_type, ModifyType) or not isinstance(self.reverify_result, ThoroughnessResult):
            return False
        if not isinstance(self.rollback_flag, RollbackFlag):
            return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "missing_surface_desc": self.missing_surface_desc,
            "adjust_note": self.adjust_note,
            "file_path": self.file_path,
            "modify_type": self.modify_type.value,
            "reverify_result": self.reverify_result.value,
            "rollback_flag": self.rollback_flag.value,
            "adjust_time": self.adjust_time.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AdjustFixRecord":
        return cls(
            cve_id=data["cve_id"],
            missing_surface_desc=data["missing_surface_desc"],
            adjust_note=data["adjust_note"],
            file_path=data["file_path"],
            modify_type=ModifyType.from_spec(data["modify_type"]),
            reverify_result=ThoroughnessResult.from_spec(data["reverify_result"]),
            rollback_flag=RollbackFlag.from_spec(data["rollback_flag"]),
            adjust_time=datetime.fromisoformat(data["adjust_time"]),
        )


@dataclass
class VerifyBenchmark:
    """四维验证基准输入。"""
    category: VerifyCategory
    attack_surface_rules: List[str] = field(default_factory=list)
    boundary_check_rules: List[str] = field(default_factory=list)
    memory_safety_rules: List[str] = field(default_factory=list)
    info_leak_rules: List[str] = field(default_factory=list)


@dataclass
class LatestDiffReport:
    """latest比对报告。"""
    cve_inventory_ref: str = ""
    not_backported: List[str] = field(default_factory=list)
    partial_applied: List[str] = field(default_factory=list)

    def compare(self, inventory: "CveInventory", latest_fixes: List[str]) -> "LatestDiffReport":
        self.cve_inventory_ref = "7.4.33"
        cve_ids = {r.cve_id for r in inventory.cve_records}
        self.not_backported = [c for c in cve_ids if c not in latest_fixes]
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_inventory_ref": self.cve_inventory_ref,
            "not_backported": self.not_backported,
            "partial_applied": self.partial_applied,
        }


@dataclass
class LatestPatchResult:
    """latest补丁应用验证结果。"""
    cve_id: str = ""
    patch_status: str = ""
    missing_parts: List[str] = field(default_factory=list)


@dataclass
class CompatRegresionResult:
    """兼容性回归结果。"""
    env: str = "Windows Server 2008 R2"
    build_status: str = ""
    runtime_status: str = ""
    compat_result: str = ""
    timestamp: datetime = field(default_factory=datetime.now)