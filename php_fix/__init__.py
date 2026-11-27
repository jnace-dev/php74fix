"""PHP漏洞修复与WS2008R2兼容性适配 — 管理工具包。"""

from php_fix.models import (
    CveStatus,
    Severity,
    VerifyResult,
    ModifyType,
    RollbackFlag,
    CompatStatus,
    BuildStatus,
    RuntimeStatus,
    RegressionStatus,
    RollbackStatus,
    CveRecord,
    CveInventory,
    VulnLocation,
    FixPatch,
    AuditLog,
    ApiCompatItem,
    ApiCompatReport,
    BuildResult,
    RuntimeResult,
    PerfResult,
    CompatRecord,
    FixDetail,
    RegressionTestResult,
    RollbackResult,
    VerifyCategory,
    ThoroughnessResult,
    AttackSurfaceResult,
    BoundaryCheckResult,
    MemorySafetyResult,
    InfoLeakResult,
    AdjustFlag,
    ThoroughnessRecord,
    AdjustFixRecord,
    VerifyBenchmark,
    LatestDiffReport,
    LatestPatchResult,
    CompatRegresionResult,
)
from php_fix.persistence import (
    PERSIST_DIR,
    CVE_RECORDS_FILE,
    AUDIT_LOG_FILE,
    COMPAT_RECORDS_FILE,
    REGRESSION_DIR,
    PersistenceManager,
)
from php_fix.fix_verifier import fix_verify, audit_log_create, cve_full_coverage_check, verify_all_patches
from php_fix.fix_manager import fix_rollback, fix_trace, regression_test
from php_fix.compat_auditor import api_compat_check, api_audit_win32_modules, WS2008R2_UNSUPPORTED_APIS
from php_fix.build_verifier import build_verify, verify_compile_macros, verify_security_flags
from php_fix.runtime_verifier import runtime_verify, perf_benchmark, compat_record_create, full_runtime_verify
from php_fix.dfx_verifier import validate_persistence_storage, verify_dfx_constraints, generate_fix_verification_report, generate_compatibility_report, run_dfx_verification
from php_fix.integration_test import run_full_integration_test, run_regression_test_suite, run_compatibility_verification, run_performance_benchmark
from php_fix.verify_persistence import VerifyPersistenceManager, VERIFY_PERSIST_DIR, THOROUGHNESS_RECORDS_FILE, ADJUST_FIX_RECORDS_FILE, ADJUST_AUDIT_LOG_FILE, LATEST_DIFF_REPORT_FILE, CVE_RECORDS_VERIFY_FILE, REGRESSION_DIR
from php_fix.thoroughness_engine import thoroughness_verify, ReportGenerator, CompatRegresion
from php_fix.session_verifier import SessionFullCoverage, SessionInfoLeak, SessionIntOverflow, SessionUAF, SessionUploadProgress, verify_all_session
from php_fix.comp_verifier import CompFullCoverage, PharIntOverflow, PharOobRead, PharInfoLeak, ZipIntOverflow, ZlibBufferOverflow, verify_all_comp
from php_fix.latest_verifier import LatestDiffCompare, LatestPatchVerify, FpmVulnCheck, FilterVulnCheck, ExifVulnCheck, MbstringVulnCheck, verify_all_latest
from php_fix.adjust_fix import AdjustFixTrigger, MissingSurfaceLocate, AdjustFixImplement, AdjustFixVerify, AdjustAuditLog, run_adjust_fix
from php_fix.verify_integration import run_integration_verification, run_full_thoroughness_verification, run_ws2008r2_compat_regression, run_php_test_suite_regression, run_dfx_verification
from php_fix.adjust_engine import thoroughness_verify as adj_thoroughness_verify, ReportGenerator as adj_ReportGenerator, verify_all_cves
from php_fix.adjust_executor import AdjustFixExecutor, BackportChecker, run_all_adjust_fixes
from php_fix.adjust_persistence import AdjustPersistenceManager, VERIFY_PERSIST_DIR as ADJ_VERIFY_PERSIST_DIR
from php_fix.adjust_integration import run_full_verification, generate_final_report

__all__ = [
    "CveStatus",
    "Severity",
    "VerifyResult",
    "ModifyType",
    "RollbackFlag",
    "CompatStatus",
    "BuildStatus",
    "RuntimeStatus",
    "RegressionStatus",
    "RollbackStatus",
    "CveRecord",
    "CveInventory",
    "VulnLocation",
    "FixPatch",
    "AuditLog",
    "ApiCompatItem",
    "ApiCompatReport",
    "BuildResult",
    "RuntimeResult",
    "PerfResult",
    "CompatRecord",
    "FixDetail",
    "RegressionTestResult",
    "RollbackResult",
    "VerifyCategory",
    "ThoroughnessResult",
    "AttackSurfaceResult",
    "BoundaryCheckResult",
    "MemorySafetyResult",
    "InfoLeakResult",
    "AdjustFlag",
    "ThoroughnessRecord",
    "AdjustFixRecord",
    "VerifyBenchmark",
    "LatestDiffReport",
    "LatestPatchResult",
    "CompatRegresionResult",
    "PERSIST_DIR",
    "CVE_RECORDS_FILE",
    "AUDIT_LOG_FILE",
    "COMPAT_RECORDS_FILE",
    "REGRESSION_DIR",
    "PersistenceManager",
    "fix_verify",
    "audit_log_create",
    "cve_full_coverage_check",
    "verify_all_patches",
    "fix_rollback",
    "fix_trace",
    "regression_test",
    "api_compat_check",
    "api_audit_win32_modules",
    "WS2008R2_UNSUPPORTED_APIS",
    "build_verify",
    "verify_compile_macros",
    "verify_security_flags",
    "runtime_verify",
    "perf_benchmark",
    "compat_record_create",
    "full_runtime_verify",
    "validate_persistence_storage",
    "verify_dfx_constraints",
    "generate_fix_verification_report",
    "generate_compatibility_report",
    "run_dfx_verification",
    "run_full_integration_test",
    "run_regression_test_suite",
    "run_compatibility_verification",
    "run_performance_benchmark",
]