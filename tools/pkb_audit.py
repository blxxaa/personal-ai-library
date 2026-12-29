"""Independent execution logging, tamper-evident audit, digest, and L3 escalation module.

Maintains `.pkb/audit/` completely separate from `vault/`, `raw/`, `.pkb/id-registry.json`,
and `.pkb/wal.json`, using its own OS kernel lock (`.pkb/audit/.audit.lock`) and per-task
kernel leases (`.pkb/audit/active/<run_id>.lease`) to distinguish live running tasks from
hard-crashed interrupted tasks without relying on PID/timeout heuristics.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import random
import re
import threading
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable

if os.name == "nt":
    import msvcrt
else:
    import fcntl


# Reentrancy table for AuditLock keyed by (resolved_root_str, thread_ident) -> [fd, depth]
_ACTIVE_AUDIT_LOCKS: dict[tuple[str, int], list[Any]] = {}
_AUDIT_THREAD_GUARD = threading.Lock()

# Same-process registry of currently held lease file resolved paths
_ACTIVE_LEASES: set[str] = set()
_LEASE_GUARD = threading.Lock()

SENSITIVE_KEY_EXACT = {
    "api_key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "authorization",
    "auth_header",
    "cookie",
    "set-cookie",
    "access_token",
    "refresh_token",
    "id_token",
    "bearer",
    "credential",
    "credentials",
    "private_key",
    "token",
}
ALLOWED_NONSECRET_KEYS = {
    "token_usage",
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "cached_tokens",
    "inference_calls",
    "token_source",
    "requires_user_authorization",
}
OMITTED_HEAVY_KEYS = {
    "raw_full_text",
    "raw_content",
    "model_full_context",
    "full_prompt",
    "prompt_full",
    "chain_of_thought",
    "thinking_process",
    "reasoning_content",
}
SECRET_VALUE_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{12,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]
INLINE_KV_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|authorization|cookie|credential)\s*[:=]\s*([^\s,;\"'&]+)"
)

BLOCKED_REASONS = {
    "duplicate_detected",
    "preview_not_confirmed",
    "confirmation_manifest_mismatch",
    "preview_modified_after_confirm",
    "base_hash_conflict",
    "recovery_conflict",
    "recovery_backup_corrupted",
    "pending_wal_exists",
    "incomplete_write_tx",
    "unsafe_target_path",
    "target_already_exists",
    "registry_target_mismatch",
    "prompt_injection_detected",
    "self_approval_forbidden",
    "policy_blocked",
    "permission_denied",
}

COVERAGE_SCOPE_NOTE = (
    "仅统计通过统一审计包装器（run_audited_task / AuditTaskRunner）或审计接口发起并记录的任务；"
    "未经过包装器的手工编辑或孤立脚本调用不在自动审计覆盖范围内。"
)


class AuditLockTimeoutError(TimeoutError):
    """Raised when `.pkb/audit/.audit.lock` cannot be acquired within timeout."""


class AuditWriteError(RuntimeError):
    """Raised when audit logging fails on a guarded operation (e.g., formal write)."""


def _acquire_os_lock(fd: int) -> None:
    if os.name == "nt":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _release_os_lock(fd: int) -> None:
    if os.name == "nt":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _ensure_lock_file(lock_path: Path) -> int:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o666)
    try:
        if os.fstat(fd).st_size == 0:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"0")
    except PermissionError:
        pass
    return fd


class AuditLock:
    """Dedicated cross-process exclusive + intra-process reentrant lock for `.pkb/audit/`."""

    def __init__(self, root: Path, *, owner: str = "audit", timeout_s: float = 15.0) -> None:
        self.root = root.resolve()
        self.owner = owner
        self.timeout_s = timeout_s
        self._lock_key = (str(self.root), threading.get_ident())
        self._is_reentrant = False
        self._fd: int | None = None

    def __enter__(self) -> "AuditLock":
        with _AUDIT_THREAD_GUARD:
            existing = _ACTIVE_AUDIT_LOCKS.get(self._lock_key)
            if existing is not None:
                existing[1] += 1
                self._is_reentrant = True
                return self

        lock_path = self.root / ".pkb" / "audit" / ".audit.lock"
        deadline = time.monotonic() + self.timeout_s
        while True:
            fd = _ensure_lock_file(lock_path)
            try:
                _acquire_os_lock(fd)
                if os.fstat(fd).st_size == 0:
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.write(fd, b"0")
                self._fd = fd
                break
            except OSError:
                os.close(fd)
                if time.monotonic() >= deadline:
                    raise AuditLockTimeoutError(f"无法获取审计锁 ({lock_path})，超时 {self.timeout_s}s")
                time.sleep(0.01)

        with _AUDIT_THREAD_GUARD:
            _ACTIVE_AUDIT_LOCKS[self._lock_key] = [self._fd, 1]
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._is_reentrant:
            with _AUDIT_THREAD_GUARD:
                entry = _ACTIVE_AUDIT_LOCKS.get(self._lock_key)
                if entry is not None and entry[1] > 1:
                    entry[1] -= 1
            return

        with _AUDIT_THREAD_GUARD:
            entry = _ACTIVE_AUDIT_LOCKS.pop(self._lock_key, None)
        fd = entry[0] if entry is not None else self._fd
        if fd is not None:
            try:
                _release_os_lock(fd)
            finally:
                os.close(fd)
                self._fd = None


class _ActiveLease:
    """Per-run OS kernel file lock used to reliably detect live vs crashed processes."""

    def __init__(self, lease_path: Path) -> None:
        self.lease_path = lease_path.resolve()
        self._fd: int | None = None

    def acquire(self) -> None:
        self.lease_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lease_path), os.O_CREAT | os.O_RDWR, 0o666)
        try:
            if os.fstat(fd).st_size == 0:
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, b"1")
            _acquire_os_lock(fd)
            self._fd = fd
            with _LEASE_GUARD:
                _ACTIVE_LEASES.add(str(self.lease_path))
        except Exception:
            os.close(fd)
            raise

    def release(self) -> None:
        with _LEASE_GUARD:
            _ACTIVE_LEASES.discard(str(self.lease_path))
        if self._fd is not None:
            try:
                _release_os_lock(self._fd)
            except OSError:
                pass
            finally:
                os.close(self._fd)
                self._fd = None
        try:
            self.lease_path.unlink(missing_ok=True)
        except OSError:
            pass


def is_lease_held(lease_path: Path) -> bool:
    """Return True if the run's OS lease lock is actively held by a live process."""
    resolved = lease_path.resolve()
    with _LEASE_GUARD:
        if str(resolved) in _ACTIVE_LEASES:
            return True
    if not resolved.is_file():
        return False
    try:
        fd = os.open(str(resolved), os.O_RDWR)
    except OSError:
        return True
    try:
        try:
            _acquire_os_lock(fd)
        except OSError:
            return True
        _release_os_lock(fd)
        return False
    finally:
        os.close(fd)


def ensure_audit_dirs(root: Path) -> dict[str, Path]:
    """Create standard `.pkb/audit/` subdirectories without touching vault/notes."""
    audit_dir = root.resolve() / ".pkb" / "audit"
    dirs = {
        "audit": audit_dir,
        "diffs": audit_dir / "diffs",
        "digests": audit_dir / "digests",
        "escalations": audit_dir / "escalations",
        "active": audit_dir / "active",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    return dirs


def sanitize_string(text: str, *, max_len: int = 800) -> str:
    """Redact credential patterns and bound string length in audit logs."""
    out = text
    for pat in SECRET_VALUE_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    out = INLINE_KV_SECRET_PATTERN.sub(r"\1=[REDACTED_SECRET]", out)
    if len(out) > max_len:
        keep = min(400, max_len)
        out = out[:keep] + f"...[TRUNCATED_LEN={len(text)}]"
    return out


def sanitize_audit_payload(obj: Any, *, key_name: str = "") -> Any:
    """Recursively strip secrets, full contexts, raw materials, and chain-of-thought."""
    low = key_name.lower()
    if low in OMITTED_HEAVY_KEYS:
        return "[OMITTED_FOR_AUDIT_SIZE]"
    if low and low not in ALLOWED_NONSECRET_KEYS:
        if low in SENSITIVE_KEY_EXACT or any(
            sk in low for sk in ("api_key", "apikey", "password", "passwd", "secret", "cookie", "private_key")
        ) or (low.endswith("_token") and not low.endswith("_tokens")):
            return "[REDACTED_SECRET]"

    if isinstance(obj, dict):
        return {str(k): sanitize_audit_payload(v, key_name=str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [sanitize_audit_payload(item, key_name=key_name) for item in obj]
    if isinstance(obj, str):
        return sanitize_string(obj)
    return obj


def _generate_run_id(now_dt: dt.datetime) -> str:
    return f"RUN-{now_dt.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"


def _runs_file_for_ts(audit_dir: Path, ts: dt.datetime) -> Path:
    return audit_dir / f"runs-{ts.strftime('%Y-%m')}.jsonl"


def _reviews_file_for_ts(audit_dir: Path, ts: dt.datetime) -> Path:
    return audit_dir / f"reviews-{ts.strftime('%Y-%m')}.jsonl"


def _parse_iso_dt(ts_str: str) -> dt.datetime | None:
    if not ts_str:
        return None
    try:
        return dt.datetime.fromisoformat(ts_str)
    except ValueError:
        return None


def _append_jsonl_event(
    root: Path,
    jsonl_path: Path,
    payload: dict[str, Any],
    *,
    write_hook: Callable[[Path, dict[str, Any]], None] | None = None,
) -> None:
    sanitized = sanitize_audit_payload(payload)
    line = json.dumps(sanitized, ensure_ascii=False, separators=(",", ":")) + "\n"
    raw_bytes = line.encode("utf-8")
    with AuditLock(root, owner="append-jsonl"):
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        if write_hook is not None:
            write_hook(jsonl_path, sanitized)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0)
        fd = os.open(str(jsonl_path), flags, 0o666)
        try:
            size = os.lseek(fd, 0, os.SEEK_END)
            to_write = raw_bytes
            if size > 0:
                os.lseek(fd, size - 1, os.SEEK_SET)
                last_byte = os.read(fd, 1)
                os.lseek(fd, 0, os.SEEK_END)
                if last_byte != b"\n":
                    to_write = b"\n" + raw_bytes

            written = 0
            while written < len(to_write):
                n = os.write(fd, to_write[written:])
                if n <= 0:
                    raise OSError("部分写入异常：审计事件未能写满全部字节")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)


class AuditRunContext:
    """Mutable context exposed to wrapped tasks so callers can attach outputs, tokens, and diffs."""

    def __init__(
        self,
        root: Path,
        run_id: str,
        audit_dir: Path,
        now_fn: Callable[[], dt.datetime],
        write_hook: Callable[[Path, dict[str, Any]], None] | None = None,
    ) -> None:
        self.root = root
        self.run_id = run_id
        self.audit_dir = audit_dir
        self._now_fn = now_fn
        self._write_hook = write_hook
        self.retry_count = 0
        self.output_ids: list[str] = []
        self.token_usage: dict[str, Any] | None = None
        self.warnings: list[dict[str, str]] = []
        self.errors: list[dict[str, str]] = []
        self.escalation: dict[str, Any] = {"escalated": False, "target": None, "reason": "", "escalation_ref": None}
        self.changes: dict[str, Any] = {"target_ids": [], "target_rel_paths": [], "applied": False, "diff_ref": None, "summary": ""}
        self.approval_status = "not_required"
        self.needs_review = False
        self.review_reasons: list[str] = []
        self.blocked_reason: str | None = None

    def record_retry(self, reason: str, *, event_dt: dt.datetime | None = None) -> None:
        self.retry_count += 1
        ts = event_dt or self._now_fn()
        ev = {
            "schema_version": "audit-event-0.1",
            "event_type": "task_retry",
            "run_id": self.run_id,
            "timestamp": ts.isoformat(timespec="seconds"),
            "retry_index": self.retry_count,
            "reason": sanitize_string(reason),
        }
        _append_jsonl_event(self.root, _runs_file_for_ts(self.audit_dir, ts), ev, write_hook=self._write_hook)

    def set_outputs(self, output_ids: list[str]) -> None:
        self.output_ids = list(output_ids)

    def set_token_usage(
        self,
        *,
        prompt_tokens: int | None,
        completion_tokens: int | None,
        total_tokens: int | None = None,
        inference_calls: int | None = None,
        source: str = "basalt_usage",
    ) -> None:
        if prompt_tokens is None and completion_tokens is None and total_tokens is None and inference_calls is None:
            self.token_usage = None
            return
        if total_tokens is None and prompt_tokens is not None and completion_tokens is not None:
            total_tokens = prompt_tokens + completion_tokens
        usage_obj: dict[str, Any] = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens,
            "source": source,
        }
        if inference_calls is not None:
            usage_obj["inference_calls"] = int(inference_calls)
        self.token_usage = usage_obj

    def add_warning(self, code: str, message: str) -> None:
        self.warnings.append({"code": code, "message": sanitize_string(message)})

    def add_error(self, code: str, message: str) -> None:
        self.errors.append({"code": code, "message": sanitize_string(message)})

    def mark_blocked(self, reason: str, message: str = "") -> None:
        self.blocked_reason = reason
        self.add_error(reason, message or reason)

    def set_escalation(self, target: str, reason: str, *, escalation_ref: str | None = None) -> None:
        self.escalation = {
            "escalated": True,
            "target": target,
            "reason": sanitize_string(reason),
            "escalation_ref": escalation_ref,
        }

    def set_approval_status(self, status: str) -> None:
        self.approval_status = status

    def mark_needs_review(self, reason: str) -> None:
        self.needs_review = True
        if reason not in self.review_reasons:
            self.review_reasons.append(sanitize_string(reason))

    def set_changes(
        self,
        *,
        target_ids: list[str] | None = None,
        target_rel_paths: list[str] | None = None,
        applied: bool = False,
        diff_text: str | None = None,
        summary: str = "",
    ) -> None:
        diff_ref = self.changes.get("diff_ref")
        if diff_text is not None:
            diffs_dir = self.audit_dir / "diffs"
            diffs_dir.mkdir(parents=True, exist_ok=True)
            diff_file = diffs_dir / f"{self.run_id}.diff.txt"
            diff_file.write_text(sanitize_string(diff_text, max_len=20000), encoding="utf-8")
            diff_ref = f"diffs/{self.run_id}.diff.txt"
        self.changes = {
            "target_ids": list(target_ids or []),
            "target_rel_paths": list(target_rel_paths or []),
            "applied": bool(applied),
            "diff_ref": diff_ref,
            "summary": sanitize_string(summary, max_len=300),
        }


def run_audited_task(
    root: Path,
    *,
    task_module: str,
    task_summary: str,
    fn: Callable[[AuditRunContext], Any],
    task_source: str = "cli",
    actor: str = "deterministic",
    model: str | None = None,
    skill_version: str = "none",
    input_ids: list[str] | None = None,
    is_formal_write: bool = False,
    approval_status: str = "not_required",
    now_fn: Callable[[], dt.datetime] | None = None,
    end_now_fn: Callable[[], dt.datetime] | None = None,
    _write_hook: Callable[[Path, dict[str, Any]], None] | None = None,
    _crash_before_end_hook: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Execute a task wrapped in deterministic start/retry/end event audit logging.

    - If audit logging fails on `task_start`:
      - `is_formal_write=True` raises `AuditWriteError` BEFORE invoking `fn`.
      - `is_formal_write=False` degrades cleanly with `audit_degraded=True` warning.
    - Holds an OS kernel lease file while running so live tasks are never misclassified as crashed.
    """
    root = root.resolve()
    start_clock = now_fn or (lambda: dt.datetime.now())
    end_clock = end_now_fn or start_clock
    start_dt = start_clock()
    run_id = _generate_run_id(start_dt)

    audit_degraded = False
    audit_warning: dict[str, str] | None = None
    lease: _ActiveLease | None = None
    audit_dir = root / ".pkb" / "audit"

    try:
        dirs = ensure_audit_dirs(root)
        audit_dir = dirs["audit"]
        lease = _ActiveLease(dirs["active"] / f"{run_id}.lease")
        lease.acquire()

        start_event = {
            "schema_version": "audit-event-0.1",
            "event_type": "task_start",
            "run_id": run_id,
            "timestamp": start_dt.isoformat(timespec="seconds"),
            "task_source": task_source,
            "task_module": task_module,
            "task_summary": sanitize_string(task_summary, max_len=240),
            "actor": actor,
            "model": model,
            "skill_version": skill_version,
            "input_ids": list(input_ids or []),
            "is_formal_write": bool(is_formal_write),
            "approval_status": approval_status,
            "coverage_scope": "wrapped",
        }
        _append_jsonl_event(root, _runs_file_for_ts(audit_dir, start_dt), start_event, write_hook=_write_hook)
    except Exception as exc:
        if lease is not None:
            lease.release()
            lease = None
        if is_formal_write:
            raise AuditWriteError(f"审计开始事件写入失败，已阻止正式知识修改: {exc}") from exc
        audit_degraded = True
        audit_warning = {"code": "audit_write_failed", "message": f"只读任务降级继续（审计写入失败）: {exc}"}

    ctx = AuditRunContext(root, run_id, audit_dir, end_clock, write_hook=_write_hook)
    ctx.set_approval_status(approval_status)

    t0 = time.perf_counter()
    fn_result: Any = None
    raised_exc: BaseException | None = None

    try:
        fn_result = fn(ctx)
    except BaseException as exc:
        raised_exc = exc
        ctx.add_error(type(exc).__name__, str(exc))
    finally:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if _crash_before_end_hook is not None:
            _crash_before_end_hook(run_id)

        event_type = "task_end"
        status = "ok"
        if raised_exc is not None:
            event_type = "task_error"
            status = "failed"
        elif ctx.blocked_reason is not None:
            event_type = "task_blocked"
            status = "blocked"
        elif isinstance(fn_result, dict) and fn_result.get("ok") is False:
            reason = str(fn_result.get("reason") or fn_result.get("index_status") or "operation_failed")
            msg = str(fn_result.get("message") or reason)
            ctx.add_error(reason, msg)
            if reason in BLOCKED_REASONS or fn_result.get("blocked") is True:
                event_type = "task_blocked"
                status = "blocked"
            else:
                event_type = "task_error"
                status = "failed"
        elif ctx.escalation.get("escalated"):
            status = "escalated"
        elif ctx.warnings:
            status = "warning"

        if not audit_degraded:
            end_dt = end_clock()
            end_event = {
                "schema_version": "audit-event-0.1",
                "event_type": event_type,
                "run_id": run_id,
                "timestamp": end_dt.isoformat(timespec="seconds"),
                "status": status,
                "elapsed_ms": elapsed_ms,
                "retry_count": ctx.retry_count,
                "output_ids": ctx.output_ids,
                "token_usage": ctx.token_usage,
                "errors": ctx.errors,
                "warnings": ctx.warnings,
                "escalation": ctx.escalation,
                "changes": ctx.changes,
                "approval_status": ctx.approval_status,
                "needs_review": ctx.needs_review,
                "review_reasons": ctx.review_reasons,
            }
            try:
                _append_jsonl_event(root, _runs_file_for_ts(audit_dir, end_dt), end_event, write_hook=_write_hook)
            except Exception as exc:
                audit_degraded = True
                audit_warning = {"code": "audit_end_write_failed", "message": f"结束事件追加失败: {exc}"}

        if lease is not None:
            lease.release()

    if raised_exc is not None:
        return {
            "ok": False,
            "run_id": run_id,
            "status": "failed",
            "elapsed_ms": elapsed_ms,
            "retry_count": ctx.retry_count,
            "errors": ctx.errors,
            "audit_degraded": audit_degraded,
            "audit_warning": audit_warning,
            "result": None,
        }

    ok_flag = not (isinstance(fn_result, dict) and fn_result.get("ok") is False) and ctx.blocked_reason is None
    return {
        "ok": ok_flag,
        "run_id": run_id,
        "status": status,
        "elapsed_ms": elapsed_ms,
        "retry_count": ctx.retry_count,
        "errors": ctx.errors,
        "warnings": ctx.warnings + ([audit_warning] if audit_warning else []),
        "audit_degraded": audit_degraded,
        "result": fn_result,
    }


def _read_jsonl_safe(path: Path, rel_name: str, corrupted_out: list[dict[str, Any]]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.is_file():
        return records
    raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for idx, raw in enumerate(raw_lines, start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            corrupted_out.append(
                {
                    "file": rel_name,
                    "line_no": idx,
                    "sanitized_preview": sanitize_string(stripped, max_len=120),
                    "raw_byte_len": len(stripped.encode("utf-8")),
                    "error": sanitize_string(str(exc), max_len=160),
                }
            )
            continue
        if not isinstance(obj, dict):
            corrupted_out.append(
                {
                    "file": rel_name,
                    "line_no": idx,
                    "sanitized_preview": sanitize_string(stripped, max_len=120),
                    "raw_byte_len": len(stripped.encode("utf-8")),
                    "error": "JSON 行不是对象",
                }
            )
            continue
        records.append(obj)
    return records


def _load_all_audit_data(root: Path) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    root = root.resolve()
    audit_dir = root / ".pkb" / "audit"
    corrupted: list[dict[str, Any]] = []
    runs: dict[str, dict[str, Any]] = {}
    reviews: list[dict[str, Any]] = []

    if not audit_dir.is_dir():
        return runs, reviews, corrupted

    for rf in sorted(audit_dir.glob("runs-*.jsonl")):
        for ev in _read_jsonl_safe(rf, f".pkb/audit/{rf.name}", corrupted):
            rid = str(ev.get("run_id") or "")
            if not rid:
                continue
            etype = str(ev.get("event_type") or "")
            rec = runs.setdefault(
                rid,
                {
                    "run_id": rid,
                    "events": [],
                    "started_at": None,
                    "finished_at": None,
                    "task_source": None,
                    "task_module": None,
                    "task_summary": None,
                    "actor": None,
                    "model": None,
                    "skill_version": None,
                    "input_ids": [],
                    "output_ids": [],
                    "is_formal_write": False,
                    "status": "unknown",
                    "elapsed_ms": None,
                    "retry_count": 0,
                    "token_usage": None,
                    "errors": [],
                    "warnings": [],
                    "escalation": {"escalated": False, "target": None, "reason": "", "escalation_ref": None},
                    "changes": {"target_ids": [], "target_rel_paths": [], "applied": False, "diff_ref": None, "summary": ""},
                    "approval_status": "not_required",
                    "needs_review": False,
                    "review_reasons": [],
                    "coverage_scope": "wrapped",
                    "source_files": [],
                    "reviews": [],
                    "has_start_event": False,
                    "has_end_event": False,
                    "record_incomplete": False,
                },
            )
            if rf.name not in rec["source_files"]:
                rec["source_files"].append(rf.name)
            rec["events"].append(ev)

            if etype == "task_start":
                rec["has_start_event"] = True
                rec["started_at"] = ev.get("timestamp")
                rec["task_source"] = ev.get("task_source")
                rec["task_module"] = ev.get("task_module")
                rec["task_summary"] = ev.get("task_summary")
                rec["actor"] = ev.get("actor")
                rec["model"] = ev.get("model")
                rec["skill_version"] = ev.get("skill_version")
                rec["input_ids"] = list(ev.get("input_ids") or [])
                rec["is_formal_write"] = bool(ev.get("is_formal_write", False))
                rec["approval_status"] = ev.get("approval_status") or "not_required"
                rec["coverage_scope"] = ev.get("coverage_scope") or "wrapped"
            elif etype == "task_retry":
                rec["retry_count"] = max(int(rec["retry_count"]), int(ev.get("retry_index") or 1))
            elif etype in ("task_end", "task_error", "task_blocked"):
                rec["has_end_event"] = True
                rec["finished_at"] = ev.get("timestamp")
                rec["status"] = ev.get("status") or ("ok" if etype == "task_end" else "failed")
                rec["elapsed_ms"] = ev.get("elapsed_ms")
                rec["retry_count"] = max(int(rec["retry_count"]), int(ev.get("retry_count") or 0))
                rec["output_ids"] = list(ev.get("output_ids") or [])
                rec["token_usage"] = ev.get("token_usage")
                rec["errors"] = list(ev.get("errors") or [])
                rec["warnings"] = list(ev.get("warnings") or [])
                rec["escalation"] = dict(ev.get("escalation") or rec["escalation"])
                rec["changes"] = dict(ev.get("changes") or rec["changes"])
                rec["approval_status"] = ev.get("approval_status") or rec["approval_status"]
                rec["needs_review"] = bool(ev.get("needs_review", False))
                rec["review_reasons"] = list(ev.get("review_reasons") or [])

    # Resolve incomplete (end-only) or open runs using OS lease probe
    active_dir = audit_dir / "active"
    for rid, rec in runs.items():
        if rec["has_end_event"] and not rec["has_start_event"]:
            rec["record_incomplete"] = True
            rec["original_end_status"] = rec["status"]
            rec["status"] = "incomplete_record"
            rec["needs_review"] = True
            rec["errors"] = list(rec["errors"]) + [
                {
                    "code": "missing_task_start",
                    "message": "仅有结束事件、缺少 task_start 开始事件，审计记录不完整（不得计为正常完成）",
                }
            ]
        elif rec["finished_at"] is None:
            if is_lease_held(active_dir / f"{rid}.lease"):
                rec["status"] = "running"
            else:
                rec["status"] = "interrupted"

    # Load and attach reviews without mutating runs
    for rvf in sorted(audit_dir.glob("reviews-*.jsonl")):
        for rv in _read_jsonl_safe(rvf, f".pkb/audit/{rvf.name}", corrupted):
            reviews.append(rv)
            tid = str(rv.get("target_run_id") or "")
            if tid and tid in runs:
                runs[tid]["reviews"].append(rv)

    return runs, reviews, corrupted


def trace_run(root: Path, run_id: str) -> dict[str, Any]:
    """Query the full stitched execution trace (across months & reviews) for a given run_id."""
    runs, _, corrupted = _load_all_audit_data(root)
    if run_id not in runs:
        return {
            "ok": False,
            "reason": "run_not_found",
            "run_id": run_id,
            "corrupted_lines": corrupted,
            "coverage_scope_note": COVERAGE_SCOPE_NOTE,
            "message": f"未找到任务记录: {run_id}",
        }
    return {
        "ok": True,
        "run": runs[run_id],
        "corrupted_lines": corrupted,
        "coverage_scope_note": COVERAGE_SCOPE_NOTE,
        "message": f"已定位任务 {run_id}（状态: {runs[run_id]['status']}）",
    }


def record_review(
    root: Path,
    *,
    target_run_id: str,
    reviewer: str,
    verdict: str,
    audit_mode: str = "manual",
    issue_tags: list[str] | None = None,
    correction_action: str = "",
    unresolved_followup: bool = False,
    notes: str = "",
    timestamp: dt.datetime | None = None,
) -> dict[str, Any]:
    """Append an immutable review/correction receipt linked to target_run_id."""
    root = root.resolve()
    runs, _, _ = _load_all_audit_data(root)
    if target_run_id not in runs:
        return {"ok": False, "reason": "run_not_found", "target_run_id": target_run_id, "message": f"找不到目标任务: {target_run_id}"}

    ts = timestamp or dt.datetime.now()
    dirs = ensure_audit_dirs(root)
    review_id = f"REV-{ts.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    entry = {
        "schema_version": "audit-review-0.1",
        "review_id": review_id,
        "reviewed_at": ts.isoformat(timespec="seconds"),
        "target_run_id": target_run_id,
        "reviewer": reviewer,
        "audit_mode": audit_mode,
        "verdict": verdict,
        "issue_tags": list(issue_tags or []),
        "correction_action": sanitize_string(correction_action),
        "unresolved_followup": bool(unresolved_followup),
        "notes": sanitize_string(notes),
    }
    rv_file = _reviews_file_for_ts(dirs["audit"], ts)
    _append_jsonl_event(root, rv_file, entry)
    return {
        "ok": True,
        "review_id": review_id,
        "review_file": str(rv_file.relative_to(root).as_posix()),
        "review": entry,
        "message": f"已追加审查回执 {review_id} -> {target_run_id}",
    }


def _resolve_date_window(
    *,
    start_date: str | None,
    end_date: str | None,
    days: int | None,
    month: str | None,
    today: dt.date | None = None,
) -> tuple[dt.date, dt.date, str]:
    ref_today = today or dt.date.today()
    if month:
        y_str, m_str = month.split("-", 1)
        y, m = int(y_str), int(m_str)
        s = dt.date(y, m, 1)
        if m == 12:
            e = dt.date(y + 1, 1, 1) - dt.timedelta(days=1)
        else:
            e = dt.date(y, m + 1, 1) - dt.timedelta(days=1)
        return s, e, f"month:{month}"
    e = dt.date.fromisoformat(end_date) if end_date else ref_today
    if start_date:
        s = dt.date.fromisoformat(start_date)
        return s, e, f"range:{s.isoformat()}..{e.isoformat()}"
    win_days = days if days is not None else 15
    s = e - dt.timedelta(days=max(win_days - 1, 0))
    return s, e, f"last_{win_days}_days"


def generate_audit_digest(
    root: Path,
    *,
    start_date: str | None = None,
    end_date: str | None = None,
    days: int | None = None,
    month: str | None = None,
    module: str | None = None,
    seed: int = 20261220,
    sample_rate: float = 0.2,
    min_per_module: int = 2,
    max_per_module: int = 5,
    anomaly_inline_limit: int = 15,
    save_files: bool = False,
    today: dt.date | None = None,
) -> dict[str, Any]:
    """Generate low-Token audit summary + deterministic reproducible normal sampling."""
    root = root.resolve()
    dirs = ensure_audit_dirs(root)
    win_start, win_end, window_label = _resolve_date_window(
        start_date=start_date, end_date=end_date, days=days, month=month, today=today
    )

    runs, all_reviews, corrupted = _load_all_audit_data(root)
    matched: list[dict[str, Any]] = []
    for rec in runs.values():
        ts_str = rec.get("started_at") or rec.get("finished_at") or ""
        ts_dt = _parse_iso_dt(ts_str)
        if ts_dt is None:
            continue
        rdate = ts_dt.date()
        if not (win_start <= rdate <= win_end):
            continue
        if module and rec.get("task_module") != module:
            continue
        matched.append(rec)

    matched.sort(key=lambda r: (r.get("started_at") or "", r["run_id"]))

    by_module: Counter[str] = Counter()
    by_actor: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    model_calls = 0
    total_retries = 0
    elapsed_list: list[float] = []
    prompt_tok_sum = 0
    comp_tok_sum = 0
    total_tok_sum = 0
    tok_reported = 0
    tok_eligible = 0
    escalations = 0
    user_rejections_and_corrections: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []
    normal_by_mod: dict[str, list[dict[str, Any]]] = defaultdict(list)
    issue_freq: Counter[str] = Counter()

    for rec in matched:
        mod = str(rec.get("task_module") or "UNKNOWN")
        st = str(rec.get("status") or "unknown")
        by_module[mod] += 1
        by_actor[str(rec.get("actor") or "unknown")] += 1
        status_counts[st] += 1
        if rec.get("model"):
            model_calls += 1
        total_retries += int(rec.get("retry_count") or 0)
        if rec.get("elapsed_ms") is not None:
            elapsed_list.append(float(rec["elapsed_ms"]))

        if rec.get("model") and rec.get("finished_at") is not None:
            tok_eligible += 1
            tu = rec.get("token_usage")
            if isinstance(tu, dict) and (tu.get("total_tokens") is not None or tu.get("prompt_tokens") is not None):
                tok_reported += 1
                prompt_tok_sum += int(tu.get("prompt_tokens") or 0)
                comp_tok_sum += int(tu.get("completion_tokens") or 0)
                total_tok_sum += int(tu.get("total_tokens") or ((tu.get("prompt_tokens") or 0) + (tu.get("completion_tokens") or 0)))

        if rec.get("escalation", {}).get("escalated"):
            escalations += 1

        if rec.get("approval_status") == "rejected_by_user":
            user_rejections_and_corrections.append({"kind": "user_rejection", "run_id": rec["run_id"], "module": mod, "summary": rec.get("task_summary")})
        for rv in rec.get("reviews", []):
            if rv.get("correction_action") or rv.get("verdict") in ("minor_issue", "major_error", "rejected"):
                user_rejections_and_corrections.append(
                    {
                        "kind": "review_correction",
                        "run_id": rec["run_id"],
                        "review_id": rv.get("review_id"),
                        "verdict": rv.get("verdict"),
                        "correction_action": rv.get("correction_action"),
                    }
                )
            for tag in rv.get("issue_tags") or []:
                issue_freq[f"review:{tag}"] += 1

        for err in rec.get("errors") or []:
            issue_freq[f"error:{err.get('code', 'unknown')}"] += 1
        for warn in rec.get("warnings") or []:
            issue_freq[f"warning:{warn.get('code', 'unknown')}"] += 1

        is_anomaly = (
            st in ("failed", "blocked", "interrupted", "escalated", "warning", "incomplete_record")
            or bool(rec.get("record_incomplete"))
            or bool(rec.get("errors"))
            or bool(rec.get("needs_review"))
        )
        if is_anomaly:
            anomalies.append(
                {
                    "run_id": rec["run_id"],
                    "module": mod,
                    "status": st,
                    "errors": rec.get("errors") or [],
                    "approval_status": rec.get("approval_status"),
                    "diff_ref": rec.get("changes", {}).get("diff_ref"),
                    "summary": rec.get("task_summary"),
                }
            )
        elif st == "ok":
            normal_by_mod[mod].append(rec)

    # Deterministic stratified sampling of normal ok tasks
    rng = random.Random(seed)
    sampled_normal: list[dict[str, Any]] = []
    for mod in sorted(normal_by_mod.keys()):
        pool = sorted(normal_by_mod[mod], key=lambda r: r["run_id"])
        k = min(len(pool), max(min_per_module, min(max_per_module, round(len(pool) * sample_rate))))
        chosen = sorted(rng.sample(pool, k), key=lambda r: r["run_id"])
        for c in chosen:
            sampled_normal.append(
                {
                    "run_id": c["run_id"],
                    "module": mod,
                    "input_ids": c.get("input_ids") or [],
                    "output_ids": c.get("output_ids") or [],
                    "summary": c.get("task_summary"),
                }
            )

    # Prior unresolved followup items across all reviews where target isn't subsequently marked resolved/pass
    latest_review_by_run: dict[str, dict[str, Any]] = {}
    for rv in sorted(all_reviews, key=lambda x: (x.get("reviewed_at") or "", x.get("review_id") or "")):
        tid = str(rv.get("target_run_id") or "")
        if tid:
            latest_review_by_run[tid] = rv
    unresolved_prior = [
        {
            "review_id": rv.get("review_id"),
            "target_run_id": tid,
            "reviewed_at": rv.get("reviewed_at"),
            "issue_tags": rv.get("issue_tags") or [],
            "notes": rv.get("notes") or "",
        }
        for tid, rv in latest_review_by_run.items()
        if rv.get("unresolved_followup") is True
    ]

    elapsed_sorted = sorted(elapsed_list)
    avg_ms = round(sum(elapsed_sorted) / len(elapsed_sorted), 2) if elapsed_sorted else 0.0
    p95_ms = round(elapsed_sorted[min(len(elapsed_sorted) - 1, int(0.95 * (len(elapsed_sorted) - 1)))], 2) if elapsed_sorted else 0.0

    digest_id = f"digest-{win_start.strftime('%Y%m%d')}-{win_end.strftime('%Y%m%d')}"
    anomaly_overflow = len(anomalies) > anomaly_inline_limit
    anomaly_detail_ref: str | None = None
    inline_anomalies = anomalies[:anomaly_inline_limit] if anomaly_overflow else anomalies

    if save_files or anomaly_overflow:
        detail_path = dirs["digests"] / f"{digest_id}-anomalies.json"
        detail_path.write_text(
            json.dumps(
                {"digest_id": digest_id, "window": window_label, "anomaly_total": len(anomalies), "anomalies": anomalies},
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        anomaly_detail_ref = f".pkb/audit/digests/{detail_path.name}"

    summary_data = {
        "ok": True,
        "digest_id": digest_id,
        "window": {"label": window_label, "start_date": win_start.isoformat(), "end_date": win_end.isoformat(), "module_filter": module},
        "coverage_scope_note": COVERAGE_SCOPE_NOTE,
        "total_runs": len(matched),
        "by_module": dict(sorted(by_module.items())),
        "by_actor": dict(sorted(by_actor.items())),
        "status_counts": {
            "ok": status_counts.get("ok", 0),
            "failed": status_counts.get("failed", 0),
            "blocked": status_counts.get("blocked", 0),
            "interrupted": status_counts.get("interrupted", 0),
            "incomplete_record": status_counts.get("incomplete_record", 0),
            "running": status_counts.get("running", 0),
            "escalated": status_counts.get("escalated", 0),
            "warning": status_counts.get("warning", 0),
        },
        "model_and_latency": {
            "model_calls": model_calls,
            "total_retries": total_retries,
            "avg_elapsed_ms": avg_ms,
            "p95_elapsed_ms": p95_ms,
        },
        "token_stats": {
            "prompt_tokens": prompt_tok_sum,
            "completion_tokens": comp_tok_sum,
            "total_tokens": total_tok_sum,
            "reported_model_runs": tok_reported,
            "eligible_model_runs": tok_eligible,
            "coverage_ratio": round(tok_reported / tok_eligible, 4) if tok_eligible > 0 else None,
        },
        "escalation_count": escalations,
        "user_rejections_and_corrections": user_rejections_and_corrections,
        "anomalies": {
            "total": len(anomalies),
            "truncated_in_inline_view": anomaly_overflow,
            "all_anomaly_ids": [a["run_id"] for a in anomalies],
            "inline_items": inline_anomalies,
            "full_detail_file": anomaly_detail_ref,
        },
        "normal_sampling": {
            "seed": seed,
            "sample_rate": sample_rate,
            "min_per_module": min_per_module,
            "max_per_module": max_per_module,
            "sampled_count": len(sampled_normal),
            "sampled_run_ids": [s["run_id"] for s in sampled_normal],
            "items": sampled_normal,
        },
        "high_frequency_issues": [{"issue": k, "count": v} for k, v in issue_freq.most_common(10)],
        "unresolved_prior_issues": unresolved_prior,
        "corrupted_jsonl_lines": corrupted,
    }

    md_lines = [
        f"# PKB 审计摘要 | {digest_id} ({win_start.isoformat()} ~ {win_end.isoformat()})",
        f"- 覆盖口径：{COVERAGE_SCOPE_NOTE}",
        f"- 总任务数：**{summary_data['total_runs']}** | 按模块：{json.dumps(summary_data['by_module'], ensure_ascii=False)}",
        (
            f"- 状态分布：成功 `{summary_data['status_counts']['ok']}` | "
            f"失败 `{summary_data['status_counts']['failed']}` | "
            f"阻断 `{summary_data['status_counts']['blocked']}` | "
            f"中断 `{summary_data['status_counts']['interrupted']}` | "
            f"记录不完整 `{summary_data['status_counts']['incomplete_record']}` | "
            f"运行中 `{summary_data['status_counts']['running']}` | "
            f"升级L3 `{summary_data['status_counts']['escalated']}`"
        ),
        f"- 模型与耗时：模型调用 `{model_calls}` 次 | 重试 `{total_retries}` 次 | 平均 `{avg_ms} ms` | P95 `{p95_ms} ms`",
        (
            f"- Token 用量（仅统计真实回报）：总 `{total_tok_sum}` (prompt `{prompt_tok_sum}` / completion `{comp_tok_sum}`) | "
            f"统计覆盖率 `{tok_reported}/{tok_eligible}`"
        ),
        f"- 上级介入次数：`{escalations}` | 用户拒单与审查纠正：`{len(user_rejections_and_corrections)}` 条 | JSONL 坏行隔离：`{len(corrupted)}` 条",
        "",
        f"## 异常任务清单（共 {len(anomalies)} 条）",
    ]
    if anomalies:
        md_lines.append(f"- 完整异常 ID：{', '.join(summary_data['anomalies']['all_anomaly_ids'])}")
        if anomaly_detail_ref:
            md_lines.append(f"- **完整明细文件**：`{anomaly_detail_ref}`（摘要内仅展示前 {len(inline_anomalies)} 条，汇总数与明细一致）")
        for a in inline_anomalies:
            err_str = "; ".join(f"{e.get('code')}" for e in a["errors"]) or "-"
            md_lines.append(f"  - `{a['run_id']}` [{a['module']}] `{a['status']}` | {err_str} | {a['summary']}")
    else:
        md_lines.append("- 本期无异常或阻断任务。")

    md_lines.append("")
    md_lines.append(f"## 正常任务分层抽样（seed=`{seed}`，共 {len(sampled_normal)} 条）")
    if sampled_normal:
        for s in sampled_normal:
            md_lines.append(f"  - `{s['run_id']}` [{s['module']}] in={s['input_ids']} out={s['output_ids']} | {s['summary']}")
    else:
        md_lines.append("- 本期无可抽样正常任务。")

    md_lines.append("")
    md_lines.append("## 用户拒单、纠正与高频问题")
    if user_rejections_and_corrections:
        for uc in user_rejections_and_corrections:
            md_lines.append(f"  - {uc}")
    if summary_data["high_frequency_issues"]:
        md_lines.append("- 高频问题：" + ", ".join(f"{x['issue']}({x['count']})" for x in summary_data["high_frequency_issues"]))
    else:
        md_lines.append("- 无高频异常聚合项。")

    md_lines.append("")
    md_lines.append(f"## 上次审计遗留问题（{len(unresolved_prior)} 条）")
    if unresolved_prior:
        for u in unresolved_prior:
            md_lines.append(f"  - `{u['review_id']}` -> `{u['target_run_id']}` | {u['issue_tags']} | {u['notes']}")
    else:
        md_lines.append("- 无未关闭遗留问题。")

    markdown_text = "\n".join(md_lines) + "\n"
    summary_data["markdown"] = markdown_text

    if save_files:
        md_file = dirs["digests"] / f"{digest_id}.md"
        js_file = dirs["digests"] / f"{digest_id}.json"
        md_file.write_text(markdown_text, encoding="utf-8")
        js_file.write_text(json.dumps({k: v for k, v in summary_data.items() if k != "markdown"}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        summary_data["saved_markdown_path"] = str(md_file)
        summary_data["saved_json_path"] = str(js_file)

    return summary_data


def create_escalation_request(
    root: Path,
    *,
    task_goal: str,
    current_progress: str,
    involved_ids: list[str],
    completed_actions: list[str],
    escalation_reasons: list[str],
    evidence_refs: list[str],
    qwen_suggestions: list[str],
    decisions_required: list[str],
    requires_user_authorization: bool,
    run_id: str | None = None,
    target_l3: str = "astra_gpt_or_gemini",
) -> dict[str, Any]:
    """Create a local structured L3 escalation handoff JSON & Markdown (never calls external APIs)."""
    root = root.resolve()
    dirs = ensure_audit_dirs(root)
    now = dt.datetime.now()
    esc_id = f"ESC-{now.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    payload = sanitize_audit_payload(
        {
            "schema_version": "audit-escalation-0.1",
            "escalation_id": esc_id,
            "created_at": now.isoformat(timespec="seconds"),
            "execution_mode": "local_file_only_no_external_api",
            "run_id": run_id,
            "target_l3": target_l3,
            "task_goal": task_goal,
            "current_progress": current_progress,
            "involved_ids": list(involved_ids),
            "completed_actions": list(completed_actions),
            "escalation_reasons": list(escalation_reasons),
            "evidence_refs": list(evidence_refs),
            "qwen_suggestions": list(qwen_suggestions),
            "decisions_required": list(decisions_required),
            "requires_user_authorization": bool(requires_user_authorization),
        }
    )

    json_path = dirs["escalations"] / f"{esc_id}.json"
    with AuditLock(root, owner="create-escalation"):
        json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "escalation_id": esc_id,
        "escalation_rel_path": f".pkb/audit/escalations/{json_path.name}",
        "escalation_path": str(json_path),
        "request": payload,
        "message": f"已生成本地上级 AI 结构化审查请求: {esc_id}",
    }
