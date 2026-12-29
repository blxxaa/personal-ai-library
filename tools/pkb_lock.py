"""Unified exclusive write lock, WAL state management, and controlled orphan tmp cleanup.

Uses OS kernel byte-range / flock locks so that hard process termination (e.g., os._exit,
SIGKILL, TaskKill) automatically releases the kernel lock without relying on PID/timeout heuristics.
Supports intra-process reentrancy so internal calls (e.g., apply_update -> build_index) never deadlock.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any

if os.name == "nt":
    import msvcrt
else:
    import fcntl


# Reentrancy table keyed by (resolved_root_str, thread_ident) -> [fd, depth]
_ACTIVE_LOCKS: dict[tuple[str, int], list[Any]] = {}
_THREAD_GUARD = threading.Lock()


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
    flags = os.O_CREAT | os.O_RDWR
    fd = os.open(str(lock_path), flags, 0o666)
    # On Windows, if another process currently holds a byte-range lock on byte 0
    # and the file was just created (st_size == 0), writing at offset 0 raises PermissionError.
    # Let _acquire_os_lock handle contention instead of writing before locking.
    try:
        if os.fstat(fd).st_size == 0:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"0")
    except PermissionError:
        pass
    return fd


class WriteLockTimeoutError(TimeoutError):
    """Raised when exclusive write lock cannot be acquired within timeout."""


class WriteLock:
    """Cross-process exclusive + intra-process reentrant write lock for a PKB root."""

    def __init__(self, root: Path, *, owner: str = "write-op", timeout_s: float = 15.0) -> None:
        self.root = root.resolve()
        self.owner = owner
        self.timeout_s = timeout_s
        self.tx_id = uuid.uuid4().hex[:12]
        self._lock_key = (str(self.root), threading.get_ident())
        self._is_reentrant = False
        self._fd: int | None = None

    def __enter__(self) -> "WriteLock":
        with _THREAD_GUARD:
            existing = _ACTIVE_LOCKS.get(self._lock_key)
            if existing is not None:
                existing[1] += 1
                self._is_reentrant = True
                return self

        lock_path = self.root / ".pkb" / ".pkb.lock"
        meta_path = self.root / ".pkb" / ".pkb.lock.meta"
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
                    holder = read_lock_meta(self.root)
                    raise WriteLockTimeoutError(
                        f"无法获取写入排他锁 ({lock_path})，超时 {self.timeout_s}s；当前持有者信息: {holder}"
                    )
                time.sleep(0.03)

        with _THREAD_GUARD:
            _ACTIVE_LOCKS[self._lock_key] = [self._fd, 1]

        meta = {
            "owner": self.owner,
            "pid": os.getpid(),
            "tx_id": self.tx_id,
            "acquired_at": dt.datetime.now().isoformat(timespec="seconds"),
        }
        try:
            meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._is_reentrant:
            with _THREAD_GUARD:
                entry = _ACTIVE_LOCKS.get(self._lock_key)
                if entry is not None and entry[1] > 1:
                    entry[1] -= 1
            return

        meta_path = self.root / ".pkb" / ".pkb.lock.meta"
        try:
            if meta_path.exists():
                meta_path.unlink(missing_ok=True)
        except OSError:
            pass

        with _THREAD_GUARD:
            entry = _ACTIVE_LOCKS.pop(self._lock_key, None)
        fd = entry[0] if entry is not None else self._fd
        if fd is not None:
            try:
                _release_os_lock(fd)
            finally:
                os.close(fd)
                self._fd = None


def read_lock_meta(root: Path) -> dict[str, Any] | None:
    meta_path = root.resolve() / ".pkb" / ".pkb.lock.meta"
    if not meta_path.is_file():
        return None
    try:
        return json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def is_write_locked(root: Path) -> bool:
    """Non-blocking probe to check whether an active write lock is held by any process/thread."""
    root = root.resolve()
    key = (str(root), threading.get_ident())
    with _THREAD_GUARD:
        if key in _ACTIVE_LOCKS:
            return True
    lock_path = root / ".pkb" / ".pkb.lock"
    if not lock_path.exists():
        return False
    fd = _ensure_lock_file(lock_path)
    try:
        _acquire_os_lock(fd)
        _release_os_lock(fd)
        return False
    except OSError:
        return True
    finally:
        os.close(fd)


def atomic_write_bytes(target: Path, data: bytes, *, tmp_name: str | None = None) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(tmp_name or f"{target.name}.tmp.{os.getpid()}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, target)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_text(target: Path, text: str, *, tmp_name: str | None = None) -> None:
    atomic_write_bytes(target, text.encode("utf-8"), tmp_name=tmp_name)


def read_wal(root: Path) -> dict[str, Any] | None:
    wal_path = root.resolve() / ".pkb" / "wal.json"
    if not wal_path.is_file():
        return None
    try:
        return json.loads(wal_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"stage": "corrupted", "raw_path": str(wal_path)}


def write_wal(root: Path, data: dict[str, Any]) -> None:
    wal_path = root.resolve() / ".pkb" / "wal.json"
    text = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    atomic_write_text(wal_path, text, tmp_name=f"wal.json.tmp.{os.getpid()}")


def clear_wal(root: Path) -> None:
    wal_path = root.resolve() / ".pkb" / "wal.json"
    if wal_path.exists():
        wal_path.unlink(missing_ok=True)


def list_controlled_publish_tmps(root: Path) -> list[Path]:
    """List only PKB-controlled temporary files (never arbitrary user .tmp files)."""
    root = root.resolve()
    found: list[Path] = []
    mgmt_dir = root / "vault" / "00-管理中心"
    state_dir = root / ".pkb"
    vault_dir = root / "vault"

    if mgmt_dir.is_dir():
        found.extend(sorted(mgmt_dir.glob("INDEX.tsv.tmp.*")))
    if state_dir.is_dir():
        found.extend(sorted(state_dir.glob("index-state.json.tmp.*")))
        found.extend(sorted(state_dir.glob("id-registry.json.tmp.*")))
        found.extend(sorted(state_dir.glob("wal.json.tmp.*")))
    if vault_dir.is_dir():
        for folder in ("01-资料档案", "02-主题知识", "03-实践经验"):
            sub = vault_dir / folder
            if sub.is_dir():
                found.extend(sorted(sub.rglob("*.pkb.tmp.*")))
    return found


def cleanup_orphaned_publish_tmps(root: Path) -> list[str]:
    """Must only be called while holding WriteLock so no live publisher owns these tmps."""
    root = root.resolve()
    key = (str(root), threading.get_ident())
    with _THREAD_GUARD:
        if key not in _ACTIVE_LOCKS:
            raise RuntimeError("cleanup_orphaned_publish_tmps 必须在持有 WriteLock 时调用")

    cleaned: list[str] = []
    for p in list_controlled_publish_tmps(root):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            p.unlink(missing_ok=True)
            cleaned.append(rel)
    return cleaned
