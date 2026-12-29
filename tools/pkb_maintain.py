"""M5-MAINTAIN: Read-only vault health inspection, knowledge staleness review,
desensitized biweekly execution audit, and controlled maintenance preview module.

Boundaries (04-D.5):
- Strictly read-only by default, 0 Qwen4 model calls during normal inspections.
- Reuses `pkb_core`, `pkb_ops`, `pkb_write`, `pkb_lock`, `pkb_audit`, and `pkb_digest`.
- NEVER auto-recovers WAL, auto-deletes originals/backups, auto-compresses logs,
  auto-modifies `status` / `verified_at`, auto-confirms previews, or calls cloud APIs.
- All outputs are desensitized and cleanly separate verified facts from advisory suggestions.
"""

from __future__ import annotations

import datetime as dt
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from pkb_audit import (
    COVERAGE_SCOPE_NOTE,
    _load_all_audit_data,
    _parse_iso_dt,
    _resolve_date_window,
    run_audited_task,
    sanitize_audit_payload,
    sanitize_string,
)
from pkb_core import (
    ID_RE,
    check_index_freshness,
    resolve_safe_relpath,
    validate_pkb,
)
from pkb_digest import load_user_value_profile
from pkb_lock import is_write_locked, list_controlled_publish_tmps, read_wal
from pkb_ops import (
    check_impact,
    prepare_clear_review,
    prepare_impact_mark,
    prepare_rename,
)
from pkb_write import _load_registry

SCHEMA_VERSION = "m5-maintain-0.1"
HIGH_VOLATILITY_TERMS = (
    "模型",
    "选型",
    "部署",
    "参数",
    "版本",
    "工具",
    "benchmark",
    "basalt",
    "qwen",
    "vram",
    "gpu",
    "api",
    "sdk",
    "pricing",
    "release",
    "框架",
    "插件",
    "配置",
    "exact_param_benchmark",
    "local_deploy",
)
HIGH_VOLATILITY_STALE_DAYS = 90
STATIC_GENTLE_NOTICE_DAYS = 365
BACKUP_ADVISORY_FILES = 100
BACKUP_ADVISORY_BYTES = 50 * 1024 * 1024
AUDIT_ADVISORY_BYTES = 20 * 1024 * 1024
DEFAULT_SLOW_MS = 30000.0
ASTRA_BRIEF_MAX_CHARS = 1800  # conservative bound keeping mixed CJK/ASCII safely <= 1350 tokens

_WIN_USER_HOME_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\/\s\"'`]+")
_WIN_USER_HOME_FWD_RE = re.compile(r"[A-Za-z]:/Users/[^\\/\s\"'`]+")
_POSIX_HOME_RE = re.compile(r"/(?:home|Users)/[^\\/\s\"'`]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def sanitize_maintain_text(text: str, *, max_len: int | None = None) -> str:
    """Scrub secrets, emails, and user home directory names from maintenance text."""
    eff_max = max_len if (isinstance(max_len, int) and max_len > 0) else 2_000_000
    out = sanitize_string(str(text or ""), max_len=eff_max)
    out = _WIN_USER_HOME_RE.sub("<USER_HOME>", out)
    out = _WIN_USER_HOME_FWD_RE.sub("<USER_HOME>", out)
    out = _POSIX_HOME_RE.sub("<USER_HOME>", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    if max_len is not None and len(out) > max_len:
        return out[:max_len] + "...[truncated]"
    return out


def sanitize_maintain_payload(obj: Any) -> Any:
    """Recursively desensitize dict/list/string maintenance payloads without dropping token stats."""
    audited = sanitize_audit_payload(obj)

    def _walk(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: _walk(val) for k, val in v.items()}
        if isinstance(v, list):
            return [_walk(item) for item in v]
        if isinstance(v, str):
            return sanitize_maintain_text(v)
        return v

    return _walk(audited)


def _estimate_tokens(text: str) -> int:
    """Conservative token estimator (~1.33 chars per token on mixed Chinese/ASCII)."""
    if not text:
        return 0
    return max(1, round(len(text) * 0.75))


def _dir_storage_stats(target_dir: Path) -> dict[str, Any]:
    if not target_dir.is_dir():
        return {"exists": False, "file_count": 0, "total_bytes": 0, "total_mb": 0.0}
    files = [p for p in target_dir.rglob("*") if p.is_file() and p.name != ".gitkeep"]
    total_bytes = 0
    for p in files:
        try:
            total_bytes += p.stat().st_size
        except OSError:
            pass
    return {
        "exists": True,
        "file_count": len(files),
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 4),
    }


def _parse_iso_date_safe(raw: Any) -> dt.date | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def _is_high_volatility_note(note: Any) -> bool:
    tags = note.meta.get("tags") if isinstance(note.meta.get("tags"), list) else []
    haystack = " ".join(
        [
            str(note.title or ""),
            str(note.meta.get("summary") or ""),
            str(note.meta.get("scope") or ""),
            str(note.meta.get("env") or ""),
            " ".join(str(t) for t in tags),
        ]
    ).lower()
    return any(term in haystack for term in HIGH_VOLATILITY_TERMS)


def _read_escalations_readonly(audit_dir_parent: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read `.pkb/audit/escalations/ESC-*.json` strictly read-only if directory exists."""
    esc_dir = audit_dir_parent.resolve() / ".pkb" / "audit" / "escalations"
    if not esc_dir.is_dir():
        return [], []
    items: list[dict[str, Any]] = []
    corrupted: list[dict[str, Any]] = []
    for p in sorted(esc_dir.glob("ESC-*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                items.append(data)
            else:
                corrupted.append({"file": f".pkb/audit/escalations/{p.name}", "error": "escalation JSON 非对象"})
        except (OSError, json.JSONDecodeError) as exc:
            corrupted.append({"file": f".pkb/audit/escalations/{p.name}", "error": sanitize_maintain_text(str(exc), max_len=140)})
    return items, corrupted


def run_vault_health_check(
    pkb_root: Path,
    *,
    audit_root: Path | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Read-only 10-point PKB health check classifying blocking, review, suggestion, and info items."""
    pkb_root = pkb_root.resolve()
    eff_audit_root = audit_root.resolve() if audit_root is not None else pkb_root
    ref_now = now or dt.datetime.now()

    blocking_errors: list[dict[str, Any]] = []
    review_required: list[dict[str, Any]] = []
    maintenance_suggestions: list[dict[str, Any]] = []
    info_notices: list[dict[str, Any]] = []

    # 1, 2, 4, 5, 10 via existing deterministic validate_pkb
    val = validate_pkb(pkb_root)
    notes = val.get("notes") or []
    _, reg = _load_registry(pkb_root)
    freshness = check_index_freshness(pkb_root)

    cycle_issues = [i for i in val["issues"] if i["code"] == "DEPENDENCY_CYCLE"]
    link_issues = [i for i in val["issues"] if i["code"] in {"BROKEN_WIKILINK", "BROKEN_SUPERSEDED_BY", "UNEXPECTED_SUPERSEDED_BY"}]
    registry_issues = [i for i in val["issues"] if i["code"].startswith("ID_REGISTRY") or i["code"] in {"DUPLICATE_ID", "FILENAME_ID_MISMATCH", "MISSING_DIR_PREFIX"}]
    raw_issues = [i for i in val["issues"] if "RAW_" in i["code"] or i["code"] in {"HASH_FILE_MISSING", "HASH_TARGET_NOT_FOUND", "SHA256_MISMATCH"}]
    yaml_meta_issues = [
        i
        for i in val["issues"]
        if i not in cycle_issues and i not in link_issues and i not in registry_issues and i not in raw_issues
    ]

    for iss in val["issues"]:
        entry = {
            "category": (
                "dependency_cycle"
                if iss in cycle_issues
                else "wikilink_or_dep"
                if iss in link_issues
                else "id_registry"
                if iss in registry_issues
                else "original_or_hash"
                if iss in raw_issues
                else "yaml_or_schema"
            ),
            "code": iss["code"],
            "file": iss["file"],
            "message": iss["message"],
        }
        if iss["level"] == "ERROR":
            blocking_errors.append(entry)
        elif iss["level"] == "WARNING":
            review_required.append(entry)
        else:
            info_notices.append(entry)

    # 3. Index freshness
    if not freshness.get("fresh"):
        blocking_errors.append(
            {
                "category": "index_freshness",
                "code": f"INDEX_{str(freshness.get('reason') or 'STALE').upper()}",
                "file": "vault/00-管理中心/INDEX.tsv",
                "message": str(freshness.get("message") or "索引未同步或校验失败"),
            }
        )

    from pkb_archive import health
    receipts = health(pkb_root, notes)
    for sid, info in receipts.items():
        if info.get("error"):
            blocking_errors.append({"category": "archive", "code": info["error"].upper(),
                                    "file": sid, "message": f"{sid} 归档核验失败，请检查原件及证据包"})
        elif not info["online"] and info["backup_verified"]:
            info_notices.append({"category": "archive", "code": "ARCHIVE_ORIGINAL_AVAILABLE",
                                 "file": sid, "message": f"{sid} 待入库原片离线，长期副本已核验"})
    # 5b. Additional external original / evidence path checks (never scans disk)
    missing_external_sources: list[dict[str, str]] = []
    raw_dir = pkb_root / "raw"
    for n in notes:
        if n.meta.get("type") == "source" and str(n.meta.get("source_kept") or "") == "external":
            src_val = str(n.meta.get("source") or "").strip()
            if src_val and not re.match(r"^(?:https?://|local:|external:)", src_val, re.I):
                # Check Windows drive-letter or POSIX absolute path only if explicitly stated
                p_ext = Path(src_val)
                if p_ext.is_absolute() and not p_ext.is_file() and not receipts.get(n.meta.get("id"), {}).get("backup_verified"):
                    missing_external_sources.append({"id": str(n.meta.get("id")), "file": n.rel_path, "source": src_val})
                    review_required.append(
                        {
                            "category": "external_source_missing",
                            "code": "EXTERNAL_ORIGINAL_MISSING",
                            "file": n.rel_path,
                            "message": f"external 来源登记的本地路径当前不存在: {src_val}",
                        }
                    )
        # Also verify raw_path dir exists when meta declares raw_path cleanly
        rp = str(n.meta.get("raw_path") or "").strip()
        if rp and not any(r["file"] == n.rel_path and "RAW" in r["code"] for r in raw_issues):
            safe_rp, perr = resolve_safe_relpath(raw_dir, rp)
            if perr or safe_rp is None or not safe_rp.exists():
                review_required.append(
                    {
                        "category": "evidence_path",
                        "code": "RAW_EVIDENCE_PATH_MISSING",
                        "file": n.rel_path,
                        "message": f"笔记声明的 raw_path 不存在: {rp}",
                    }
                )

    # 6. Pending WAL, write lock, orphan tmps, reserved ledger IDs & work/preview inspection
    wal_data = read_wal(pkb_root)
    write_locked = is_write_locked(pkb_root)
    orphan_tmps = [str(p.relative_to(pkb_root).as_posix()) for p in list_controlled_publish_tmps(pkb_root)]
    reserved_entries = [
        {"id": e.get("id"), "type": e.get("type"), "created_at": e.get("created_at"), "task_key": e.get("task_key")}
        for e in (reg.get("entries") or [])
        if isinstance(e, dict) and e.get("status") == "reserved"
    ]

    preview_dir = pkb_root / "work" / "preview"
    abnormal_previews: list[dict[str, Any]] = []
    preview_json_count = 0
    if preview_dir.is_dir():
        pjsons = sorted(preview_dir.glob("*.preview.json"))
        preview_json_count = len(pjsons)
        expected_mds: set[str] = set()
        for pj in pjsons:
            try:
                pdata = json.loads(pj.read_text(encoding="utf-8"))
                if not isinstance(pdata, dict):
                    raise ValueError("预览 JSON 顶层须为对象")
                if pdata.get("preview_md_rel_path"):
                    expected_mds.add(Path(str(pdata["preview_md_rel_path"])).name)
                if pdata.get("target_rel_path"):
                    # single-entry preview uses <ID>-<short>.preview.md or <ID>.update.preview.md
                    expected_mds.update(m.name for m in preview_dir.glob(f"{pdata.get('id', '')}*.preview.md"))
                for fmeta in pdata.get("files") or []:
                    if isinstance(fmeta, dict) and fmeta.get("preview_md_rel_path"):
                        expected_mds.add(Path(str(fmeta["preview_md_rel_path"])).name)
                if pdata.get("confirmed") and not pdata.get("applied"):
                    abnormal_previews.append({"file": pj.name, "issue": "confirmed_but_unapplied"})
                    review_required.append(
                        {
                            "category": "preview_state",
                            "code": "PREVIEW_CONFIRMED_UNAPPLIED",
                            "file": f"work/preview/{pj.name}",
                            "message": f"预览 {pj.name} 已确认但尚未执行 apply-update",
                        }
                    )
                else:
                    ctime = _parse_iso_dt(str(pdata.get("created_at") or ""))
                    if ctime is not None and (ref_now - ctime).days >= 7 and not pdata.get("applied"):
                        abnormal_previews.append({"file": pj.name, "issue": "stale_unconfirmed_preview"})
                        maintenance_suggestions.append(
                            {
                                "category": "preview_cleanup_advisory",
                                "code": "STALE_UNCONFIRMED_PREVIEW",
                                "file": f"work/preview/{pj.name}",
                                "message": f"未确认预览 {pj.name} 已超过 7 天，可由人工决定确认提交或 abandon-entry（工具不会自动清理）",
                            }
                        )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                abnormal_previews.append({"file": pj.name, "issue": "corrupted_preview_json", "error": str(exc)})
                review_required.append(
                    {
                        "category": "preview_state",
                        "code": "CORRUPTED_PREVIEW_JSON",
                        "file": f"work/preview/{pj.name}",
                        "message": f"预览 JSON 损坏或不可读: {pj.name}",
                    }
                )
        for pmd in sorted(preview_dir.glob("*.preview.md")):
            if pmd.name not in expected_mds:
                abnormal_previews.append({"file": pmd.name, "issue": "orphan_preview_md"})
                review_required.append(
                    {
                        "category": "preview_state",
                        "code": "ORPHAN_PREVIEW_MD",
                        "file": f"work/preview/{pmd.name}",
                        "message": f"孤立预览 Markdown（无对应 .preview.json 索引）: {pmd.name}",
                    }
                )

    if wal_data is not None:
        blocking_errors.append(
            {
                "category": "pending_transaction",
                "code": "PENDING_WAL_EXISTS",
                "file": ".pkb/wal.json",
                "message": f"存在未完成 WAL 事务（op={wal_data.get('op')}, tx_id={wal_data.get('tx_id')}），请先由人工核查后决定是否运行 recover（本巡检绝不自动恢复）",
            }
        )
    if write_locked:
        review_required.append(
            {
                "category": "pending_transaction",
                "code": "ACTIVE_WRITE_LOCK",
                "file": ".pkb/.pkb.lock",
                "message": "当前检测到排他写入锁被占用",
            }
        )
    if orphan_tmps:
        review_required.append(
            {
                "category": "pending_transaction",
                "code": "ORPHAN_PUBLISH_TMPS",
                "file": orphan_tmps[0],
                "message": f"发现 {len(orphan_tmps)} 个残留发布临时文件（不自动删除）",
            }
        )
    if reserved_entries:
        maintenance_suggestions.append(
            {
                "category": "reserved_ids",
                "code": "RESERVED_IDS_PRESENT",
                "file": ".pkb/id-registry.json",
                "message": f"账本存在 {len(reserved_entries)} 个 reserved 预占编号: {', '.join(str(r['id']) for r in reserved_entries)}（按规则不自动作废）",
            }
        )

    # 7. Recovery conflict indicators (check WAL backup refs & audit log unresolved recovery_conflict)
    recovery_conflicts: list[dict[str, Any]] = []
    if wal_data is not None:
        bak_rel = str(wal_data.get("backup_rel_path") or "")
        if bak_rel and not (pkb_root / bak_rel).is_file():
            rc = {"source": "wal", "issue": "recovery_backup_missing", "detail": bak_rel}
            recovery_conflicts.append(rc)
            blocking_errors.append(
                {
                    "category": "recovery_conflict",
                    "code": "WAL_BACKUP_MISSING",
                    "file": bak_rel,
                    "message": f"WAL 引用的备份文件缺失: {bak_rel}",
                }
            )
        for wf in wal_data.get("files") or []:
            if isinstance(wf, dict) and wf.get("backup_rel_path") and not (pkb_root / str(wf["backup_rel_path"])).is_file():
                rc = {"source": "wal", "issue": "multi_update_backup_missing", "detail": str(wf["backup_rel_path"])}
                recovery_conflicts.append(rc)
                blocking_errors.append(
                    {
                        "category": "recovery_conflict",
                        "code": "WAL_BACKUP_MISSING",
                        "file": str(wf["backup_rel_path"]),
                        "message": f"多文件 WAL 引用的备份文件缺失: {wf['backup_rel_path']}",
                    }
                )

    # 8. Audit log corruption & incomplete tasks (strictly read-only if audit dir exists)
    audit_dir_exists = (eff_audit_root / ".pkb" / "audit").is_dir()
    audit_corrupted: list[dict[str, Any]] = []
    incomplete_runs: list[dict[str, Any]] = []
    interrupted_runs: list[dict[str, Any]] = []
    if audit_dir_exists:
        runs_map, _, audit_corrupted = _load_all_audit_data(eff_audit_root)
        esc_items, esc_corrupted = _read_escalations_readonly(eff_audit_root)
        audit_corrupted.extend(esc_corrupted)
        for cl in audit_corrupted:
            review_required.append(
                {
                    "category": "audit_integrity",
                    "code": "CORRUPTED_AUDIT_LINE",
                    "file": str(cl.get("file") or ".pkb/audit"),
                    "message": f"审计文件存在坏行或解析异常: {cl.get('error')}",
                }
            )
        for rid, rec in sorted(runs_map.items()):
            st = rec.get("status")
            if st == "incomplete_record":
                incomplete_runs.append({"run_id": rid, "module": rec.get("task_module"), "summary": rec.get("task_summary")})
                review_required.append(
                    {
                        "category": "audit_integrity",
                        "code": "INCOMPLETE_AUDIT_RECORD",
                        "file": ", ".join(rec.get("source_files") or [".pkb/audit"]),
                        "message": f"不完整审计记录 {rid}（缺少 task_start）",
                    }
                )
            elif st == "interrupted":
                interrupted_runs.append({"run_id": rid, "module": rec.get("task_module"), "summary": rec.get("task_summary")})
                review_required.append(
                    {
                        "category": "audit_integrity",
                        "code": "INTERRUPTED_RUN_RECORD",
                        "file": ", ".join(rec.get("source_files") or [".pkb/audit"]),
                        "message": f"意外中断未结束的任务记录 {rid}",
                    }
                )
            for err in rec.get("errors") or []:
                ecode = str(err.get("code") or "")
                if ecode in {"recovery_conflict", "recovery_backup_corrupted", "recovery_validation_failed"}:
                    rc = {"source": f"audit:{rid}", "issue": ecode, "detail": str(err.get("message") or "")}
                    recovery_conflicts.append(rc)
                    review_required.append(
                        {
                            "category": "recovery_conflict",
                            "code": f"UNRESOLVED_{ecode.upper()}",
                            "file": ", ".join(rec.get("source_files") or [".pkb/audit"]),
                            "message": f"审计记录存在恢复冲突信号 ({rid}): {ecode}",
                        }
                    )
        _ = esc_items  # checked in staleness & audit reports
    else:
        info_notices.append(
            {
                "category": "audit_integrity",
                "code": "AUDIT_DIR_NOT_INITIALIZED",
                "file": ".pkb/audit",
                "message": "当前目标根目录下尚无 .pkb/audit 目录（只读巡检未创建）",
            }
        )

    # 9. Storage usage stats (read-only)
    backup_stats = _dir_storage_stats(pkb_root / "work" / "backups")
    audit_stats = _dir_storage_stats(eff_audit_root / ".pkb" / "audit")
    if backup_stats["file_count"] >= BACKUP_ADVISORY_FILES or backup_stats["total_bytes"] >= BACKUP_ADVISORY_BYTES:
        maintenance_suggestions.append(
            {
                "category": "storage_usage",
                "code": "BACKUP_STORAGE_GROWTH",
                "file": "work/backups",
                "message": f"work/backups 已累计 {backup_stats['file_count']} 个文件（{backup_stats['total_mb']} MiB），建议人工定期归档或清理过期备份（绝不自动删除）",
            }
        )
    if audit_stats["total_bytes"] >= AUDIT_ADVISORY_BYTES:
        maintenance_suggestions.append(
            {
                "category": "storage_usage",
                "code": "AUDIT_STORAGE_GROWTH",
                "file": ".pkb/audit",
                "message": f".pkb/audit 已占用 {audit_stats['total_mb']} MiB，建议人工规划定期轮转策略（绝不自动压缩或删除）",
            }
        )

    if blocking_errors:
        health_status = "blocked"
    elif review_required:
        health_status = "needs_review"
    elif maintenance_suggestions:
        health_status = "healthy_with_suggestions"
    else:
        health_status = "healthy"

    raw_res = {
        "schema_version": SCHEMA_VERSION,
        "subcheck": "vault_health_check",
        "health_status": health_status,
        "auto_modified": False,
        "note_count": val.get("note_count", 0),
        "blocking_errors": blocking_errors,
        "review_required": review_required,
        "maintenance_suggestions": maintenance_suggestions,
        "info_notices": info_notices,
        "checks": {
            "archive_receipts": receipts,
            "yaml_and_schema_issue_count": len(yaml_meta_issues),
            "registry_issue_count": len(registry_issues),
            "index_freshness": freshness,
            "broken_link_count": len(link_issues),
            "dependency_cycle_count": len(cycle_issues),
            "raw_or_hash_issue_count": len(raw_issues) + len(missing_external_sources),
            "wal_pending": wal_data is not None,
            "write_lock_active": write_locked,
            "orphan_publish_tmp_count": len(orphan_tmps),
            "reserved_id_count": len(reserved_entries),
            "reserved_ids": reserved_entries,
            "preview_json_count": preview_json_count,
            "abnormal_previews": abnormal_previews,
            "recovery_conflicts": recovery_conflicts,
            "audit_dir_present": audit_dir_exists,
            "audit_corrupted_line_count": len(audit_corrupted),
            "incomplete_audit_run_count": len(incomplete_runs),
            "interrupted_run_count": len(interrupted_runs),
            "storage_usage": {
                "work_backups": backup_stats,
                "audit_logs": audit_stats,
            },
        },
        "verified_facts": {
            "vault_validate_errors": val["error_count"],
            "vault_validate_warnings": val["warning_count"],
            "index_fresh": bool(freshness.get("fresh")),
            "pending_wal": wal_data is not None,
            "audit_corrupted_lines": len(audit_corrupted),
        },
        "advisory_suggestions": [s["message"] for s in maintenance_suggestions],
    }
    return sanitize_maintain_payload(raw_res)


def run_knowledge_staleness_check(
    pkb_root: Path,
    *,
    today: dt.date | None = None,
    audit_root: Path | None = None,
) -> dict[str, Any]:
    """Read-only knowledge staleness, review_required, upstream impact & conflict check."""
    pkb_root = pkb_root.resolve()
    eff_audit_root = audit_root.resolve() if audit_root is not None else pkb_root
    ref_today = today or dt.date.today()

    val = validate_pkb(pkb_root)
    notes = val.get("notes") or []
    by_id = {str(n.meta.get("id") or "").strip().upper(): n for n in notes if str(n.meta.get("id") or "").strip()}

    from pkb_archive import health
    receipts = health(pkb_root, notes)
    # Build direct reverse adjacency using check_impact when valid, fallback cleanly when vault has errors
    problem_ups = [
        nid
        for nid, n in sorted(by_id.items())
        if str(n.meta.get("status") or "") in {"outdated", "superseded", "disputed"}
    ]
    upstream_impact_items: list[dict[str, Any]] = []
    impacted_by_map: dict[str, list[dict[str, str]]] = defaultdict(list)
    if val["error_count"] == 0 and problem_ups:
        imp = check_impact(pkb_root, problem_ups, depth=1)
        if imp.get("ok"):
            for dd in imp.get("direct_dependents") or []:
                upstream_impact_items.append(dd)
                for trig in dd.get("triggered_by") or []:
                    impacted_by_map[str(dd["id"])].append(
                        {"upstream_id": str(trig), "upstream_status": str(by_id[trig].meta.get("status") or "")}
                    )
    else:
        for dn_id, dn in sorted(by_id.items()):
            for up_id in dn.formal_dep_ids:
                if up_id in problem_ups:
                    impacted_by_map[dn_id].append(
                        {"upstream_id": up_id, "upstream_status": str(by_id[up_id].meta.get("status") or "")}
                    )
        for dn_id, trigs in sorted(impacted_by_map.items()):
            dn = by_id[dn_id]
            upstream_impact_items.append(
                {
                    "id": dn_id,
                    "title": dn.title,
                    "current_status": dn.meta.get("status"),
                    "triggered_by": [t["upstream_id"] for t in trigs],
                    "rel_path": dn.rel_path,
                }
            )

    # Read-only scan of conflict / supersede escalations
    esc_items, _ = _read_escalations_readonly(eff_audit_root)
    conflict_and_supersede_candidates: list[dict[str, Any]] = []
    conflict_ids: set[str] = set()
    for esc in esc_items:
        reasons = [str(r) for r in (esc.get("escalation_reasons") or [])]
        blob = " ".join([str(esc.get("task_goal") or ""), str(esc.get("current_progress") or ""), *reasons]).lower()
        if any(k in blob for k in ("conflict_candidate", "supersede_candidate", "conflict", "supersede", "冲突", "替代")):
            involved = [str(x).upper() for x in (esc.get("involved_ids") or []) if ID_RE.match(str(x).upper())]
            conflict_ids.update(involved)
            conflict_and_supersede_candidates.append(
                {
                    "escalation_id": esc.get("escalation_id"),
                    "created_at": esc.get("created_at"),
                    "involved_ids": involved,
                    "reasons": reasons[:5],
                    "task_goal": esc.get("task_goal"),
                }
            )

    # Collect missing source / broken dependency evidence per note
    issues_by_file: dict[str, list[dict[str, str]]] = defaultdict(list)
    for iss in val.get("issues") or []:
        issues_by_file[str(iss.get("file") or "")].append(iss)

    confirmed_obsolete: list[dict[str, Any]] = []
    possibly_stale: list[dict[str, Any]] = []
    unverified_or_missing_evidence: list[dict[str, Any]] = []
    disputed_or_conflict: list[dict[str, Any]] = []
    review_required_notes: list[dict[str, Any]] = []
    missing_sources_and_evidence: list[dict[str, Any]] = []
    static_protected_count = 0

    raw_dir = pkb_root / "raw"
    for nid, n in sorted(by_id.items()):
        st = str(n.meta.get("status") or "").strip()
        rev_req = bool(n.meta.get("review_required"))
        rev_reason = str(n.meta.get("review_reason") or "").strip()
        volatility = "high_volatility" if _is_high_volatility_note(n) else "static_foundational"
        ver_date = _parse_iso_date_safe(n.meta.get("verified_at"))
        upd_date = _parse_iso_date_safe(n.meta.get("updated"))
        ref_date = ver_date or upd_date
        age_days = (ref_today - ref_date).days if ref_date is not None else None

        base_item = {
            "id": nid,
            "type": n.meta.get("type"),
            "title": n.title,
            "status": st,
            "evidence": n.meta.get("evidence"),
            "review_required": rev_req,
            "review_reason": rev_reason,
            "volatility_tier": volatility,
            "verified_at": str(n.meta.get("verified_at") or ""),
            "updated": str(n.meta.get("updated") or ""),
            "age_days": age_days,
            "rel_path": n.rel_path,
        }

        if rev_req:
            review_required_notes.append(base_item)

        # Missing evidence / raw checks
        note_iss = issues_by_file.get(n.rel_path, [])
        ev_missing_reasons = [
            f"{iss['code']}: {iss['message']}"
            for iss in note_iss
            if iss["code"] in {"RAW_PATH_MISSING", "HASH_FILE_MISSING", "HASH_TARGET_NOT_FOUND", "SHA256_MISMATCH", "BROKEN_WIKILINK", "BROKEN_SUPERSEDED_BY"}
        ]
        receipt_error = receipts.get(n.meta.get("id"), {}).get("error")
        if receipt_error:
            ev_missing_reasons.append(receipt_error)
        if n.meta.get("type") == "source" and str(n.meta.get("source_kept") or "") == "external":
            s_val = str(n.meta.get("source") or "").strip()
            if s_val and not re.match(r"^(?:https?://|local:|external:)", s_val, re.I):
                if Path(s_val).is_absolute() and not Path(s_val).is_file() and not receipts.get(n.meta.get("id"), {}).get("backup_verified"):
                    ev_missing_reasons.append(f"EXTERNAL_ORIGINAL_MISSING: {s_val}")
        rp = str(n.meta.get("raw_path") or "").strip()
        if rp:
            safe_rp, perr = resolve_safe_relpath(raw_dir, rp)
            if (perr or safe_rp is None or not safe_rp.exists()) and not any("RAW_" in r for r in ev_missing_reasons):
                ev_missing_reasons.append(f"RAW_EVIDENCE_PATH_MISSING: {rp}")

        if ev_missing_reasons:
            missing_sources_and_evidence.append({**base_item, "missing_reasons": ev_missing_reasons})

        # Distinct 4-bucket classification (never modifies status/verified_at!)
        if st in {"outdated", "superseded"}:
            confirmed_obsolete.append(
                {**base_item, "reason": f"notes frontmatter status={st}", "suggested_action": "人工核查后决定归档或更新下游依赖"}
            )
            continue

        if st == "disputed" or rev_req or nid in conflict_ids:
            d_reasons: list[str] = []
            if st == "disputed":
                d_reasons.append("status=disputed")
            if rev_req:
                d_reasons.append(f"review_required=true ({rev_reason or '无原因说明'})")
            if nid in conflict_ids:
                d_reasons.append("命中未决冲突/替代升级候选")
            disputed_or_conflict.append({**base_item, "reasons": d_reasons, "suggested_action": "提交人工 / Astra 复核；如需标定可生成预览"})

        if nid in impacted_by_map:
            trigs = impacted_by_map[nid]
            possibly_stale.append(
                {
                    **base_item,
                    "stale_reason": "upstream_changed_or_obsolete",
                    "upstream_triggers": trigs,
                    "auto_marked_outdated": False,
                    "suggested_action": "可用 preview-op impact_mark 为直接下游生成待复核预览（绝不自动改 status）",
                }
            )
        elif volatility == "high_volatility" and age_days is not None and age_days > HIGH_VOLATILITY_STALE_DAYS:
            possibly_stale.append(
                {
                    **base_item,
                    "stale_reason": f"high_volatility_over_{HIGH_VOLATILITY_STALE_DAYS}_days ({age_days}d)",
                    "upstream_triggers": [],
                    "auto_marked_outdated": False,
                    "suggested_action": "高时效知识长期未重新核验，建议复查最新参数/版本情况（未自动判定过时）",
                }
            )
        elif volatility == "static_foundational":
            static_protected_count += 1

        if st == "unverified" or ev_missing_reasons or (st == "active" and ver_date is None and n.meta.get("type") in {"knowledge", "practice"}):
            u_reasons: list[str] = []
            if st == "unverified":
                u_reasons.append("status=unverified（待实测/独立验证）")
            if st == "active" and ver_date is None and n.meta.get("type") in {"knowledge", "practice"}:
                u_reasons.append("active 状态但缺少 verified_at 日期")
            u_reasons.extend(ev_missing_reasons)
            unverified_or_missing_evidence.append({**base_item, "reasons": u_reasons})

    raw_res = {
        "schema_version": SCHEMA_VERSION,
        "subcheck": "knowledge_staleness_check",
        "as_of": ref_today.isoformat(),
        "auto_modified": False,
        "note_count": len(by_id),
        "categories": {
            "confirmed_obsolete": confirmed_obsolete,
            "possibly_stale": possibly_stale,
            "unverified_or_missing_evidence": unverified_or_missing_evidence,
            "disputed_or_conflict": disputed_or_conflict,
        },
        "review_required_notes": review_required_notes,
        "upstream_impact_items": upstream_impact_items,
        "missing_sources_and_evidence": missing_sources_and_evidence,
        "conflict_and_supersede_candidates": conflict_and_supersede_candidates,
        "boundary_guarantees": {
            "age_never_auto_marks_outdated": True,
            "static_foundational_protected_count": static_protected_count,
            "high_volatility_threshold_days": HIGH_VOLATILITY_STALE_DAYS,
            "static_gentle_notice_threshold_days": STATIC_GENTLE_NOTICE_DAYS,
        },
        "advisory_suggestions": [
            f"确认失效 {len(confirmed_obsolete)} 篇、可能过时 {len(possibly_stale)} 篇、待核验/缺证 {len(unverified_or_missing_evidence)} 篇、争议/待复核 {len(disputed_or_conflict)} 篇（仅作提示，未改动任何 status 或 verified_at）。"
        ]
        if (confirmed_obsolete or possibly_stale or unverified_or_missing_evidence or disputed_or_conflict)
        else [],
    }
    return sanitize_maintain_payload(raw_res)


def _format_astra_brief(report: dict[str, Any], *, full_detail_ref: str | None) -> str:
    """Build compact Astra handoff brief <= ~1500 tokens without dropping high-risk references."""
    w = report["window"]
    st = report["status_counts"]
    mt = report["model_and_tokens"]
    anom = report["anomalies"]
    esc = report["astra_escalations"]
    li = report["log_integrity"]
    m3s = report["m3_admission_stats"]

    lines = [
        f"# Astra 半月审计简报 | {report['audit_id']} ({w['start_date']} ~ {w['end_date']})",
        f"- 总任务 `{report['total_runs']}` | 按模块：`{json.dumps(report['by_module'], ensure_ascii=False)}`",
        (
            f"- 状态：ok `{st['ok']}` | failed `{st['failed']}` | blocked `{st['blocked']}` | "
            f"interrupted `{st['interrupted']}` | incomplete `{st['incomplete_record']}` | escalated `{st['escalated']}`"
        ),
        (
            f"- 模型与Token：涉及模型任务 `{mt['model_runs']}` 次 | 真实推理 `{mt['inference_calls']}` 次 | "
            f"已记录Token `{mt['reported_total_tokens']}` (Token回报 `{mt['reported_token_runs']}/{mt['eligible_model_runs']}` | 缺 `{mt['missing_token_runs']}`)"
        ),
        (
            f"- 证据/参数误差：证据错 `{report['evidence_and_exact_value_errors']['evidence_errors']}`、"
            f"精确值错 `{report['evidence_and_exact_value_errors']['exact_value_errors']}` | "
            f"M3拒绝 `{m3s['blocked']}` | 日志损坏/不完整 `{len(li['corrupted_jsonl_lines'])}/{li['incomplete_records']}`"
        ),
        f"- Astra 交接事项：`{esc['total']}` 条（未关闭审查遗留 `{len(esc['unresolved_prior_reviews'])}` 条）",
    ]
    if full_detail_ref:
        lines.append(f"- **完整异常/全量审计详情文件**：`{full_detail_ref}`（禁止漏记高风险任务；按 `--run-id` 展开）")

    lines.append(f"## 高风险与异常全清单（共 {anom['total']} 条）")
    if anom["total"] == 0:
        lines.append("- 本期无异常、失败、阻断或高风险升级任务。")
    else:
        for idx, item in enumerate(anom["items"], start=1):
            candidate = f"  - `{item['run_id']}` [{item['module']}] `{item['status']}`: {sanitize_maintain_text(str(item.get('summary') or ''), max_len=48)}"
            # Check remaining budget before adding full inline description
            cur_len = sum(len(x) + 1 for x in lines)
            if cur_len + len(candidate) > ASTRA_BRIEF_MAX_CHARS - 260:
                rem_ids = ", ".join(x["run_id"] for x in anom["items"][idx - 1 :])
                rem_line = f"- 其余 {anom['total'] - idx + 1} 条异常 ID（详见完整明细文件）：{rem_ids}"
                if cur_len + len(rem_line) <= ASTRA_BRIEF_MAX_CHARS - 90:
                    lines.append(rem_line)
                else:
                    lines.append(
                        f"- 其余 `{anom['total'] - idx + 1}` 条高风险异常因长度受限已写入 `{full_detail_ref or '完整 JSONL 报告'}`，"
                        f"全部 run_id 列表共 {anom['total']} 条均已保留于结构化字段 `anomalies.all_anomaly_ids`。"
                    )
                break
            lines.append(candidate)

    ns = report["normal_sampling"]
    if sum(len(x) + 1 for x in lines) < ASTRA_BRIEF_MAX_CHARS - 160:
        lines.append(
            f"## 抽样与追溯 (seed={ns['seed']}, target={ns['target_sample_rate']}, actual={ns['actual_sample_rate']}, sample={ns['sampled_count']}/{ns['eligible_normal_total']})"
        )
        sample_ids = ", ".join(s["run_id"] for s in ns["items"][:6])
        if sample_ids:
            lines.append(f"- 正常分层抽样：{sample_ids}" + (" …" if len(ns["items"]) > 6 else ""))
        lines.append("- 深入核查：`pkb_qwen_manager.py maintain --action audit --run-id <RUN_ID>`")

    out = "\n".join(lines)
    if len(out) > ASTRA_BRIEF_MAX_CHARS:
        # Keep head + full reference notice strictly inside budget
        notice = f"\n\n[按预算截断至 {ASTRA_BRIEF_MAX_CHARS} 字内；完整 {anom['total']} 条异常与证据见 `{full_detail_ref or 'full_report_md'}`]"
        out = out[: ASTRA_BRIEF_MAX_CHARS - len(notice)] + notice
    return sanitize_maintain_text(out)


def run_execution_audit_report(
    audit_root: Path,
    *,
    pkb_root: Path | None = None,
    profile_path: Path | None = None,
    window_mode: str = "last_15_days",
    days: int | None = None,
    month: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    run_id: str | None = None,
    latest_batch: bool = False,
    module: str | None = None,
    seed: int = 20261220,
    sample_rate: float = 0.2,
    min_per_module: int = 2,
    max_per_module: int = 5,
    anomaly_inline_limit: int = 12,
    slow_ms_threshold: float = DEFAULT_SLOW_MS,
    extra_audit_roots: list[Path] | None = None,
    today: dt.date | None = None,
    save_dir: Path | None = None,
) -> dict[str, Any]:
    """Read-only execution audit summary supporting last_15_days, month, custom range, and run_id tracing."""
    roots_in: list[Path] = [audit_root.resolve()]
    for er in extra_audit_roots or []:
        rp = er.resolve()
        if rp not in roots_in:
            roots_in.append(rp)

    # Trace latest PKB-BATCH run if requested without duplicating audit storage
    if latest_batch and not (run_id and run_id.strip()):
        batch_candidates: list[tuple[str, Path, dict[str, Any], dict[str, dict[str, Any]], list[dict[str, Any]]]] = []
        for r in roots_in:
            if not (r / ".pkb" / "audit").is_dir():
                continue
            rmap, _, corr = _load_all_audit_data(r)
            for rid_k, rec_v in rmap.items():
                if rec_v.get("task_module") == "PKB-BATCH":
                    batch_candidates.append((str(rec_v.get("started_at") or ""), r, rec_v, rmap, corr))
        if not batch_candidates:
            return sanitize_maintain_payload(
                {
                    "schema_version": SCHEMA_VERSION,
                    "subcheck": "latest_batch_audit",
                    "ok": False,
                    "reason": "batch_run_not_found",
                    "coverage_scope_note": COVERAGE_SCOPE_NOTE,
                    "auto_modified": False,
                }
            )
        batch_candidates.sort(key=lambda x: x[0])
        _, b_root, b_rec, b_map, b_corr = batch_candidates[-1]
        b_start = str(b_rec.get("started_at") or "")
        b_end = str(b_rec.get("finished_at") or "9999")
        child_runs = [
            rv
            for rv in b_map.values()
            if rv.get("run_id") != b_rec.get("run_id")
            and b_start <= str(rv.get("started_at") or "") <= b_end
        ]
        child_failed = [
            {
                "run_id": c.get("run_id"),
                "module": c.get("task_module"),
                "status": c.get("status"),
                "summary": c.get("task_summary"),
                "errors": c.get("errors"),
            }
            for c in child_runs
            if c.get("status") in {"failed", "blocked", "escalated", "interrupted", "incomplete_record", "warning"}
        ]
        return sanitize_maintain_payload(
            {
                "schema_version": SCHEMA_VERSION,
                "subcheck": "latest_batch_audit",
                "ok": True,
                "run_id": b_rec.get("run_id"),
                "audit_source_root": str(b_root),
                "batch_run": b_rec,
                "child_runs_count": len(child_runs),
                "child_anomalies": child_failed,
                "corrupted_lines": b_corr,
                "coverage_scope_note": COVERAGE_SCOPE_NOTE,
                "auto_modified": False,
            }
        )

    # Trace specific run_id without creating any audit directories
    if run_id and run_id.strip():
        rid_q = run_id.strip()
        for r in roots_in:
            if not (r / ".pkb" / "audit").is_dir():
                continue
            runs_map, _, corrupted = _load_all_audit_data(r)
            if rid_q in runs_map:
                res_trace = {
                    "schema_version": SCHEMA_VERSION,
                    "subcheck": "execution_audit_trace",
                    "ok": True,
                    "run_id": rid_q,
                    "audit_source_root": str(r),
                    "run": runs_map[rid_q],
                    "corrupted_lines": corrupted,
                    "coverage_scope_note": COVERAGE_SCOPE_NOTE,
                    "auto_modified": False,
                }
                return sanitize_maintain_payload(res_trace)
        return sanitize_maintain_payload(
            {
                "schema_version": SCHEMA_VERSION,
                "subcheck": "execution_audit_trace",
                "ok": False,
                "reason": "run_not_found",
                "run_id": rid_q,
                "coverage_scope_note": COVERAGE_SCOPE_NOTE,
                "auto_modified": False,
            }
        )

    eff_month = month if window_mode == "month" else None
    eff_start = start_date if window_mode == "custom" else None
    eff_end = end_date if window_mode == "custom" else None
    eff_days = (days if days is not None else 15) if window_mode == "last_15_days" else None
    win_start, win_end, window_label = _resolve_date_window(
        start_date=eff_start,
        end_date=eff_end,
        days=eff_days,
        month=eff_month,
        today=today,
    )

    merged_runs: dict[str, dict[str, Any]] = {}
    all_reviews: list[dict[str, Any]] = []
    all_corrupted: list[dict[str, Any]] = []
    all_escalations: list[dict[str, Any]] = []
    missing_audit_roots: list[str] = []
    loaded_audit_roots: list[str] = []

    for r in roots_in:
        if not (r / ".pkb" / "audit").is_dir():
            missing_audit_roots.append(str(r))
            continue
        loaded_audit_roots.append(str(r))
        runs_map, revs, corr = _load_all_audit_data(r)
        for rid, rec in runs_map.items():
            rec_copy = dict(rec)
            rec_copy["audit_source_root"] = str(r)
            if rid not in merged_runs or len(rec_copy.get("events") or []) > len(merged_runs[rid].get("events") or []):
                merged_runs[rid] = rec_copy
        all_reviews.extend(revs)
        for cl in corr:
            cl_c = dict(cl)
            cl_c["source_root"] = str(r)
            all_corrupted.append(cl_c)
        escs, esc_corr = _read_escalations_readonly(r)
        for es in escs:
            es_c = dict(es)
            es_c["audit_source_root"] = str(r)
            all_escalations.append(es_c)
        all_corrupted.extend(esc_corr)

    matched: list[dict[str, Any]] = []
    for rec in merged_runs.values():
        ts_str = rec.get("started_at") or rec.get("finished_at") or ""
        ts_dt = _parse_iso_dt(ts_str)
        if ts_dt is None:
            continue
        if not (win_start <= ts_dt.date() <= win_end):
            continue
        if module and rec.get("task_module") != module:
            continue
        matched.append(rec)
    matched.sort(key=lambda x: (str(x.get("started_at") or ""), str(x["run_id"])))

    by_module: Counter[str] = Counter()
    by_actor: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    model_runs = 0
    inference_calls_sum = 0
    inference_calls_reported = 0
    inference_calls_missing = 0
    total_retries = 0
    degraded_count = 0
    elapsed_vals: list[float] = []
    slow_anomalies: list[dict[str, Any]] = []
    prompt_tok_sum = 0
    comp_tok_sum = 0
    total_tok_sum = 0
    tok_reported = 0
    tok_eligible = 0
    missing_tok_runs: list[str] = []

    evidence_errors = 0
    exact_value_errors = 0
    conflict_escalations = 0
    supersede_escalations = 0
    m3_total = 0
    m3_ok = 0
    m3_blocked = 0
    m3_reject_reasons: Counter[str] = Counter()
    astra_items: list[dict[str, Any]] = []
    issue_freq: Counter[str] = Counter()
    anomalies: list[dict[str, Any]] = []
    normal_by_mod: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rec in matched:
        rid = str(rec["run_id"])
        mod = str(rec.get("task_module") or "UNKNOWN")
        st = str(rec.get("status") or "unknown")
        summary_txt = str(rec.get("task_summary") or "")
        by_module[mod] += 1
        by_actor[str(rec.get("actor") or "unknown")] += 1
        status_counts[st] += 1
        total_retries += int(rec.get("retry_count") or 0)

        if "degraded" in st.lower() or any("degraded" in str(w.get("code") or "").lower() for w in (rec.get("warnings") or [])):
            degraded_count += 1

        if rec.get("model"):
            model_runs += 1
            tu = rec.get("token_usage")
            if isinstance(tu, dict) and tu.get("inference_calls") is not None:
                inference_calls_reported += 1
                inference_calls_sum += int(tu["inference_calls"])
            else:
                inference_calls_missing += 1
            if rec.get("finished_at") is not None:
                tok_eligible += 1
                if isinstance(tu, dict) and (tu.get("total_tokens") is not None or tu.get("prompt_tokens") is not None):
                    tok_reported += 1
                    pt = int(tu.get("prompt_tokens") or 0)
                    ct = int(tu.get("completion_tokens") or 0)
                    tt = int(tu.get("total_tokens") or (pt + ct))
                    prompt_tok_sum += pt
                    comp_tok_sum += ct
                    total_tok_sum += tt
                else:
                    missing_tok_runs.append(rid)

        el = rec.get("elapsed_ms")
        if el is not None:
            f_el = float(el)
            elapsed_vals.append(f_el)
            if f_el >= slow_ms_threshold:
                slow_anomalies.append({"run_id": rid, "module": mod, "elapsed_ms": round(f_el, 2), "summary": summary_txt})

        errs = list(rec.get("errors") or [])
        warns = list(rec.get("warnings") or [])
        esc = rec.get("escalation") if isinstance(rec.get("escalation"), dict) else {}
        if esc.get("escalated"):
            astra_items.append(
                {
                    "run_id": rid,
                    "module": mod,
                    "target": esc.get("target"),
                    "reason": esc.get("reason"),
                    "escalation_ref": esc.get("escalation_ref"),
                }
            )
        esc_reason_low = str(esc.get("reason") or "").lower()
        if "conflict" in esc_reason_low or "冲突" in esc_reason_low:
            conflict_escalations += 1
        if "supersede" in esc_reason_low or "替代" in esc_reason_low:
            supersede_escalations += 1

        if mod == "M3-INGEST":
            m3_total += 1
            if st == "ok":
                m3_ok += 1
            elif st == "blocked":
                m3_blocked += 1
                for e in errs:
                    m3_reject_reasons[str(e.get("code") or "unknown")] += 1

        for e in errs:
            ec = str(e.get("code") or "unknown")
            em = str(e.get("message") or "").lower()
            issue_freq[f"error:{ec}"] += 1
            if "exact_value" in ec.lower() or "exact_value" in em:
                exact_value_errors += 1
            if any(k in ec.lower() or k in em for k in ("evidence", "anchor", "m1_ref", "binding")):
                evidence_errors += 1
        for w in warns:
            issue_freq[f"warning:{w.get('code', 'unknown')}"] += 1
        for rv in rec.get("reviews") or []:
            for tag in rv.get("issue_tags") or []:
                issue_freq[f"review:{tag}"] += 1

        is_high_risk_or_abnormal = (
            st in {"failed", "blocked", "interrupted", "escalated", "warning", "incomplete_record"}
            or bool(rec.get("record_incomplete"))
            or bool(errs)
            or bool(rec.get("needs_review"))
            or bool(esc.get("escalated"))
            or rec.get("approval_status") == "rejected_by_user"
            or any(rv.get("verdict") in {"minor_issue", "major_error", "rejected"} for rv in (rec.get("reviews") or []))
            or (el is not None and float(el) >= slow_ms_threshold)
        )
        if is_high_risk_or_abnormal:
            anomalies.append(
                {
                    "run_id": rid,
                    "module": mod,
                    "status": st,
                    "errors": errs,
                    "escalation_reason": esc.get("reason") or "",
                    "summary": summary_txt,
                }
            )
        elif st == "ok":
            normal_by_mod[mod].append(rec)

    # Stratified per-module sampling of normal ok tasks with reproducible seed
    rng = random.Random(seed)
    sampled_normal: list[dict[str, Any]] = []
    by_module_sampling: dict[str, dict[str, Any]] = {}
    eligible_normal_total = 0
    for mod in sorted(normal_by_mod):
        pool = sorted(normal_by_mod[mod], key=lambda x: str(x["run_id"]))
        eligible_normal_total += len(pool)
        k = min(len(pool), max(min_per_module, min(max_per_module, round(len(pool) * sample_rate))))
        chosen_list = sorted(rng.sample(pool, k), key=lambda x: str(x["run_id"]))
        by_module_sampling[mod] = {
            "eligible": len(pool),
            "sampled": len(chosen_list),
            "actual_rate": round(len(chosen_list) / len(pool), 4) if pool else None,
            "capped_by_max": len(pool) * sample_rate > max_per_module,
        }
        for chosen in chosen_list:
            sampled_normal.append(
                {
                    "run_id": chosen["run_id"],
                    "module": mod,
                    "input_ids": chosen.get("input_ids") or [],
                    "output_ids": chosen.get("output_ids") or [],
                    "summary": chosen.get("task_summary"),
                }
            )
    actual_sample_rate = round(len(sampled_normal) / eligible_normal_total, 4) if eligible_normal_total > 0 else None

    # Prior unresolved reviews
    latest_rev: dict[str, dict[str, Any]] = {}
    for rv in sorted(all_reviews, key=lambda x: (str(x.get("reviewed_at") or ""), str(x.get("review_id") or ""))):
        tid = str(rv.get("target_run_id") or "")
        if tid:
            latest_rev[tid] = rv
    unresolved_prior_reviews = [
        {"review_id": rv.get("review_id"), "target_run_id": tid, "notes": rv.get("notes") or ""}
        for tid, rv in latest_rev.items()
        if rv.get("unresolved_followup") is True
    ]

    # Latency stats
    el_sorted = sorted(elapsed_vals)
    avg_ms: Any = round(sum(el_sorted) / len(el_sorted), 2) if el_sorted else "unavailable"
    p95_ms: Any = (
        round(el_sorted[min(len(el_sorted) - 1, int(0.95 * (len(el_sorted) - 1)))], 2)
        if el_sorted
        else "unavailable"
    )

    # Honest inference_calls & token stats (NEVER estimate missing counts from model_runs/retries/averages!)
    if model_runs == 0:
        inf_calls_out: Any = 0 if matched else "unavailable"
        inf_cov_ratio: Any = None
    elif inference_calls_reported == 0:
        inf_calls_out = "unavailable"
        inf_cov_ratio = 0.0
    else:
        inf_calls_out = inference_calls_sum
        inf_cov_ratio = round(inference_calls_reported / model_runs, 4)

    if tok_eligible == 0:
        tok_total_out: Any = 0 if matched else "unavailable"
        tok_prompt_out: Any = 0 if matched else "unavailable"
        tok_comp_out: Any = 0 if matched else "unavailable"
        cov_ratio: Any = None
    elif tok_reported == 0:
        tok_total_out = "unavailable"
        tok_prompt_out = "unavailable"
        tok_comp_out = "unavailable"
        cov_ratio = 0.0
    else:
        tok_total_out = total_tok_sum
        tok_prompt_out = prompt_tok_sum
        tok_comp_out = comp_tok_sum
        cov_ratio = round(tok_reported / tok_eligible, 4)

    # User value profile goal hits (read-only check; zero-hit NEVER deletes or pauses goals)
    profile_hit_info: dict[str, Any] = {"status": "unavailable", "reason": "profile_not_provided", "goal_hits": {}}
    if profile_path is not None or pkb_root is not None:
        eff_pkb = pkb_root.resolve() if pkb_root is not None else audit_root.resolve()
        prof = load_user_value_profile(eff_pkb, profile_path=profile_path)
        if prof.get("profile_status") != "loaded":
            profile_hit_info = {
                "status": "unavailable",
                "reason": "user_value_profile_not_configured",
                "goal_hits": {},
                "note": "仅在配置且存在可靠记录时统计目标命中；零命中绝不自动停用或删除目标。",
            }
        else:
            # JSONL runs do not currently emit per-run matched_goals arrays -> honestly mark unavailable unless recorded
            profile_hit_info = {
                "status": "unavailable",
                "reason": "goal_hits_not_recorded_in_execution_jsonl",
                "configured_goals": list(prof.get("goal_ids") or []),
                "goal_hits": {gid: "unavailable" for gid in (prof.get("goal_ids") or [])},
                "note": "审计流水暂未记录每轮 matched_goals 列表，按规范标记 unavailable 且绝不自动删除或停用目标。",
            }

    audit_id = f"maintain-audit-{win_start.strftime('%Y%m%d')}-{win_end.strftime('%Y%m%d')}"
    full_detail_ref: str | None = None
    if save_dir is not None and len(anomalies) > anomaly_inline_limit:
        full_detail_ref = f"{audit_id}-anomalies.json"

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "subcheck": "execution_audit_report",
        "auto_modified": False,
        "audit_id": audit_id,
        "window": {
            "mode": window_mode,
            "label": window_label,
            "start_date": win_start.isoformat(),
            "end_date": win_end.isoformat(),
            "module_filter": module,
        },
        "coverage_scope_note": COVERAGE_SCOPE_NOTE,
        "loaded_audit_roots_count": len(loaded_audit_roots),
        "missing_audit_roots": missing_audit_roots,
        "total_runs": len(matched),
        "by_module": dict(sorted(by_module.items())),
        "by_actor": dict(sorted(by_actor.items())),
        "status_counts": {
            "ok": status_counts.get("ok", 0),
            "failed": status_counts.get("failed", 0),
            "blocked": status_counts.get("blocked", 0),
            "degraded": degraded_count,
            "interrupted": status_counts.get("interrupted", 0),
            "incomplete_record": status_counts.get("incomplete_record", 0),
            "running": status_counts.get("running", 0),
            "escalated": status_counts.get("escalated", 0),
            "warning": status_counts.get("warning", 0),
            "total_retries": total_retries,
        },
        "model_and_tokens": {
            "model_runs": model_runs,
            "inference_calls": inf_calls_out,
            "inference_calls_reported_runs": inference_calls_reported,
            "inference_calls_missing_runs": inference_calls_missing,
            "inference_calls_coverage_ratio": inf_cov_ratio,
            "model_calls": inf_calls_out,
            "prompt_tokens": tok_prompt_out,
            "completion_tokens": tok_comp_out,
            "total_tokens": tok_total_out,
            "reported_total_tokens": tok_total_out,
            "reported_token_runs": tok_reported,
            "reported_model_runs": tok_reported,
            "eligible_model_runs": tok_eligible,
            "missing_token_runs": len(missing_tok_runs),
            "missing_token_run_ids": missing_tok_runs[:25],
            "coverage_ratio": cov_ratio,
        },
        "latency": {
            "avg_elapsed_ms": avg_ms,
            "p95_elapsed_ms": p95_ms,
            "slow_threshold_ms": slow_ms_threshold,
            "slow_anomalies": slow_anomalies,
        },
        "evidence_and_exact_value_errors": {
            "evidence_errors": evidence_errors,
            "exact_value_errors": exact_value_errors,
        },
        "knowledge_relation_stats": {
            "source": "audit_escalation_and_error_logs",
            "duplicate_aku_count": "unavailable",
            "incremental_aku_count": "unavailable",
            "conflict_candidate_escalations": conflict_escalations,
            "supersede_candidate_escalations": supersede_escalations,
            "note": "task-level runs-*.jsonl 未内嵌逐 AKU 分类字段，故 duplicate/incremental 数量诚实标为 unavailable。",
        },
        "m3_admission_stats": {
            "total": m3_total,
            "passed_ok": m3_ok,
            "blocked": m3_blocked,
            "rejection_reasons": dict(sorted(m3_reject_reasons.items())),
        },
        "astra_escalations": {
            "total": len(astra_items),
            "items": astra_items,
            "unresolved_prior_reviews": unresolved_prior_reviews,
        },
        "log_integrity": {
            "audit_dir_missing": len(loaded_audit_roots) == 0,
            "corrupted_jsonl_lines": all_corrupted,
            "incomplete_records": status_counts.get("incomplete_record", 0),
            "interrupted_runs": status_counts.get("interrupted", 0),
        },
        "user_value_profile_hits": profile_hit_info,
        "anomalies": {
            "total": len(anomalies),
            "all_anomaly_ids": [a["run_id"] for a in anomalies],
            "items": anomalies,
            "full_detail_file": full_detail_ref,
        },
        "normal_sampling": {
            "seed": seed,
            "target_sample_rate": sample_rate,
            "sample_rate": sample_rate,
            "actual_sample_rate": actual_sample_rate,
            "eligible_normal_total": eligible_normal_total,
            "min_per_module": min_per_module,
            "max_per_module": max_per_module,
            "sampled_count": len(sampled_normal),
            "sampled_run_ids": [s["run_id"] for s in sampled_normal],
            "by_module_sampling": by_module_sampling,
            "items": sampled_normal,
        },
        "high_frequency_issues": [{"issue": k, "count": v} for k, v in issue_freq.most_common(10)],
    }

    report = sanitize_maintain_payload(report)

    # Full Markdown report
    mt = report["model_and_tokens"]
    sc = report["status_counts"]
    lat = report["latency"]
    full_lines = [
        f"# PKB 执行日志完整审计报告 | {audit_id} ({win_start.isoformat()} ~ {win_end.isoformat()})",
        "",
        f"- **统计口径**：{COVERAGE_SCOPE_NOTE}",
        f"- **总任务数**：**{report['total_runs']}** | 按模块：`{json.dumps(report['by_module'], ensure_ascii=False)}`",
        (
            f"- **状态分布**：成功 `{sc['ok']}` | 失败 `{sc['failed']}` | 阻断 `{sc['blocked']}` | "
            f"降级 `{sc['degraded']}` | 中断 `{sc['interrupted']}` | 不完整 `{sc['incomplete_record']}` | "
            f"升级 `{sc['escalated']}` | 重试 `{sc['total_retries']}` 次"
        ),
        (
            f"- **模型调用与 Token**：涉及模型任务 `{mt['model_runs']}` 次 | 真实推理 `{mt['inference_calls']}` 次 "
            f"(推理次数回报 `{mt['inference_calls_reported_runs']}/{mt['model_runs']}`) | "
            f"已记录总 Token `{mt['reported_total_tokens']}` (prompt=`{mt['prompt_tokens']}`, completion=`{mt['completion_tokens']}`) | "
            f"Token 回报任务 `{mt['reported_token_runs']}/{mt['eligible_model_runs']}` | 缺失回报 `{mt['missing_token_runs']}` 次"
        ),
        f"- **耗时统计**：平均 `{lat['avg_elapsed_ms']} ms` | P95 `{lat['p95_elapsed_ms']} ms` | 异常耗时任务 `{len(lat['slow_anomalies'])}` 条",
        (
            f"- **证据/精确值/M3 统计**：证据错误 `{report['evidence_and_exact_value_errors']['evidence_errors']}` | "
            f"精确值错误 `{report['evidence_and_exact_value_errors']['exact_value_errors']}` | "
            f"冲突/替代升级 `{conflict_escalations}/{supersede_escalations}` | M3 通过/拒绝 `{m3_ok}/{m3_blocked}`"
        ),
        (
            f"- **个人价值画像目标命中**：`{report['user_value_profile_hits']['status']}` "
            f"（{report['user_value_profile_hits'].get('reason')}）"
        ),
        f"- **日志完整性**：损坏行 `{len(report['log_integrity']['corrupted_jsonl_lines'])}` | 不完整记录 `{sc['incomplete_record']}` | 中断任务 `{sc['interrupted']}`",
        "",
        f"## 高风险与异常全量核查（共 {len(report['anomalies']['items'])} 条）",
    ]
    if report["anomalies"]["items"]:
        for a in report["anomalies"]["items"]:
            ecodes = ", ".join(str(e.get("code")) for e in (a.get("errors") or [])) or "-"
            full_lines.append(f"- `{a['run_id']}` [{a['module']}] `{a['status']}` | err=`{ecodes}` | {a['summary']}")
    else:
        full_lines.append("- 本期无高风险、失败、阻断或异常任务。")

    full_lines.extend(["", f"## 普通成功任务分层抽样（seed=`{seed}`，共 {len(report['normal_sampling']['items'])} 条）"])
    if report["normal_sampling"]["items"]:
        for s in report["normal_sampling"]["items"]:
            full_lines.append(f"- `{s['run_id']}` [{s['module']}] in={s['input_ids']} out={s['output_ids']} | {s['summary']}")
    else:
        full_lines.append("- 本期无可供抽样的普通成功任务。")

    if save_dir is not None:
        save_dir.mkdir(parents=True, exist_ok=True)
        if full_detail_ref:
            (save_dir / full_detail_ref).write_text(
                json.dumps({"audit_id": audit_id, "anomalies": report["anomalies"]["items"]}, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

    full_report_md = sanitize_maintain_text("\n".join(full_lines) + "\n")
    astra_brief_md = _format_astra_brief(report, full_detail_ref=full_detail_ref)
    report["full_report_md"] = full_report_md
    report["astra_brief_md"] = astra_brief_md
    report["astra_brief_char_count"] = len(astra_brief_md)
    report["astra_brief_estimated_tokens"] = _estimate_tokens(astra_brief_md)

    if save_dir is not None:
        (save_dir / f"{audit_id}.full.md").write_text(full_report_md, encoding="utf-8")
        (save_dir / f"{audit_id}.astra_brief.md").write_text(astra_brief_md + "\n", encoding="utf-8")
        save_json = {k: v for k, v in report.items() if k not in {"full_report_md", "astra_brief_md"}}
        (save_dir / f"{audit_id}.json").write_text(json.dumps(save_json, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def prepare_maintenance_preview(
    pkb_root: Path,
    *,
    operation: str,
    entry_id: str = "",
    upstream_ids: list[str] | None = None,
    clear_all: bool = False,
    new_title: str = "",
    new_subdir: str | None = None,
    custom_reason: str = "",
) -> dict[str, Any]:
    """Generate unconfirmed maintenance preview via existing safe `pkb_ops` tools (NEVER auto-commits)."""
    pkb_root = pkb_root.resolve()
    op = operation.strip().lower()
    if op == "impact_mark":
        res = prepare_impact_mark(pkb_root, upstream_ids or [], custom_reason=custom_reason)
    elif op == "clear_review":
        res = prepare_clear_review(pkb_root, entry_id, upstream_ids=upstream_ids, clear_all=clear_all)
    elif op == "rename_entry":
        res = prepare_rename(pkb_root, entry_id=entry_id, new_title=new_title, new_subdir=new_subdir)
    else:
        return {
            "ok": False,
            "reason": "unsupported_maintenance_preview_op",
            "message": f"不支持的维护预览操作: {operation}（支持 impact_mark / clear_review / rename_entry）",
        }
    out_payload = sanitize_maintain_payload(
        {
            "schema_version": SCHEMA_VERSION,
            "subcheck": "controlled_maintenance_preview",
            "operation": op,
            "auto_committed": False,
            "requires_human_confirmation": True,
            **res,
        }
    )
    # Preserve runnable preview file paths so confirm_preview / apply_update callers can open them directly
    for path_key in ("preview_json", "preview_md"):
        if res.get(path_key):
            out_payload[path_key] = res[path_key]
    return out_payload


def format_maintain_user_summary(res: dict[str, Any]) -> str:
    """Format concise Chinese maintenance summary separating verified facts vs advisory suggestions."""
    health = res.get("health_check") or {}
    stale = res.get("staleness_check") or {}
    audit = res.get("audit_report") or {}

    lines = ["### PKB 知识维护与审计简报（默认只读，0 模型调用）"]
    if health:
        st_lbl = health.get("health_status", "unknown")
        be = len(health.get("blocking_errors") or [])
        rv = len(health.get("review_required") or [])
        sg = len(health.get("maintenance_suggestions") or [])
        lines.append(f"- **资料库是否健康**【已核实】：状态 `{st_lbl}`（阻断 `{be}` 项 | 待复核 `{rv}` 项 | 维护建议 `{sg}` 项，笔记 `{health.get('note_count', 0)}` 篇）。")

    if stale:
        cats = stale.get("categories") or {}
        obs = len(cats.get("confirmed_obsolete") or [])
        pos = len(cats.get("possibly_stale") or [])
        unv = len(cats.get("unverified_or_missing_evidence") or [])
        dsp = len(cats.get("disputed_or_conflict") or [])
        lines.append(
            f"- **哪些知识可能需要更新**【已核实】：确认失效 `{obs}` 篇、可能过时/受上游波及 `{pos}` 篇、"
            f"缺验证/缺证 `{unv}` 篇、争议/待复核 `{dsp}` 篇（静态知识不会仅因年份自动标为过时）。"
        )

    if audit and audit.get("subcheck") == "execution_audit_report":
        hf = audit.get("high_frequency_issues") or []
        hf_txt = "；".join(f"{x['issue']}({x['count']})" for x in hf[:3]) if hf else "无明显重复错误"
        lines.append(
            f"- **千问近期是否出现重复错误**【已核实】：期内核查 `{audit.get('total_runs', 0)}` 次任务，"
            f"异常 `{audit.get('anomalies', {}).get('total', 0)}` 次；高频项：{hf_txt}。"
        )

    human_cnt = (len(health.get("blocking_errors") or []) if health else 0) + (
        len(health.get("review_required") or []) if health else 0
    )
    astra_items = []
    if health:
        astra_items.extend(x["message"] for x in (health.get("blocking_errors") or [])[:3])
    if stale:
        for d in (stale.get("categories") or {}).get("disputed_or_conflict") or []:
            astra_items.append(f"{d['id']} ({', '.join(d.get('reasons') or [])})")
    if audit and audit.get("subcheck") == "execution_audit_report":
        for a in (audit.get("astra_escalations") or {}).get("items") or []:
            astra_items.append(f"{a.get('run_id')}: {a.get('reason')}")
    defer_items = [x["message"] for x in (health.get("maintenance_suggestions") or [])] if health else []

    lines.append(f"- **需要人工/优先处理事项**：共 `{human_cnt}` 项阻断或待复核。")
    lines.append(f"- **建议优先交 Astra 复核**【建议】：{('；'.join(astra_items[:4])) if astra_items else '暂无急需交接 Astra 的事项'}")
    lines.append(f"- **可延后维护事项**【建议】：{('；'.join(defer_items[:3])) if defer_items else '暂无（不制造无意义提醒）'}")
    return sanitize_maintain_text("\n".join(lines))


def run_m5_maintain(
    pkb_root: Path,
    *,
    action: str = "full",
    audit_root: Path | None = None,
    extra_audit_roots: list[Path] | None = None,
    profile_path: Path | None = None,
    window_mode: str = "last_15_days",
    days: int | None = None,
    month: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    run_id: str | None = None,
    latest_batch: bool = False,
    module: str | None = None,
    seed: int = 20261220,
    sample_rate: float = 0.2,
    save_dir: Path | None = None,
    today: dt.date | None = None,
    preview_op: str = "",
    entry_id: str = "",
    upstream_ids: list[str] | None = None,
    clear_all: bool = False,
    new_title: str = "",
    new_subdir: str | None = None,
    custom_reason: str = "",
    record_audit: bool = False,
) -> dict[str, Any]:
    """Unified M5-MAINTAIN entrypoint (0 LLM calls, strictly read-only except explicit preview/record_audit)."""
    pkb_root = pkb_root.resolve()
    eff_audit_root = audit_root.resolve() if audit_root is not None else pkb_root

    def _run_core() -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "module": "M5-MAINTAIN",
            "action": action,
            "auto_modified_formal_vault": False,
            "model_calls": 0,
            "metrics": {"model_calls": 0, "token_usage": None},
        }
        if action in {"full", "health"}:
            payload["health_check"] = run_vault_health_check(pkb_root, audit_root=eff_audit_root)
        if action in {"full", "staleness"}:
            payload["staleness_check"] = run_knowledge_staleness_check(pkb_root, today=today, audit_root=eff_audit_root)
        if action in {"full", "audit"}:
            payload["audit_report"] = run_execution_audit_report(
                eff_audit_root,
                pkb_root=pkb_root,
                profile_path=profile_path,
                window_mode=window_mode,
                days=days,
                month=month,
                start_date=start_date,
                end_date=end_date,
                run_id=run_id,
                latest_batch=latest_batch,
                module=module,
                seed=seed,
                sample_rate=sample_rate,
                extra_audit_roots=extra_audit_roots,
                today=today,
                save_dir=save_dir,
            )
        if action == "preview":
            payload["preview_result"] = prepare_maintenance_preview(
                pkb_root,
                operation=preview_op,
                entry_id=entry_id,
                upstream_ids=upstream_ids,
                clear_all=clear_all,
                new_title=new_title,
                new_subdir=new_subdir,
                custom_reason=custom_reason,
            )
        if action not in {"full", "health", "staleness", "audit", "preview"}:
            return {"ok": False, "status": "invalid_action", "message": f"不支持的维护动作: {action}"}

        ok_flag = True
        status_val = "ok"
        if action == "preview":
            ok_flag = bool(payload["preview_result"].get("ok"))
            status_val = "preview_ready" if ok_flag else str(payload["preview_result"].get("reason") or "preview_failed")
        elif action == "audit" and not bool(payload["audit_report"].get("ok", True)):
            ok_flag = False
            status_val = str(payload["audit_report"].get("reason") or "audit_failed")

        payload["ok"] = ok_flag
        payload["status"] = status_val
        payload["human_review_summary"] = format_maintain_user_summary(payload)
        return payload

    if record_audit and audit_root is not None:
        inner: dict[str, Any] = {}

        def _wrapped(ctx: Any) -> dict[str, Any]:
            nonlocal inner
            inner = _run_core()
            return inner

        ares = run_audited_task(
            eff_audit_root,
            task_module="M5-MAINTAIN",
            task_summary=f"M5-MAINTAIN ({action})",
            actor="deterministic",
            model=None,
            skill_version="qwen4-pkb-manager-04d5",
            input_ids=[f"ACTION:{action}"],
            fn=_wrapped,
        )
        out = dict(inner)
        out["run_id"] = ares["run_id"]
        out["audit_status"] = ares["status"]
        return out

    return _run_core()
