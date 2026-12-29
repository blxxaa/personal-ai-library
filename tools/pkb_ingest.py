"""M3-INGEST: Controlled two-tier ingestion planning and unconfirmed preview generation.

Strictly obeys PKB V0.5 + 04-D.4 boundaries:
- Layer 1 (mode='plan', default dry-run): strictly read-only, 0 ledger mutations, 0 ID allocation, 0 Vault writes.
- Layer 2 (mode='preview'): reuses `pkb_write.new_entry` and `pkb_write.prepare_update` to write unconfirmed
  previews under `work/preview/` with `task_key` idempotency. NEVER calls `confirm_preview` or `apply_update`.
- Normal path uses 0 model calls and never calls Basalt unless explicitly requested by future extensions.
- Re-verifies M1/M2/Vault admission independently; never trusts `ready_for_m3=true` at face value.
"""

from __future__ import annotations

import copy
import datetime as dt
import difflib
import json
import re
from pathlib import Path
from typing import Any

import yaml

from pkb_audit import create_escalation_request, run_audited_task
from pkb_core import (
    FRONTMATTER_RE,
    ID_RE,
    ParsedNote,
    check_index_freshness,
    extract_dep_and_links,
    extract_title,
    resolve_safe_relpath,
    sha256_bytes,
    sha256_file,
    validate_note_metadata,
    validate_pkb,
)
from pkb_digest import (
    STAGE2A_BATCH_FAIL_RE,
    STAGE2B_FAIL_RE,
    check_m1_admission_gate,
    compute_m3_admission,
)
from pkb_ops import update_note_frontmatter
from pkb_write import _load_registry, check_duplicates, new_entry, normalize_url, prepare_update

SCHEMA_VERSION = "m3-ingest-0.1"
SUPPORTED_M2_SCHEMAS = {"m2-digest-0.1"}

ACTION_TYPES = (
    "create_source",
    "create_knowledge",
    "update_knowledge",
    "create_practice",
    "reference_only",
    "defer_review",
    "skip_recommended",
)

HIGH_RISK_TARGET_STATUSES = {"outdated", "disputed", "superseded"}
HIGH_RISK_TARGET_EVIDENCE = {"E1", "E2"}

BLOCKING_CAUTION_EXACT = {
    "m1_human_review_gate_bypassed_draft_only",
    "aku_missing_m1_evidence_ref",
    "m2_invalid_target_anchor_dropped",
    "m2_target_evidence_binding_failed",
    "deterministic_supersede_claim_escalated",
    "supersede_claim_requires_review",
    "m2_target_exact_value_mismatch",
    "m4_index_stale_comparison_blocked",
    "ram_below_3gib_degraded",
    "basalt_offline_degraded",
    "deterministic_no_llm_mode",
}

_KNW_ID_RE = re.compile(r"^KNW-\d{6}$")
_TABLE_SEP_RE = re.compile(r"^\|\s*-+")


def _normalize_path_str(raw: str) -> str:
    return raw.strip().replace("\\", "/").lower()


def _sanitize_short_title_text(raw: str, max_len: int = 36) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\r\n]+', " ", str(raw or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].strip()
    return cleaned or "待整理资料"


def _sanitize_summary_text(raw: str, max_len: int = 78) -> str:
    cleaned = re.sub(r"[\r\n\t]+", " ", str(raw or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    return cleaned or "待补充摘要"


def _clean_tags(raw_tags: list[Any], fallback: list[str] | None = None) -> list[str]:
    out: list[str] = []
    for item in raw_tags or []:
        t = re.sub(r"[,，\r\n\t]+", "", str(item or "")).strip()
        if t and t not in out:
            out.append(t)
        if len(out) >= 6:
            break
    if not out:
        out = list(fallback or ["待整理"])
    return out


def _escape_md_cell(raw: str, max_len: int = 120) -> str:
    txt = re.sub(r"[\r\n\t|]+", " ", str(raw or "")).strip()
    txt = re.sub(r"\s+", " ", txt)
    if len(txt) > max_len:
        txt = txt[: max_len - 1].rstrip() + "…"
    return txt or "待补充"


def _verify_existing_source_binding(
    pkb_root: Path,
    *,
    existing_source_id: str,
    reg: dict[str, Any],
    notes_by_id: dict[str, ParsedNote],
    src_path_str: str,
    src_sha: str,
    src_task_key: str,
    is_http: bool,
    relocated_source_path: Path | None,
) -> dict[str, Any]:
    """Strictly verify existing_source_id is an active SRC and shares verified identity with current task."""
    eid = existing_source_id.strip().upper()
    if not re.match(r"^SRC-\d{6}$", eid):
        return {
            "ok": False,
            "state": "missing_or_invalid",
            "code": "existing_source_not_src",
            "source_id": eid,
            "note": None,
            "proof": None,
            "verified_sha256": None,
            "reason": f"指定的来源编号 {eid} 不是合法 SRC 类型（禁止使用 KNW/EXP 或非法编号）",
        }

    entries = reg.get("entries") or []
    entry = next((e for e in entries if str(e.get("id") or "").strip().upper() == eid), None)
    if entry is None:
        return {
            "ok": False,
            "state": "missing_or_invalid",
            "code": "existing_source_not_found",
            "source_id": eid,
            "note": None,
            "proof": None,
            "verified_sha256": None,
            "reason": f"指定的来源编号 {eid} 在账本中不存在",
        }
    if str(entry.get("type") or "").strip() != "source":
        return {
            "ok": False,
            "state": "missing_or_invalid",
            "code": "existing_source_not_src",
            "source_id": eid,
            "note": None,
            "proof": None,
            "verified_sha256": None,
            "reason": f"账本条目 {eid} 类型为 {entry.get('type')}，非 source",
        }

    st = str(entry.get("status") or "").strip()
    if st == "voided":
        return {
            "ok": False,
            "state": "voided",
            "code": "existing_source_voided",
            "source_id": eid,
            "note": None,
            "proof": None,
            "verified_sha256": None,
            "reason": f"指定的来源编号 {eid} 已作废",
        }
    if st == "reserved":
        return {
            "ok": False,
            "state": "reserved",
            "code": "existing_source_reserved",
            "source_id": eid,
            "note": None,
            "proof": None,
            "verified_sha256": None,
            "reason": f"指定的来源编号 {eid} 尚处于 reserved 未提交状态",
        }
    if st != "active":
        return {
            "ok": False,
            "state": "missing_or_invalid",
            "code": "existing_source_invalid_status",
            "source_id": eid,
            "note": None,
            "proof": None,
            "verified_sha256": None,
            "reason": f"指定的来源编号 {eid} 状态异常: {st}",
        }

    note = notes_by_id.get(eid)
    if note is None:
        return {
            "ok": False,
            "state": "missing_or_invalid",
            "code": "existing_source_missing_in_vault",
            "source_id": eid,
            "note": None,
            "proof": None,
            "verified_sha256": None,
            "reason": f"指定的来源编号 {eid} 在 Vault 中缺失",
        }
    if str(note.meta.get("type") or "").strip() != "source" or str(note.meta.get("id") or "").strip().upper() != eid:
        return {
            "ok": False,
            "state": "missing_or_invalid",
            "code": "existing_source_type_mismatch",
            "source_id": eid,
            "note": None,
            "proof": None,
            "verified_sha256": None,
            "reason": f"Vault 笔记 {eid} 的前置字段 type/id 与 SRC 不一致",
        }

    raw_dir = pkb_root / "raw"
    entry_raw_sha = str(entry.get("raw_sha256") or "").strip().lower()
    entry_src_norm = str(entry.get("source_normalized") or "").strip()
    note_src_meta = str(note.meta.get("source") or "").strip()
    norm_src_sha = src_sha.strip().lower()

    from pkb_archive import resolve_source, ArchiveError
    if not is_http:
        try:
            receipt = resolve_source(pkb_root, reg, src_path_str, norm_src_sha, eid, relocated_source_path)
        except ArchiveError as exc:
            return dict(ok=False, state="identity_mismatch", code=str(exc), source_id=eid,
                        note=None, proof=None, verified_sha256=None, reason=str(exc))
        if receipt:
            return dict(ok=True, state="active", code="", source_id=eid, note=note,
                        proof="matched_verified_receipt_original", verified_sha256=norm_src_sha,
                        reason="已按证据清单和实际原片字节核验")
    # Proof A: allow a registered transcript as itself only, never as an offline video.
    role = entry.get("raw_hash_role")
    if entry_raw_sha and entry_raw_sha == norm_src_sha and role in ("original", "transcript", "derived"):
        target, err = resolve_safe_relpath(raw_dir, str(entry.get("raw_hash_target") or ""))
        supplied = relocated_source_path or Path(src_path_str)
        if not err and target and target.is_file() and (role == "original" or (
                not is_http and supplied.resolve() == target.resolve())):
            try:
                live = sha256_file(target).lower()
            except OSError:
                live = ""
            if live == norm_src_sha:
                return dict(ok=True, state="active", code="", source_id=eid, note=note,
                            proof="matched_existing_archive_sha256", verified_sha256=live,
                            verified_role=role, reason=f"已核验账本指定文件 ({role})")
    
    # Proof B: normalized HTTP URL matches entry source_normalized or note source
    url_candidates = [c for c in (entry_src_norm, note_src_meta) if re.match(r"^https?://", c, re.I)]
    if is_http and src_path_str and url_candidates:
        cur_norm_url = normalize_url(src_path_str)
        if any(normalize_url(c) == cur_norm_url for c in url_candidates):
            return {
                "ok": True,
                "state": "active",
                "code": "",
                "source_id": eid,
                "note": note,
                "proof": "matched_existing_archive_url",
                "verified_sha256": None,
                "reason": f"已核验规范化 URL 与 {eid} 一致",
            }

    # Helper to verify local disk file (relocated or original path) against norm_src_sha
    def _verify_live_local_disk() -> tuple[str | None, str | None]:
        check_path = relocated_source_path.resolve() if relocated_source_path is not None else Path(src_path_str)
        if not check_path.exists() or not check_path.is_file():
            return None, ("relocated_source_missing" if relocated_source_path is not None else "source_file_missing")
        try:
            live = sha256_file(check_path).lower()
        except OSError:
            return None, ("relocated_source_unreadable" if relocated_source_path is not None else "source_file_unreadable")
        if norm_src_sha and live != norm_src_sha:
            return live, ("relocated_source_hash_mismatch" if relocated_source_path is not None else "source_hash_mismatch")
        return live, None

    # Proof C: verified task_key binding + live original check
    if src_task_key and str(entry.get("task_key") or "").strip() == src_task_key:
        if is_http:
            if not url_candidates or any(normalize_url(c) == normalize_url(src_path_str) for c in url_candidates):
                return {
                    "ok": True,
                    "state": "active",
                    "code": "",
                    "source_id": eid,
                    "note": note,
                    "proof": "matched_existing_task_key_url",
                    "verified_sha256": None,
                    "reason": f"已核验任务绑定与 URL 和 {eid} 一致",
                }
        else:
            live_sha, disk_err = _verify_live_local_disk()
            if disk_err is None:
                return {
                    "ok": True,
                    "state": "active",
                    "code": "",
                    "source_id": eid,
                    "note": note,
                    "proof": "matched_existing_task_key_local",
                    "verified_sha256": live_sha,
                    "reason": f"已核验任务绑定与本地原件哈希和 {eid} 一致",
                }
            return {
                "ok": False,
                "state": "missing_or_invalid" if "missing" in disk_err or "unreadable" in disk_err else "identity_mismatch",
                "code": disk_err,
                "source_id": eid,
                "note": note,
                "proof": None,
                "verified_sha256": live_sha,
                "reason": f"来源 {eid} 虽绑定同一 task_key，但本地原件校验失败 ({disk_err})",
            }

    # Proof D: local path / local:<name> / external:<name> matches current source AND live disk hash matches
    if not is_http and src_path_str:
        src_name_low = Path(src_path_str).name.lower()
        reloc_name_low = relocated_source_path.name.lower() if relocated_source_path is not None else ""
        src_norm_low = _normalize_path_str(src_path_str)
        reloc_norm_low = _normalize_path_str(str(relocated_source_path.resolve())) if relocated_source_path is not None else ""
        path_matched = False
        for cand in (entry_src_norm, note_src_meta):
            if not cand or re.match(r"^https?://", cand, re.I):
                continue
            cand_low = _normalize_path_str(cand)
            if cand_low in {src_norm_low, reloc_norm_low}:
                path_matched = True
                break
            for prefix in ("local:", "external:"):
                if cand_low.startswith(prefix):
                    tail = cand_low[len(prefix) :].strip()
                    if tail and tail in {src_name_low, reloc_name_low}:
                        path_matched = True
                        break
            if path_matched:
                break
        if path_matched:
            live_sha, disk_err = _verify_live_local_disk()
            if disk_err is not None:
                return {
                    "ok": False,
                    "state": "missing_or_invalid" if "missing" in disk_err or "unreadable" in disk_err else "identity_mismatch",
                    "code": disk_err,
                    "source_id": eid,
                    "note": note,
                    "proof": None,
                    "verified_sha256": live_sha,
                    "reason": f"本地来源路径匹配 {eid}，但磁盘原件校验失败 ({disk_err})",
                }
            if role == "original" and entry_raw_sha and norm_src_sha and entry_raw_sha != norm_src_sha:
                return {
                    "ok": False,
                    "state": "identity_mismatch",
                    "code": "existing_source_identity_mismatch",
                    "source_id": eid,
                    "note": note,
                    "proof": None,
                    "verified_sha256": live_sha,
                    "reason": f"指定来源 {eid} 账本哈希与当前任务原件哈希不一致",
                }
            return {
                "ok": True,
                "state": "active",
                "code": "",
                "source_id": eid,
                "note": note,
                "proof": "matched_existing_local_path_sha256",
                "verified_sha256": live_sha,
                "reason": f"已核验本地路径与原件哈希和 {eid} 一致",
            }

    return {
        "ok": False,
        "state": "identity_mismatch",
        "code": "existing_source_identity_mismatch",
        "source_id": eid,
        "note": note,
        "proof": None,
        "verified_sha256": None,
        "reason": f"指定来源 {eid} 与当前任务来源身份（原件哈希/规范化URL/已验证任务绑定/归档记录）不一致，禁止仅凭编号跳过核验",
    }


def _verify_source_file_identity(
    pkb_root: Path,
    *,
    src_path_str: str,
    src_sha: str,
    existing_source_id: str,
    relocated_source_path: Path | None,
    verify_disk_hash: bool,
    notes_by_id: dict[str, ParsedNote] | None = None,
    reg: dict[str, Any] | None = None,
    src_task_key: str = "",
) -> tuple[list[str], list[str], dict[str, Any]]:
    """Enforce local original existence & SHA-256 identity and strict existing_source_id binding."""
    blocks: list[str] = []
    warnings: list[str] = []
    is_http = bool(re.match(r"^https?://", src_path_str, re.I))
    reloc_info: dict[str, Any] = {
        "source_kind": "link_only" if is_http else "local_file",
        "relocated": relocated_source_path is not None,
        "original_source_path": src_path_str,
        "relocated_source_path": str(relocated_source_path.resolve()) if relocated_source_path is not None else None,
        "expected_sha256": src_sha,
        "verified_sha256": None,
        "verification_status": "unchecked",
    }

    # Always validate existing_source_id type & identity binding whenever provided (even when verify_disk_hash=False)
    if existing_source_id.strip():
        eff_reg = reg if reg is not None else _load_registry(pkb_root)[1]
        eff_notes = notes_by_id
        if eff_notes is None:
            v_res = validate_pkb(pkb_root)
            eff_notes = {
                str(n.meta.get("id") or "").strip(): n
                for n in v_res.get("notes") or []
                if str(n.meta.get("id") or "").strip()
            }
        bind = _verify_existing_source_binding(
            pkb_root,
            existing_source_id=existing_source_id,
            reg=eff_reg,
            notes_by_id=eff_notes,
            src_path_str=src_path_str,
            src_sha=src_sha,
            src_task_key=src_task_key,
            is_http=is_http,
            relocated_source_path=relocated_source_path,
        )
        reloc_info["existing_source_id"] = bind["source_id"]
        reloc_info["existing_source_proof"] = bind["proof"]
        reloc_info["verified_role"] = bind.get("verified_role")
        if not bind["ok"]:
            reloc_info["source_kind"] = "existing_archive_invalid"
            reloc_info["verification_status"] = bind["code"]
            blocks.append(bind["code"])
            # Also surface missing local original rather than masking it behind wrong existing_source_id
            if verify_disk_hash and (not is_http) and relocated_source_path is None:
                sp_check = Path(src_path_str) if src_path_str else None
                if sp_check is None or not sp_check.exists() or not sp_check.is_file():
                    blocks.append("source_file_missing")
            return list(dict.fromkeys(blocks)), warnings, reloc_info

        # Identity bound cleanly! If relocation was also explicitly given alongside an active archive, still verify relocated file hash.
        if relocated_source_path is None or bind["proof"] in {"matched_existing_task_key_local", "matched_existing_local_path_sha256"}:
            reloc_info["source_kind"] = "existing_archive"
            reloc_info["verified_sha256"] = bind["verified_sha256"]
            reloc_info["verification_status"] = str(bind["proof"])
            return blocks, warnings, reloc_info

    if not verify_disk_hash:
        reloc_info["verification_status"] = "skipped_by_caller"
        return blocks, warnings, reloc_info

    if is_http and relocated_source_path is None:
        reloc_info["verification_status"] = "link_only_http"
        return blocks, warnings, reloc_info

    if relocated_source_path is not None:
        rp = relocated_source_path.resolve()
        reloc_info["relocated"] = True
        reloc_info["relocated_source_path"] = str(rp)
        if not rp.exists() or not rp.is_file():
            reloc_info["verification_status"] = "relocated_source_missing"
            blocks.append("relocated_source_missing")
            return blocks, warnings, reloc_info
        try:
            actual_sha = sha256_file(rp).lower()
        except OSError:
            reloc_info["verification_status"] = "relocated_source_unreadable"
            blocks.append("relocated_source_unreadable")
            return blocks, warnings, reloc_info
        reloc_info["verified_sha256"] = actual_sha
        if actual_sha != src_sha:
            reloc_info["verification_status"] = "relocated_source_hash_mismatch"
            blocks.append("relocated_source_hash_mismatch")
        else:
            reloc_info["verification_status"] = "relocated_hash_matched"
        return blocks, warnings, reloc_info

    # Standard local file check: missing / unreadable / mismatched MUST block
    sp = Path(src_path_str)
    if not sp.exists() or not sp.is_file():
        reloc_info["verification_status"] = "source_file_missing"
        blocks.append("source_file_missing")
        return blocks, warnings, reloc_info
    try:
        disk_sha = sha256_file(sp).lower()
    except OSError:
        reloc_info["verification_status"] = "source_file_unreadable"
        blocks.append("source_file_unreadable")
        return blocks, warnings, reloc_info
    reloc_info["verified_sha256"] = disk_sha
    if disk_sha != src_sha:
        reloc_info["verification_status"] = "source_hash_mismatch"
        blocks.append("source_hash_mismatch")
    else:
        reloc_info["verification_status"] = "local_hash_matched"
    return blocks, warnings, reloc_info


def verify_m3_admission(
    pkb_root: Path,
    *,
    m2_result: dict[str, Any],
    m1_result: dict[str, Any] | None = None,
    verify_disk_hash: bool = True,
    relocated_source_path: Path | None = None,
    existing_source_id: str = "",
    task_key: str = "",
) -> dict[str, Any]:
    """Independently verify M1/M2/Vault admission before M3 planning or preview generation."""
    pkb_root = pkb_root.resolve()
    blocking_reasons: list[str] = []
    warnings: list[str] = []

    if not isinstance(m2_result, dict):
        return {
            "passed": False,
            "blocking_reasons": ["invalid_m2_result_type"],
            "warnings": [],
            "notes_by_id": {},
            "target_note_checks": {},
            "freshness": {"fresh": False},
            "vault_validation": {"error_count": 1, "issues": []},
            "recomputed_m3_admission": {"ready_for_m3": False, "blocking_reasons": ["invalid_m2_result_type"]},
            "source_verification": {"verification_status": "invalid_m2"},
            "forged_or_inconsistent": True,
        }

    freshness = check_index_freshness(pkb_root)
    val = validate_pkb(pkb_root)
    notes_by_id: dict[str, ParsedNote] = {
        str(n.meta.get("id") or "").strip(): n
        for n in val.get("notes") or []
        if str(n.meta.get("id") or "").strip()
    }
    _, reg = _load_registry(pkb_root)

    # 1. M1 & source file identity checks (never allow bypassing missing local original)
    m1_source_ref = m2_result.get("m1_source_ref") if isinstance(m2_result.get("m1_source_ref"), dict) else {}
    src_path_str = str(m1_source_ref.get("source_path") or "").strip()
    src_sha = str(m1_source_ref.get("source_sha256") or "").strip().lower()
    m1_tier_ref = str(m1_source_ref.get("admission_tier") or "").strip()
    base_tk = task_key.strip() or f"m3-{src_sha[:12] or 'notask'}"
    src_task_key = f"{base_tk}:create_source:1"

    if not src_path_str or not src_sha:
        blocking_reasons.append("missing_m1_source_identity")
    if m1_tier_ref != "auto_digest_ready":
        blocking_reasons.append(f"m1_source_ref_tier_not_ready:{m1_tier_ref or 'missing'}")

    from pkb_archive import resolve_source, ArchiveError
    receipt = None
    if src_sha and src_path_str and not re.match(r"^https?://", src_path_str, re.I):
        try:
            receipt = resolve_source(pkb_root, reg, src_path_str, src_sha, existing_source_id, relocated_source_path)
            if receipt:
                existing_source_id = receipt[0]
        except ArchiveError as exc:
            blocking_reasons.append(str(exc))
    src_blocks, src_warns, source_verification = _verify_source_file_identity(
        pkb_root,
        src_path_str=src_path_str,
        src_sha=src_sha,
        existing_source_id=existing_source_id,
        relocated_source_path=relocated_source_path,
        verify_disk_hash=verify_disk_hash,
        notes_by_id=notes_by_id,
        reg=reg,
        src_task_key=src_task_key,
    )
    if receipt:
        source_verification["receipt_id"] = receipt[0]
        source_verification["verified_original_path"] = str(receipt[1])
    blocking_reasons.extend(src_blocks)
    warnings.extend(src_warns)

    if m1_result is not None:
        if not isinstance(m1_result, dict):
            blocking_reasons.append("invalid_m1_result_type")
        else:
            # Skip M1 old-path disk check ONLY when relocated file or verified archive URL/SHA256 was proven cleanly
            ver_st = str(source_verification.get("verification_status") or "")
            skip_m1_disk = ver_st in {
                "relocated_hash_matched",
                "matched_existing_archive_sha256",
                "matched_verified_receipt_original",
                "matched_existing_archive_url",
                "matched_existing_task_key_url",
                "matched_existing_task_key_local",
                "matched_existing_local_path_sha256",
            }
            check_m1_disk = verify_disk_hash and (not skip_m1_disk)
            m1_gate_live = check_m1_admission_gate(
                m1_result,
                allow_draft_review=False,
                verify_disk_hash=check_m1_disk,
            )
            if m1_gate_live.get("gate_status") != "passed" or m1_gate_live.get("admission_tier") != "auto_digest_ready":
                blocking_reasons.append(f"m1_gate_recheck_failed:{m1_gate_live.get('gate_status')}")
            m1_sha = str(m1_result.get("source_sha256") or "").strip().lower()
            m1_path = str(m1_result.get("source_path") or "").strip()
            if src_sha and m1_sha and m1_sha != src_sha:
                blocking_reasons.append("m1_m2_source_sha256_mismatch")
            if src_path_str and m1_path and _normalize_path_str(m1_path) != _normalize_path_str(src_path_str):
                blocking_reasons.append("m1_m2_source_path_mismatch")

    # 2. M2 schema, status & run linkage checks
    if m2_result.get("module") != "M2-DIGEST":
        blocking_reasons.append(f"invalid_m2_module:{m2_result.get('module')}")
    if str(m2_result.get("schema_version") or "") not in SUPPORTED_M2_SCHEMAS:
        blocking_reasons.append(f"unsupported_m2_schema:{m2_result.get('schema_version')}")
    if not str(m2_result.get("run_id") or "").strip():
        blocking_reasons.append("missing_m2_run_id")

    m2_status = str(m2_result.get("status") or "").strip()
    if m2_status != "ok":
        blocking_reasons.append(f"m2_status_not_ok:{m2_status or 'missing'}")

    m1_gate_in_m2 = m2_result.get("m1_gate") if isinstance(m2_result.get("m1_gate"), dict) else {}
    if m1_gate_in_m2.get("gate_status") != "passed" or m1_gate_in_m2.get("admission_tier") != "auto_digest_ready":
        blocking_reasons.append(f"m2_embedded_m1_gate_not_passed:{m1_gate_in_m2.get('gate_status')}")

    # 3. Document-level ready_for_m3 & independent recomputation
    claimed_ready = m2_result.get("ready_for_m3") is True
    raw_adm = m2_result.get("m3_admission") if isinstance(m2_result.get("m3_admission"), dict) else None
    if not claimed_ready:
        blocking_reasons.append("m2_ready_for_m3_false")
    if raw_adm is None:
        blocking_reasons.append("missing_m2_m3_admission")
    else:
        if raw_adm.get("ready_for_m3") is not True:
            blocking_reasons.append("m2_m3_admission_ready_false")
        if raw_adm.get("blocking_reasons"):
            blocking_reasons.append("m2_m3_admission_has_blocking_reasons")

    esc_obj = m2_result.get("escalation") if isinstance(m2_result.get("escalation"), dict) else {}
    esc_req = bool(esc_obj.get("escalation_required")) or bool(str(esc_obj.get("escalation_id") or "").strip())
    if esc_req:
        blocking_reasons.append("unresolved_escalation")

    caution_flags = [str(x).strip() for x in (m2_result.get("caution_flags") or []) if str(x).strip()]
    for cf in caution_flags:
        if cf in BLOCKING_CAUTION_EXACT or STAGE2A_BATCH_FAIL_RE.match(cf) or STAGE2B_FAIL_RE.match(cf):
            blocking_reasons.append(f"blocking_caution_flag:{cf}")

    vc = m2_result.get("vault_comparison") if isinstance(m2_result.get("vault_comparison"), dict) else {}
    m4_ret_status = str(vc.get("m4_retrieval_status") or "").strip()
    m4_freshness = str(vc.get("m4_freshness_status") or "").strip()
    if m4_ret_status in {"index_stale", "tool_error", ""}:
        blocking_reasons.append(f"m4_retrieval_status_invalid:{m4_ret_status or 'missing'}")
    if m4_freshness and m4_freshness != "fresh":
        blocking_reasons.append(f"m4_freshness_not_fresh:{m4_freshness}")

    raw_units = m2_result.get("atomic_units")
    akus_copy = copy.deepcopy(raw_units) if isinstance(raw_units, list) else []
    if not akus_copy:
        blocking_reasons.append("no_atomic_units")

    # 4. Inspect each AKU for hidden high-risk, unbound evidence, or forged unit admission
    for u in akus_copy:
        if not isinstance(u, dict):
            blocking_reasons.append("invalid_aku_entry")
            continue
        uid = str(u.get("unit_id") or "?")
        rel = str(u.get("relation_to_existing") or "insufficient_evidence")
        if rel in {"conflict_candidate", "supersede_candidate"} or u.get("high_risk_flag") is True or u.get("supersede_review_required") is True:
            blocking_reasons.append(f"unit_high_risk:{uid}:{rel}")
        if u.get("evidence_binding_failed") is True or (u.get("invalid_target_anchors") or []):
            blocking_reasons.append(f"unit_invalid_target_evidence:{uid}")
        ev_check = u.get("exact_value_check") if isinstance(u.get("exact_value_check"), dict) else {}
        if ev_check.get("status") == "failed":
            blocking_reasons.append(f"unit_exact_value_check_failed:{uid}")
        if not (u.get("source_and_evidence_refs") or []):
            blocking_reasons.append(f"unit_missing_m1_evidence_refs:{uid}")
        if not isinstance(u.get("m3_unit_admission"), dict):
            blocking_reasons.append(f"unit_missing_m3_unit_admission:{uid}")

    # Recompute admission deterministically via pkb_digest.compute_m3_admission
    recomputed = compute_m3_admission(
        gate=m1_gate_in_m2,
        status=m2_status,
        atomic_units=[u for u in akus_copy if isinstance(u, dict)],
        m4_ctx={"retrieval_status": m4_ret_status or "tool_error"},
        escalation_required=esc_req,
        caution_flags=caution_flags,
        m1_ev_refs=(m1_result.get("evidence_refs") if isinstance(m1_result, dict) else None) or [{"present": True}],
    )
    if recomputed["ready_for_m3"] is not True:
        for br in recomputed["blocking_reasons"]:
            blocking_reasons.append(f"recomputed:{br}")

    # Detect forged/inconsistent claim: input claimed ready_for_m3=True while recomputed or structural checks failed
    forged_or_inconsistent = bool(claimed_ready and blocking_reasons)
    if raw_adm is not None and raw_adm.get("ready_for_m3") != claimed_ready:
        blocking_reasons.append("inconsistent_ready_for_m3_fields")
        forged_or_inconsistent = True

    # 5. Formal/target PKB index freshness & current target note state
    if not freshness.get("fresh"):
        blocking_reasons.append(f"vault_index_stale:{freshness.get('reason', 'unknown')}")

    if val["error_count"] > 0:
        blocking_reasons.append(f"vault_validation_failed:{val['error_count']}_errors")

    sb_by_id = {
        str(sb.get("source_id") or "").strip(): sb
        for sb in (vc.get("source_boundaries") or [])
        if isinstance(sb, dict) and str(sb.get("source_id") or "").strip()
    }

    target_note_checks: dict[str, dict[str, Any]] = {}
    for u in akus_copy:
        if not isinstance(u, dict):
            continue
        for tid in u.get("target_ids") or []:
            tid_s = str(tid or "").strip().upper()
            if not tid_s or tid_s in target_note_checks:
                continue
            note = notes_by_id.get(tid_s)
            if note is None:
                target_note_checks[tid_s] = {
                    "exists": False,
                    "is_high_risk_target": True,
                    "reasons": ["target_not_found_in_vault"],
                }
                if u.get("relation_to_existing") in {"incremental", "scope_shift"} and u.get("recommended_handling") == "propose_knw_increment":
                    blocking_reasons.append(f"target_note_missing:{tid_s}")
                continue
            st = str(note.meta.get("status") or "")
            rev_req = bool(note.meta.get("review_required"))
            ev_lvl = str(note.meta.get("evidence") or "")
            upd = str(note.meta.get("updated") or "")
            hr_reasons: list[str] = []
            if st in HIGH_RISK_TARGET_STATUSES:
                hr_reasons.append(f"target_status={st}")
            if rev_req:
                hr_reasons.append("target_review_required=true")
            if ev_lvl in HIGH_RISK_TARGET_EVIDENCE:
                hr_reasons.append(f"target_evidence={ev_lvl}")
            sb = sb_by_id.get(tid_s)
            drifted = False
            if sb is not None:
                if str(sb.get("status") or "") != st or bool(sb.get("review_required")) != rev_req:
                    drifted = True
                    hr_reasons.append("target_state_drifted_since_m2")
            target_note_checks[tid_s] = {
                "exists": True,
                "id": tid_s,
                "type": note.meta.get("type"),
                "title": note.title,
                "rel_path": note.rel_path,
                "status": st,
                "review_required": rev_req,
                "evidence": ev_lvl,
                "updated": upd,
                "file_sha256": note.file_sha256,
                "is_high_risk_target": bool(hr_reasons),
                "drifted_since_m2": drifted,
                "reasons": hr_reasons,
            }

    return {
        "passed": len(blocking_reasons) == 0,
        "blocking_reasons": list(dict.fromkeys(blocking_reasons)),
        "warnings": list(dict.fromkeys(warnings)),
        "forged_or_inconsistent": forged_or_inconsistent,
        "source_verification": source_verification,
        "recomputed_m3_admission": recomputed,
        "target_note_checks": target_note_checks,
        "notes_by_id": notes_by_id,
        "freshness": freshness,
        "vault_validation": {"error_count": val["error_count"], "warning_count": val["warning_count"]},
    }


def _collect_evidence_lines(u: dict[str, Any]) -> str:
    refs = u.get("source_and_evidence_refs") or []
    parts: list[str] = []
    for r in refs:
        tr = str(r.get("time_range") or "").strip()
        fid = str(r.get("frame_id") or "").strip()
        tier = str(r.get("evidence_tier") or "").strip()
        ls, le = r.get("line_start"), r.get("line_end")
        if tr:
            seg = tr
            if fid:
                seg += f"@{fid}"
            if tier:
                seg += f"/{tier}"
            parts.append(seg)
        elif ls and le:
            parts.append(f"L{ls}-L{le}" if ls != le else f"L{ls}")
    return ",".join(parts) or "原文未标注"


def _render_source_body(
    *,
    short_title: str,
    summary: str,
    source_display: str,
    akus: list[dict[str, Any]],
    author_claims_isolated: list[str],
    limitations: list[str],
) -> str:
    fact_lines: list[str] = []
    table_rows: list[str] = []
    for idx, u in enumerate(akus, start=1):
        conc = str(u.get("core_conclusion") or "").strip()
        scope = str(u.get("scope_and_conditions") or "未说明").strip()
        ev_pos = _collect_evidence_lines(u)
        lims = "；".join(u.get("limitations_or_uncertainties") or []) or "外部来源，未独立实测"
        fact_lines.append(f"{idx}. **{u.get('topic_anchor') or f'要点{idx}'}**（{ev_pos}）：{conc}")
        table_rows.append(
            f"| C{idx} | {_escape_md_cell(conc, 90)} | E4 | unverified | {_escape_md_cell(scope, 40)} | 未实测（原文 {ev_pos}） | {_escape_md_cell(lims, 60)} |"
        )
    if not fact_lines:
        fact_lines.append(f"1. {summary}")
        table_rows.append(f"| C1 | {_escape_md_cell(summary, 90)} | E4 | unverified | 待补充 | 未实测 | 待核实 |")

    lim_lines = [f"- {x}" for x in limitations if str(x).strip()]
    for ac in author_claims_isolated or []:
        if str(ac).strip():
            lim_lines.append(f"- [作者未证实主张隔离] {str(ac).strip()}")
    if not lim_lines:
        lim_lines.append("- 本条目依据外部资料提取，尚未经本机实测或独立核验。")

    return (
        f"# {short_title}\n\n"
        "## 核心摘要与关键事实\n\n"
        + "\n".join(fact_lines)
        + "\n\n## 关键结论证据表\n\n"
        "| 结论编号 | 结论摘要 | 证据层级 | 状态 | 适用范围 | 验证情况与日期 | 局限/待核实 |\n"
        "|---|---|---|---|---|---|---|\n"
        + "\n".join(table_rows)
        + "\n\n## 局限、争议与提取盲区\n\n"
        + "\n".join(lim_lines)
        + "\n\n## 依据与引用\n\n"
        + f"- [原件] {source_display}（本阶段为入库预览，未执行正式原件搬运或本地哈希归档）"
    )


def _render_knowledge_body(
    *,
    short_title: str,
    summary: str,
    akus: list[dict[str, Any]],
    source_dep_line: str,
    source_id_label: str,
    no_match_caveat: bool,
) -> str:
    conclusions: list[str] = []
    table_rows: list[str] = []
    guides: list[str] = []
    for idx, u in enumerate(akus, start=1):
        conc = str(u.get("core_conclusion") or "").strip()
        scope = str(u.get("scope_and_conditions") or "待核实").strip()
        ev_pos = _collect_evidence_lines(u)
        lims = "；".join(u.get("limitations_or_uncertainties") or []) or "来自外部单一来源，待交叉核验"
        conclusions.append(f"{idx}. **{u.get('topic_anchor') or f'结论{idx}'}**：{conc}")
        table_rows.append(
            f"| C{idx} | {_escape_md_cell(conc, 90)} | E4 | unverified | {source_id_label} | {_escape_md_cell(scope, 40)} | 未核验 | {_escape_md_cell(lims, 60)} |"
        )
        guides.append(f"- 适用条件（{u.get('topic_anchor') or f'C{idx}'}）：{scope}（原文 {ev_pos}）")

    caveat_line = (
        "- 注意：本次 M4 检索未在现有库内召回直接匹配（`no_match_found`），仅代表当前库内暂未命中，不构成“已证实全新知识”。"
        if no_match_caveat
        else "- 暂未发现与现有主题知识冲突的高风险记录。"
    )

    return (
        f"# {short_title}\n\n"
        "## 核心结论\n\n"
        f"{summary}\n\n"
        + "\n".join(conclusions)
        + "\n\n## 关键结论证据表\n\n"
        "| 结论编号 | 具体结论 | 证据层级 | 状态 | 依据来源 | 适用范围 | 验证日期 | 局限说明 |\n"
        "|---|---|---|---|---|---|---|---|\n"
        + "\n".join(table_rows)
        + "\n\n## 适用场景与操作指南\n\n"
        + "\n".join(guides)
        + "\n\n## 冲突对比与历史演进\n\n"
        + caveat_line
        + "\n\n## 依据与引用\n\n"
        + source_dep_line
    )


def _render_practice_body(
    *,
    short_title: str,
    summary: str,
    env: str,
    result: str,
    akus: list[dict[str, Any]],
    source_display: str,
) -> str:
    steps: list[str] = [f"1. **测试环境**：{env}"]
    results_lines: list[str] = [f"- **总体结果**：{result}"]
    for idx, u in enumerate(akus, start=1):
        ev_pos = _collect_evidence_lines(u)
        steps.append(f"{idx + 1}. **{u.get('topic_anchor') or f'实测项{idx}'}**（{u.get('scope_and_conditions') or '本机条件'}）")
        results_lines.append(f"- {u.get('core_conclusion')}（记录位置：{ev_pos}）")
    return (
        f"# {short_title}\n\n"
        "## 实验目标与假设\n\n"
        f"- {summary}\n\n"
        "## 实测步骤与关键参数\n\n"
        + "\n".join(steps)
        + "\n\n## 实测结果与客观数据\n\n"
        + "\n".join(results_lines)
        + "\n\n## 对已有资料的验证或修正结论\n\n"
        "- 本条目为 M3 自动预览生成的本机实测候选，待人工核对原始输出文件与依赖链接。\n\n"
        "## 依据与引用\n\n"
        + f"- [原件] {source_display}"
    )


def _build_knw_incremental_patch(
    *,
    target_note: ParsedNote,
    akus: list[dict[str, Any]],
    add_tags: list[str],
    source_ref_note: str,
    today: str,
    active_source_note: ParsedNote | None = None,
) -> dict[str, Any]:
    """Locally patch an existing KNW note without rewriting unrelated sections or unknown YAML keys."""
    orig_bytes = target_note.abs_path.read_bytes()
    base_hash = sha256_bytes(orig_bytes)
    orig_text = orig_bytes.decode("utf-8-sig")

    def _upd_meta(meta: dict[str, Any]) -> dict[str, Any]:
        # Preserve all existing & unknown fields; only refresh updated & merge new tags
        meta["updated"] = today
        existing_tags = list(meta.get("tags") or [])
        for t in add_tags:
            if t and t not in existing_tags:
                existing_tags.append(t)
        meta["tags"] = existing_tags
        return meta

    meta_updated_text = update_note_frontmatter(orig_text, _upd_meta).decode("utf-8")
    fm = FRONTMATTER_RE.match(meta_updated_text)
    assert fm is not None
    fm_block = meta_updated_text[: fm.end()]
    body = meta_updated_text[fm.end() :]
    lines = body.splitlines()

    # Count existing table rows C<n> and numeric bullets in ## 核心结论
    existing_c_nums = [int(m.group(1)) for m in re.finditer(r"^\|\s*C(\d+)\s*\|", body, re.MULTILINE)]
    next_c = max(existing_c_nums, default=0) + 1

    # Detect existing table column count in ## 关键结论证据表
    table_cols = 8
    for ln in lines:
        if _TABLE_SEP_RE.match(ln.strip()):
            table_cols = max(4, ln.count("|") - 1)
            break

    tbl_source_cell = f"`[[{active_source_note.stem}]]`" if active_source_note is not None else _escape_md_cell(source_ref_note, 40)

    added_conclusion_lines: list[str] = []
    added_table_rows: list[str] = []
    for u in akus:
        conc = str(u.get("core_conclusion") or "").strip()
        inc = str(u.get("incremental_content") or "").strip()
        scope = str(u.get("scope_and_conditions") or "待核实").strip()
        ev_pos = _collect_evidence_lines(u)
        lims = "；".join(u.get("limitations_or_uncertainties") or []) or "来自外部增量，待本机核验"
        point_text = f"- **[新增增量 · {u.get('topic_anchor') or f'C{next_c}'}]**（{ev_pos}）：{inc or conc}"
        added_conclusion_lines.append(point_text)

        row_cells = [
            f"C{next_c}",
            _escape_md_cell(inc or conc, 90),
            "E4",
            "unverified",
            tbl_source_cell,
            _escape_md_cell(scope, 40),
            "未核验",
            _escape_md_cell(lims, 60),
        ]
        while len(row_cells) < table_cols:
            row_cells.append("待补充")
        added_table_rows.append("| " + " | ".join(row_cells[:table_cols]) + " |")
        next_c += 1

    def _insert_at_section_end(src_lines: list[str], heading: str, insertions: list[str]) -> tuple[list[str], bool]:
        idx_start = None
        for i, ln in enumerate(src_lines):
            if ln.strip() == heading:
                idx_start = i
                break
        if idx_start is None:
            return src_lines, False
        idx_end = len(src_lines)
        for j in range(idx_start + 1, len(src_lines)):
            if re.match(r"^##\s+\S", src_lines[j].strip()):
                idx_end = j
                break
        # Back up past trailing blank lines inside section so insertion sits cleanly before blank separator
        ins_pos = idx_end
        while ins_pos > idx_start + 1 and not src_lines[ins_pos - 1].strip():
            ins_pos -= 1
        new_lines = src_lines[:ins_pos] + insertions + src_lines[ins_pos:]
        return new_lines, True

    cur_lines = list(lines)
    cur_lines, ok_conc = _insert_at_section_end(cur_lines, "## 核心结论", added_conclusion_lines)
    cur_lines, ok_tbl = _insert_at_section_end(cur_lines, "## 关键结论证据表", added_table_rows)
    if active_source_note is not None:
        ref_line = f"- [依据] [[{active_source_note.stem}|{active_source_note.title}]] — 本轮增量更新来源依据"
    else:
        ref_line = f"- [参考] 关联来源：{source_ref_note}"
    # Avoid duplicating identical dependency line if already present
    existing_dep_lines = {ln.strip() for ln in cur_lines}
    dep_insertions = [] if ref_line.strip() in existing_dep_lines else [ref_line]
    cur_lines, ok_dep = _insert_at_section_end(cur_lines, "## 依据与引用", dep_insertions)

    if not ok_conc:
        cur_lines.extend(["", "## 核心结论（新增增量）", *added_conclusion_lines])
    if not ok_tbl:
        cur_lines.extend(["", "## 新增增量证据表", "| 结论编号 | 具体结论 | 证据层级 | 状态 | 依据来源 | 适用范围 | 验证日期 | 局限说明 |", "|---|---|---|---|---|---|---|---|", *added_table_rows])
    if not ok_dep:
        cur_lines.extend(["", "## 依据与引用", ref_line])

    new_body = "\n".join(cur_lines).rstrip() + "\n"
    new_content = fm_block + new_body
    diff_lines = list(
        difflib.unified_diff(
            orig_text.splitlines(),
            new_content.splitlines(),
            fromfile=f"a/{target_note.rel_path}",
            tofile=f"b/{target_note.rel_path}",
            lineterm="",
        )
    )
    return {
        "new_content": new_content,
        "base_hash": base_hash,
        "unified_diff": "\n".join(diff_lines),
        "change_summary": {
            "added_items": added_conclusion_lines + added_table_rows + [ref_line],
            "modified_fields": ["updated", "tags"],
            "suggested_deletions": [],
        },
    }


def _preflight_validate_draft(
    pkb_root: Path,
    *,
    markdown_text: str,
    note_type: str,
    entry_id: str,
    short_title: str,
    subdir: str,
    notes_by_id: dict[str, ParsedNote],
) -> list[str]:
    """Deterministically validate rendered draft YAML, path safety, raw_path, and wikilinks before write API calls."""
    errors: list[str] = []
    if subdir.strip():
        sub_clean = subdir.strip().replace("\\", "/").strip("/")
        _, p_err = resolve_safe_relpath(pkb_root / "vault", f"02-主题知识/{sub_clean}/TEST.md")
        if p_err:
            errors.append(f"unsafe_subdir:{p_err}")

    m = FRONTMATTER_RE.match(markdown_text)
    if not m:
        return errors + ["draft_missing_yaml_frontmatter"]
    try:
        meta = yaml.safe_load(m.group(1))
    except yaml.YAMLError as exc:
        return errors + [f"draft_yaml_syntax_error:{exc}"]
    if not isinstance(meta, dict):
        return errors + ["draft_yaml_not_dict"]

    for k, v in meta.items():
        if isinstance(v, dict):
            errors.append(f"draft_yaml_nested_dict:{k}")
        elif isinstance(v, list) and any(isinstance(it, (dict, list)) for it in v):
            errors.append(f"draft_yaml_nested_list:{k}")

    body = markdown_text[m.end() :]
    clean_short = re.sub(r'[\\/:*?"<>|]+', "_", short_title.strip())
    clean_short = re.sub(r"\s+", "_", clean_short).strip("_") or "note"
    folder_map = {"source": "01-资料档案", "knowledge": "02-主题知识", "practice": "03-实践经验"}
    top_dir = folder_map.get(note_type, "01-资料档案")
    rel_dir = f"{top_dir}/{subdir.strip().replace(chr(92), '/').strip('/')}" if subdir.strip() else top_dir
    rel_path = f"{rel_dir}/{entry_id}-{clean_short}.md"

    formal_targets, all_links = extract_dep_and_links(body)
    synthetic = ParsedNote(
        abs_path=pkb_root / "vault" / rel_path,
        rel_path=rel_path,
        stem=f"{entry_id}-{clean_short}",
        meta=meta,
        body=body,
        title=extract_title(body, f"{entry_id}-{clean_short}"),
        formal_dep_raw_targets=formal_targets,
        all_wikilinks=all_links,
    )
    issues: list[Any] = []
    validate_note_metadata(synthetic, pkb_root / "raw", issues)
    for iss in issues:
        if iss.level == "ERROR":
            errors.append(f"metadata_{iss.code}:{iss.message}")

    # Verify all [[wikilinks]] in body resolve cleanly to existing active notes (prevent broken pre-commit links)
    by_rel = {n.rel_path: n for n in notes_by_id.values()}
    by_stem = {n.stem: n for n in notes_by_id.values()}
    for raw_tgt in all_links:
        cand_rel = raw_tgt if raw_tgt.endswith(".md") else f"{raw_tgt}.md"
        if cand_rel in by_rel:
            continue
        stem = Path(raw_tgt).stem if raw_tgt.endswith(".md") else Path(raw_tgt).name
        if stem in by_stem or raw_tgt in notes_by_id:
            continue
        errors.append(f"broken_wikilink:[[{raw_tgt}]]")

    return errors


def _resolve_prerequisite_source(
    *,
    pkb_root: Path,
    reg: dict[str, Any],
    notes_by_id: dict[str, ParsedNote],
    src_task_key: str,
    existing_source_id: str,
    src_path_str: str,
    src_sha: str,
    relocated_source_path: Path | None,
    is_http: bool,
    hard_dups: list[dict[str, Any]],
) -> dict[str, Any]:
    """Resolve current lifecycle state of the prerequisite SRC for a task (not_created | reserved | active | voided | missing_or_invalid | identity_mismatch)."""
    entries = reg.get("entries") or []
    cand_norm_urls = {normalize_url(src_path_str)} if is_http and src_path_str else set()
    cand_paths = {_normalize_path_str(src_path_str)} if src_path_str else set()
    if relocated_source_path is not None:
        cand_paths.add(_normalize_path_str(str(relocated_source_path.resolve())))

    def _check_active_entry(entry: dict[str, Any]) -> dict[str, Any]:
        eid = str(entry.get("id") or "").strip().upper()
        note = notes_by_id.get(eid)
        if note is None:
            return {"state": "missing_or_invalid", "source_id": eid, "note": None, "reason": f"账本 active 来源 {eid} 在 Vault 中缺失"}
        e_src = str(entry.get("source_normalized") or "").strip()
        if e_src:
            e_is_http = bool(re.match(r"^https?://", e_src, re.I))
            if is_http and e_is_http:
                if normalize_url(e_src) not in cand_norm_urls:
                    return {"state": "identity_mismatch", "source_id": eid, "note": note, "reason": f"来源 {eid} 的 URL 与当前任务不一致"}
            elif (not is_http) and (not e_is_http):
                if _normalize_path_str(e_src) not in cand_paths and (relocated_source_path is None):
                    return {"state": "identity_mismatch", "source_id": eid, "note": note, "reason": f"来源 {eid} 的路径与当前任务不一致"}
        return {"state": "active", "source_id": eid, "note": note, "reason": "matched_task_key_active"}

    # 1. Explicit existing_source_id from user/caller — strictly validate SRC type AND identity proof
    if existing_source_id.strip():
        bind = _verify_existing_source_binding(
            pkb_root,
            existing_source_id=existing_source_id,
            reg=reg,
            notes_by_id=notes_by_id,
            src_path_str=src_path_str,
            src_sha=src_sha,
            src_task_key=src_task_key,
            is_http=is_http,
            relocated_source_path=relocated_source_path,
        )
        return {
            "state": bind["state"],
            "source_id": bind["source_id"],
            "note": bind["note"] if bind["ok"] else None,
            "reason": bind["reason"],
            "proof": bind["proof"],
        }

    # 2. Match by exact task_key in id-registry.json (allows idempotent resumption across reserved -> active, or blocks voided)
    task_matches = [e for e in entries if e.get("type") == "source" and str(e.get("task_key") or "") == src_task_key]
    if task_matches:
        active_m = [e for e in task_matches if e.get("status") == "active"]
        reserved_m = [e for e in task_matches if e.get("status") == "reserved"]
        voided_m = [e for e in task_matches if e.get("status") == "voided"]
        if active_m:
            return _check_active_entry(active_m[-1])
        if reserved_m:
            rid = str(reserved_m[-1].get("id") or "")
            return {"state": "reserved", "source_id": rid, "note": None, "reason": f"来源 {rid} 处于 reserved 预览状态，尚未正式提交"}
        if voided_m:
            vid = str(voided_m[-1].get("id") or "")
            return {"state": "voided", "source_id": vid, "note": None, "reason": f"来源 {vid} 已作废，禁止继续关联入库"}

    # 3. Active hard-duplicate SRC matched by normalized URL
    for hd in hard_dups:
        mid = str(hd.get("matched_id") or "").strip().upper()
        if mid.startswith("SRC-") and hd.get("status") == "active" and mid in notes_by_id:
            return {"state": "active", "source_id": mid, "note": notes_by_id[mid], "reason": "matched_active_hard_duplicate_src"}

    return {"state": "not_created", "source_id": None, "note": None, "reason": "prerequisite_source_not_created"}


def _build_ingest_plan_actions(
    pkb_root: Path,
    *,
    m2_result: dict[str, Any],
    admission: dict[str, Any],
    source_origin: str,
    subdir: str,
    task_key: str,
    practice_env: str,
    tested_at: str,
    practice_result: str,
    existing_source_id: str = "",
    relocated_source_path: Path | None = None,
) -> dict[str, Any]:
    """Classify eligible AKUs into concrete read-only M3 actions and dependencies."""
    notes_by_id: dict[str, ParsedNote] = admission["notes_by_id"]
    target_checks: dict[str, dict[str, Any]] = admission["target_note_checks"]
    m1_ref = m2_result.get("m1_source_ref") or {}
    src_path_str = str(m1_ref.get("source_path") or "").strip()
    eff_source_str = str(relocated_source_path.resolve()) if relocated_source_path is not None else src_path_str
    src_sha = str(m1_ref.get("source_sha256") or "").strip().lower()
    src_name = Path(src_path_str).stem if src_path_str else "未命名来源"
    src_title = _sanitize_short_title_text(src_name, 34)
    is_http = bool(re.match(r"^https?://", src_path_str, re.I))
    source_display = eff_source_str if is_http else (Path(eff_source_str).name or src_title)

    va = m2_result.get("value_assessment") or {}
    tags_obj = va.get("content_types_and_tags") or {}
    prim_tags = list(tags_obj.get("primary_tags") or [])
    sec_tags = list(tags_obj.get("secondary_tags") or [])
    all_tags = _clean_tags(prim_tags + sec_tags)
    retention = str(va.get("retention_recommendation") or "L2")
    if retention not in {"L1", "L2", "L3"}:
        retention = "L2"

    akus = list(m2_result.get("atomic_units") or [])
    caution_flags = [str(x) for x in (m2_result.get("caution_flags") or [])]

    # Strict external-origin guard against EXP spoofing
    effective_origin = (
        "user_self_practice"
        if source_origin == "user_self_practice" and "external_source_cannot_be_exp" not in caution_flags
        else "external"
    )
    origin_notes: list[str] = []
    if source_origin == "user_self_practice" and effective_origin != "user_self_practice":
        origin_notes.append("M2 caution_flags 标记外部来源限制，已禁止生成 EXP")

    # Read-only hard duplicate check against id-registry
    _, reg = _load_registry(pkb_root)
    verified = admission.get("source_verification") or {}
    if verified.get("receipt_id"):
        existing_source_id = verified["receipt_id"]
    original = Path(verified.get("verified_original_path") or eff_source_str) if (
        not is_http and verified.get("verified_sha256") and eff_source_str and
        verified.get("verified_role") not in ("transcript", "derived") and Path(eff_source_str).is_file()) else None
    dup_info = check_duplicates(
        pkb_root,
        reg=reg,
        short_title=src_title,
        summary=_sanitize_summary_text(va.get("incremental_relation_summary") or src_title),
        source_url=src_path_str if is_http else None,
        raw_file_for_hash=original,
        raw_hash_role="original" if original else "",
    )
    hard_dups = dup_info.get("hard_duplicates") or []

    dup_akus = [u for u in akus if u.get("relation_to_existing") == "duplicate"]
    inc_akus = [u for u in akus if u.get("relation_to_existing") in {"incremental", "scope_shift"}]
    nomatch_akus = [u for u in akus if u.get("relation_to_existing") == "no_match_found"]
    noise_akus = [u for u in akus if u.get("recommended_handling") == "drop_or_ignore_noise"]
    exp_akus = [u for u in akus if u.get("recommended_handling") == "propose_exp_self_practice"]

    base_task_key = task_key.strip() or f"m3-{src_sha[:12] or 'notask'}"
    src_task_key = f"{base_task_key}:create_source:1"
    prereq_src = _resolve_prerequisite_source(
        pkb_root=pkb_root,
        reg=reg,
        notes_by_id=notes_by_id,
        src_task_key=src_task_key,
        existing_source_id=existing_source_id,
        src_path_str=src_path_str,
        src_sha=src_sha,
        relocated_source_path=relocated_source_path,
        is_http=is_http,
        hard_dups=hard_dups,
    )
    actions: list[dict[str, Any]] = []
    requires_astra_review = False
    astra_reasons: list[str] = []
    duplicate_items_summary = [
        f"{u.get('unit_id')} ({u.get('topic_anchor')}): 与 {', '.join(u.get('target_ids') or ['已有笔记'])} 重复"
        for u in dup_akus
    ]
    new_increments_summary = [
        f"{u.get('unit_id')} ({u.get('topic_anchor')}): {u.get('incremental_content') or u.get('core_conclusion')}"
        for u in (inc_akus + nomatch_akus)
        if u.get("recommended_handling") != "drop_or_ignore_noise"
    ]

    # Case A: Noise / skip recommended (no meaningful non-noise content)
    if akus and len(noise_akus) == len(akus):
        actions.append(
            {
                "action_id": "ACT-01",
                "action_type": "skip_recommended",
                "target_id": None,
                "unit_ids": [u["unit_id"] for u in akus],
                "title": src_title,
                "reason": "所有知识单元均标记为低价值或噪声，建议跳过且不删除原件。",
                "risks": [],
                "commit_order": 0,
                "depends_on_actions": [],
                "requires_confirmation": False,
                "requires_astra_review": False,
                "task_key": f"{base_task_key}:skip_recommended:1",
            }
        )
        return {
            "actions": actions,
            "effective_origin": effective_origin,
            "retention_recommendation": retention,
            "requires_astra_review": False,
            "astra_reasons": [],
            "duplicate_items": duplicate_items_summary,
            "new_increments": new_increments_summary,
            "origin_notes": origin_notes,
            "hard_duplicates": hard_dups,
            "prerequisite_source": {k: v for k, v in prereq_src.items() if k != "note"},
            "active_source_note": prereq_src.get("note"),
            "base_task_key": base_task_key,
        }

        # Case B: Pure duplicate or hard duplicate ONLY when not resuming an existing active task SRC
    if prereq_src["state"] not in {"active", "reserved"} and (
        (hard_dups and not inc_akus and not nomatch_akus) or (akus and len(dup_akus) == len(akus))
    ):
        matched_ids = sorted(
            {tid for u in dup_akus for tid in (u.get("target_ids") or [])}
            | {str(d.get("matched_id") or "") for d in hard_dups if d.get("matched_id")}
        )
        actions.append(
            {
                "action_id": "ACT-01",
                "action_type": "reference_only",
                "target_id": matched_ids[0] if matched_ids else None,
                "matched_ids": matched_ids,
                "unit_ids": [u["unit_id"] for u in akus],
                "title": src_title,
                "reason": f"资料核心结论与已有笔记（{', '.join(matched_ids) or '历史条目'}）实质重复，仅作参考登记，不强制新建 KNW。",
                "risks": [],
                "commit_order": 0,
                "depends_on_actions": [],
                "requires_confirmation": False,
                "requires_astra_review": False,
                "task_key": f"{base_task_key}:reference_only:1",
            }
        )
        return {
            "actions": actions,
            "effective_origin": effective_origin,
            "retention_recommendation": retention,
            "requires_astra_review": False,
            "astra_reasons": [],
            "duplicate_items": duplicate_items_summary,
            "new_increments": [],
            "origin_notes": origin_notes,
            "hard_duplicates": hard_dups,
            "prerequisite_source": {k: v for k, v in prereq_src.items() if k != "note"},
            "active_source_note": prereq_src.get("note"),
            "base_task_key": base_task_key,
        }

    # Case C: Actionable increments / unretrieved new material / self-practice
    # Step 1: create_source ONLY when prerequisite source is not already active (and not hard-dup)
    src_action_id = None
    if prereq_src["state"] in {"not_created", "reserved"}:
        src_action_id = f"ACT-{len(actions) + 1:02d}"
        src_kept = "link_only" if is_http else "external"
        src_summary = _sanitize_summary_text(f"{src_title}：{va.get('incremental_relation_summary') or akus[0].get('topic_anchor')}")
        actions.append(
            {
                "action_id": src_action_id,
                "action_type": "create_source",
                "note_type": "source",
                "target_id": prereq_src["source_id"],
                "unit_ids": [u["unit_id"] for u in akus],
                "title": src_title,
                "summary": src_summary,
                "tags": all_tags,
                "retention": retention,
                "source_kept": src_kept,
                "source": eff_source_str or source_display,
                "evidence": "E4",
                "stage": "processed",
                "status": "unverified",
                "subdir": "",
                "reason": "为新授权外部资料建立可追溯来源档案（SRC）。",
                "risks": ["外部来源未独立核验（evidence=E4, status=unverified）；本阶段不虚构 raw_path"],
                "commit_order": 1,
                "depends_on_actions": [],
                "requires_confirmation": True,
                "requires_astra_review": False,
                "task_key": src_task_key,
            }
        )

    # Step 2a: create_practice (ONLY if user_self_practice + explicit env + no external block)
    for u in exp_akus:
        if effective_origin != "user_self_practice":
            actions.append(
                {
                    "action_id": f"ACT-{len(actions) + 1:02d}",
                    "action_type": "defer_review",
                    "target_id": None,
                    "unit_ids": [u["unit_id"]],
                    "title": str(u.get("topic_anchor") or src_title),
                    "reason": "外部来源或作者实测严禁自动归类为用户本机 EXP，已转为人工待复核（defer_review）。",
                    "risks": ["external_source_cannot_be_exp"],
                    "commit_order": 0,
                    "depends_on_actions": [],
                    "requires_confirmation": False,
                    "requires_astra_review": True,
                    "task_key": f"{base_task_key}:defer_review:{len(actions) + 1}",
                }
            )
            requires_astra_review = True
            astra_reasons.append(f"{u['unit_id']} 触发外部来源禁建 EXP 保护")
        elif not practice_env.strip():
            actions.append(
                {
                    "action_id": f"ACT-{len(actions) + 1:02d}",
                    "action_type": "defer_review",
                    "target_id": None,
                    "unit_ids": [u["unit_id"]],
                    "title": str(u.get("topic_anchor") or src_title),
                    "reason": "本机实践 EXP 缺少明确实测环境（env），禁止猜测补全，已暂缓等待用户补充。",
                    "risks": ["missing_practice_env"],
                    "commit_order": 0,
                    "depends_on_actions": [],
                    "requires_confirmation": False,
                    "requires_astra_review": False,
                    "task_key": f"{base_task_key}:defer_review:{len(actions) + 1}",
                }
            )
        else:
            exp_title = _sanitize_short_title_text(u.get("topic_anchor") or src_title, 34)
            actions.append(
                {
                    "action_id": f"ACT-{len(actions) + 1:02d}",
                    "action_type": "create_practice",
                    "note_type": "practice",
                    "target_id": None,
                    "unit_ids": [u["unit_id"]],
                    "title": exp_title,
                    "summary": _sanitize_summary_text(u.get("core_conclusion") or exp_title),
                    "tags": all_tags,
                    "env": practice_env.strip(),
                    "tested_at": tested_at.strip() or dt.date.today().isoformat(),
                    "result": practice_result if practice_result in {"pass", "partial", "fail", "blocked"} else "pass",
                    "evidence": "E1",
                    "status": "active",
                    "subdir": "",
                    "reason": f"具备明确 user_self_practice 依据与环境（{practice_env.strip()}），建议生成本机实测 EXP 预览。",
                    "risks": ["写入前请人工核对实验原始输出与环境参数"],
                    "commit_order": 2 if src_action_id else 1,
                    "depends_on_actions": [src_action_id] if src_action_id else [],
                    "requires_confirmation": True,
                    "requires_astra_review": False,
                    "task_key": f"{base_task_key}:create_practice:{len(actions) + 1}",
                }
            )

    # Step 2b: update_knowledge grouped by explicit KNW-* target ID
    knw_update_groups: dict[str, list[dict[str, Any]]] = {}
    for u in inc_akus:
        if u.get("recommended_handling") == "propose_exp_self_practice":
            continue
        tids = [str(t).strip().upper() for t in (u.get("target_ids") or []) if _KNW_ID_RE.match(str(t).strip().upper())]
        if u.get("recommended_handling") == "propose_knw_increment" and not tids:
            actions.append(
                {
                    "action_id": f"ACT-{len(actions) + 1:02d}",
                    "action_type": "defer_review",
                    "target_id": None,
                    "unit_ids": [u["unit_id"]],
                    "title": str(u.get("topic_anchor") or src_title),
                    "reason": "M2 建议增量更新但缺少明确 KNW 目标编号（如仅有 EXP/SRC 或无目标 ID），禁止猜测修改哪篇笔记。",
                    "risks": ["missing_explicit_knw_target_id"],
                    "commit_order": 0,
                    "depends_on_actions": [],
                    "requires_confirmation": False,
                    "requires_astra_review": False,
                    "task_key": f"{base_task_key}:defer_review:{len(actions) + 1}",
                }
            )
            continue
        if tids:
            knw_update_groups.setdefault(tids[0], []).append(u)

    for knw_id, grp_units in knw_update_groups.items():
        chk = target_checks.get(knw_id, {})
        note_obj = notes_by_id.get(knw_id)
        if note_obj is None or not chk.get("exists"):
            actions.append(
                {
                    "action_id": f"ACT-{len(actions) + 1:02d}",
                    "action_type": "defer_review",
                    "target_id": knw_id,
                    "unit_ids": [u["unit_id"] for u in grp_units],
                    "title": f"更新 {knw_id}",
                    "reason": f"目标主题知识 {knw_id} 在当前正式库不存在，已暂缓等待人工核查。",
                    "risks": ["target_note_not_found"],
                    "commit_order": 0,
                    "depends_on_actions": [],
                    "requires_confirmation": False,
                    "requires_astra_review": True,
                    "task_key": f"{base_task_key}:defer_review:{len(actions) + 1}",
                }
            )
            requires_astra_review = True
            astra_reasons.append(f"目标笔记 {knw_id} 不存在")
            continue

        if chk.get("is_high_risk_target"):
            reasons_txt = "、".join(chk.get("reasons") or ["high_risk_target"])
            actions.append(
                {
                    "action_id": f"ACT-{len(actions) + 1:02d}",
                    "action_type": "defer_review",
                    "target_id": knw_id,
                    "unit_ids": [u["unit_id"] for u in grp_units],
                    "title": note_obj.title,
                    "reason": f"目标笔记 {knw_id} 处于高风险状态（{reasons_txt}），按规则提交 Astra 复核后再决定是否更新。",
                    "risks": list(chk.get("reasons") or []),
                    "commit_order": 0,
                    "depends_on_actions": [],
                    "requires_confirmation": False,
                    "requires_astra_review": True,
                    "task_key": f"{base_task_key}:defer_review:{len(actions) + 1}",
                }
            )
            requires_astra_review = True
            astra_reasons.append(f"更新目标 {knw_id} 触发高风险复核 ({reasons_txt})")
            continue

        actions.append(
            {
                "action_id": f"ACT-{len(actions) + 1:02d}",
                "action_type": "update_knowledge",
                "note_type": "knowledge",
                "target_id": knw_id,
                "target_rel_path": note_obj.rel_path,
                "unit_ids": [u["unit_id"] for u in grp_units],
                "title": note_obj.title,
                "tags": all_tags,
                "reason": f"对已有主题知识 {knw_id}（{note_obj.title}）追加 {len(grp_units)} 条增量结论与证据行（局部增量，保留原正文与未知字段）。",
                "risks": ["请审阅 unified diff 确认增量措辞与适用范围"],
                "commit_order": 2 if src_action_id else 1,
                "depends_on_actions": [src_action_id] if src_action_id else [],
                "depends_on_source_id": prereq_src["source_id"],
                "requires_confirmation": True,
                "requires_astra_review": False,
                "task_key": f"{base_task_key}:update_knowledge:{knw_id}",
            }
        )

    # Step 2c: create_knowledge for non-duplicate no_match_found units proposing knowledge build
    knw_new_units = [
        u
        for u in nomatch_akus
        if u.get("recommended_handling") in {"propose_knw_increment"}
        or (
            u.get("recommended_handling") == "archive_as_src"
            and retention in {"L2", "L3"}
            and "background_low_reuse" not in prim_tags
            and not knw_update_groups
        )
    ]
    if knw_new_units:
        knw_title = _sanitize_short_title_text(knw_new_units[0].get("topic_anchor") or src_title, 34)
        actions.append(
            {
                "action_id": f"ACT-{len(actions) + 1:02d}",
                "action_type": "create_knowledge",
                "note_type": "knowledge",
                "target_id": None,
                "unit_ids": [u["unit_id"] for u in knw_new_units],
                "title": knw_title,
                "summary": _sanitize_summary_text(knw_new_units[0].get("core_conclusion") or va.get("incremental_relation_summary") or knw_title),
                "tags": all_tags,
                "evidence": "E4",
                "stage": "processed",
                "status": "unverified",
                "scope": str(knw_new_units[0].get("scope_and_conditions") or "待核实").strip(),
                "limitations": "来源未在本次 M4 检索中命中已有笔记（no_match_found），不代表已证实全新知识。",
                "subdir": subdir.strip(),
                "reason": "新建独立主题知识候选（KNW），待关联 SRC 正式提交后再建立正式 [依据] 双向链接。",
                "risks": ["no_match_found 仅表示未召回匹配；多条目需分步提交，尚不支持跨条目原子事务"],
                "commit_order": 2 if src_action_id else 1,
                "depends_on_actions": [src_action_id] if src_action_id else [],
                "depends_on_source_id": prereq_src["source_id"],
                "requires_confirmation": True,
                "requires_astra_review": False,
                "task_key": f"{base_task_key}:create_knowledge:{len(actions) + 1}",
            }
        )

    return {
        "actions": actions,
        "effective_origin": effective_origin,
        "retention_recommendation": retention,
        "requires_astra_review": requires_astra_review,
        "astra_reasons": astra_reasons,
        "duplicate_items": duplicate_items_summary,
        "new_increments": new_increments_summary,
        "origin_notes": origin_notes,
        "hard_duplicates": hard_dups,
        "prerequisite_source": {k: v for k, v in prereq_src.items() if k != "note"},
        "active_source_note": prereq_src.get("note"),
        "base_task_key": base_task_key,
    }


def format_human_review_summary(res: dict[str, Any]) -> str:
    """Render concise Chinese user-facing review summary answering the 6 core user questions."""
    src_ref = res.get("source_identity") or {}
    plan = res.get("ingest_plan") or {}
    adm = res.get("admission_check") or {}
    actions = plan.get("actions") or []
    previews = res.get("previews") or []

    src_name = Path(str(src_ref.get("source_path") or "未知来源")).name
    lines = [
        f"### 入库审阅摘要｜{src_name}",
        f"- **来源身份**：`{src_ref.get('source_path') or '未知'}`（SHA-256 前缀 `{(src_ref.get('source_sha256') or '')[:12]}`，留存建议 `{plan.get('retention_recommendation') or 'L1'}`）",
        f"- **这份资料有什么用**：{plan.get('value_summary') or '已由 M2-DIGEST 完成价值评估与分段提炼'}",
        f"- **哪些知识我已有了**：{('；'.join(plan.get('duplicate_items') or [])) or '无显式重复单元'}",
        f"- **哪些内容值得新增**：{('；'.join(plan.get('new_increments') or [])) or '无新增增量'}",
    ]

    if not adm.get("passed"):
        lines.append(f"- **是否存在争议/阻断**：是（准入拦截：{', '.join(adm.get('blocking_reasons') or ['未知原因'])}）")
        lines.append("- **建议放在哪里 / 需要我批准什么**：本轮仅生成只读阻断说明，未发号、未生成预览。请先处理上述阻断/Astra 复核事项后再重跑。")
        return "\n".join(lines)

    places = []
    for a in actions:
        at = a.get("action_type")
        if at == "create_source":
            places.append(f"新建来源档案 SRC（`01-资料档案/`）：{a.get('title')}")
        elif at == "create_knowledge":
            sub = f"/{a.get('subdir')}" if a.get("subdir") else ""
            places.append(f"新建主题知识 KNW（`02-主题知识{sub}/`）：{a.get('title')}")
        elif at == "update_knowledge":
            places.append(f"局部更新 {a.get('target_id')}（`{a.get('target_rel_path')}`）")
        elif at == "create_practice":
            places.append(f"新建实践经验 EXP（`03-实践经验/`）：{a.get('title')}")
        elif at == "reference_only":
            places.append(f"仅登记参考已有条目（{', '.join(a.get('matched_ids') or [])}），不新建笔记")
        elif at == "defer_review":
            places.append(f"暂缓复核（{a.get('target_id') or a.get('title')}）：{a.get('reason')}")
        elif at == "skip_recommended":
            places.append("建议跳过（不删原件）")

    lines.append(f"- **建议放在哪里**：{('；'.join(places)) or '无写入动作'}")
    dispute_note = "是，需交 Astra 复核：" + "；".join(plan.get("astra_reasons") or []) if plan.get("requires_astra_review") else "否，准入核验通过且无未决冲突/替代"
    lines.append(f"- **是否存在争议**：{dispute_note}")

    if res.get("mode") == "plan":
        lines.append(
            f"- **需要我批准什么**：当前为第 1 层只读计划（未发号/未改账本）。"
            f"预计新建 {plan.get('estimated_new_files', 0)} 个、更新 {plan.get('estimated_update_files', 0)} 个文件；"
            "若同意，请运行 `--mode preview` 生成 `work/preview/` 可提交预览。"
        )
    else:
        pending_acts = plan.get("pending_actions") or []
        step_hints = [
            f"步骤 {p.get('commit_order')} `{p.get('id')}` ({p.get('operation')}) → `confirm-preview` + `apply-update`"
            for p in previews
        ]
        if pending_acts:
            pend_names = "；".join(f"`{pa.get('action_type')}`({pa.get('title')}) 等待 `{pa.get('prerequisite_source_id')}`" for pa in pending_acts)
            lines.append(
                f"- **需要我批准什么**：第 2 阶段来源预览已生成（尚未写入正式库！）。请先提交：{'; '.join(step_hints) or '无'}；"
                f"待前提 SRC 提交后，用同一 `task_key` 续接以下 pending 项：{pend_names}。"
            )
        else:
            lines.append(
                f"- **需要我批准什么**：第 2 层可提交预览已生成（尚未写入正式库！）。"
                + ("请按依赖顺序人工逐步确认并提交：" + "；".join(step_hints) if step_hints else "本任务无待提交预览文件。")
            )
    return "\n".join(lines)


def run_m3_ingest(
    pkb_root: Path,
    *,
    m2_result: dict[str, Any] | None = None,
    m2_json_path: Path | None = None,
    m1_result: dict[str, Any] | None = None,
    m1_json_path: Path | None = None,
    mode: str = "plan",
    source_origin: str = "external",
    subdir: str = "",
    task_key: str = "",
    practice_env: str = "",
    tested_at: str = "",
    practice_result: str = "pass",
    audit_root: Path | None = None,
    verify_disk_hash: bool = True,
    relocated_source_path: Path | None = None,
    existing_source_id: str = "",
) -> dict[str, Any]:
    """Run M3-INGEST Layer 1 read-only plan or Layer 2 unconfirmed preview generation."""
    if mode not in {"plan", "preview"}:
        raise ValueError(f"M3-INGEST mode 须为 plan 或 preview，当前为: {mode!r}")

    pkb_root = pkb_root.resolve()
    eff_audit_root = (audit_root or pkb_root).resolve()

    if m2_result is None and m2_json_path is not None:
        raw_m2 = json.loads(Path(m2_json_path).read_text(encoding="utf-8"))
        m2_result = raw_m2.get("m2_result") if isinstance(raw_m2, dict) and "m2_result" in raw_m2 else raw_m2
    if m1_result is None and m1_json_path is not None:
        raw_m1 = json.loads(Path(m1_json_path).read_text(encoding="utf-8"))
        m1_result = raw_m1.get("result") if isinstance(raw_m1, dict) and "result" in raw_m1 else raw_m1
    if m2_result is None:
        raise ValueError("必须提供 m2_result 或 m2_json_path")

    m1_ref = (m2_result.get("m1_source_ref") if isinstance(m2_result, dict) else None) or {}
    src_label = Path(str(m1_ref.get("source_path") or "unknown")).name
    m2_run_id = str((m2_result.get("run_id") if isinstance(m2_result, dict) else "") or "")
    inner_payload: dict[str, Any] = {}

    def _exec(ctx: Any) -> dict[str, Any]:
        nonlocal inner_payload
        # Enforce verify_disk_hash=True during preview unless caller explicitly verifies via relocated_source_path
        eff_verify_disk = True if mode == "preview" else verify_disk_hash
        admission = verify_m3_admission(
            pkb_root,
            m2_result=m2_result,
            m1_result=m1_result,
            verify_disk_hash=eff_verify_disk,
            relocated_source_path=relocated_source_path,
            existing_source_id=existing_source_id,
            task_key=task_key,
        )
        src_ver = admission.get("source_verification") or {}
        source_identity = {
            "source_path": m1_ref.get("source_path"),
            "source_sha256": m1_ref.get("source_sha256"),
            "source_type": m1_ref.get("source_type"),
            "m1_read_mode": m1_ref.get("read_mode"),
            "m1_admission_tier": m1_ref.get("admission_tier"),
            "m2_run_id": m2_run_id,
            "source_verification": src_ver,
        }
        if src_ver.get("relocated"):
            source_identity["relocated_source_path"] = src_ver.get("relocated_source_path")
            source_identity["relocation_verified"] = True
        va = (m2_result.get("value_assessment") if isinstance(m2_result, dict) else None) or {}
        tags_obj = va.get("content_types_and_tags") or {}

        # Blocked path: strictly read-only issue explanation, 0 IDs, 0 previews
        if not admission["passed"]:
            esc_id = None
            reasons = admission["blocking_reasons"]
            is_high_risk_block = any(
                any(k in r for k in ("conflict_candidate", "supersede_candidate", "unresolved_escalation", "forged", "high_risk", "unit_high_risk"))
                for r in reasons
            )
            if is_high_risk_block:
                esc_res = create_escalation_request(
                    eff_audit_root,
                    task_goal="M3-INGEST 准入阻断与高风险核查",
                    current_progress=f"M3 独立准入核验拦截（mode={mode}），未发号、未生成预览",
                    involved_ids=sorted(admission["target_note_checks"].keys()),
                    completed_actions=["M3 独立准入重算", "Vault 与目标状态校验"],
                    escalation_reasons=reasons,
                    evidence_refs=[str(m1_ref.get("source_path") or "")],
                    qwen_suggestions=["请核查冲突/替代候选或异常准入字段后再决定是否重新消化"],
                    decisions_required=["裁决高风险项或人工决定暂缓/退回"],
                    requires_user_authorization=False,
                    run_id=ctx.run_id,
                )
                esc_id = esc_res["escalation_id"]
                ctx.set_escalation(target="astra", reason="; ".join(reasons[:3]), escalation_ref=esc_id)

            reloc_hint = ""
            if any(r in {"source_file_missing", "source_file_unreadable", "source_hash_mismatch", "relocated_source_missing", "relocated_source_hash_mismatch"} for r in reasons):
                reloc_hint = " 请使用 `--relocated-source <新文件路径>` 明确指定原件新位置（禁止全盘扫描），核对 SHA-256 一致后再继续。"

            blocked_plan = {
                "value_summary": str(va.get("incremental_relation_summary") or "M2 输出未通过 M3 准入核验"),
                "tags": tags_obj,
                "duplicate_items": [],
                "new_increments": [],
                "actions": [
                    {
                        "action_id": "ACT-01",
                        "action_type": "defer_review",
                        "target_id": None,
                        "unit_ids": [u.get("unit_id") for u in (m2_result.get("atomic_units") or []) if isinstance(u, dict)],
                        "title": src_label,
                        "reason": f"M3 独立准入未通过，禁止发号与预览：{', '.join(reasons)}{reloc_hint}",
                        "risks": reasons,
                        "commit_order": 0,
                        "depends_on_actions": [],
                        "requires_confirmation": False,
                        "requires_astra_review": is_high_risk_block,
                    }
                ],
                "pending_actions": [],
                "estimated_new_files": 0,
                "estimated_update_files": 0,
                "retention_recommendation": str(va.get("retention_recommendation") or "L1"),
                "requires_astra_review": is_high_risk_block,
                "astra_reasons": reasons if is_high_risk_block else [],
                "ledger_mutated": False,
                "ids_allocated": [],
            }
            inner_payload = {
                "schema_version": SCHEMA_VERSION,
                "module": "M3-INGEST",
                "mode": mode,
                "status": "blocked",
                "auto_committed": False,
                "commit_note": "M3 准入阻断：仅返回只读问题说明，未发号、未预占、未创建预览。",
                "source_identity": source_identity,
                "admission_check": {k: v for k, v in admission.items() if k != "notes_by_id"},
                "ingest_plan": blocked_plan,
                "previews": [],
                "escalation": {
                    "escalation_required": esc_id is not None,
                    "escalation_id": esc_id,
                    "handoff_target": "Astra",
                },
                "metrics": {"model_calls": 0, "token_usage": None},
            }
            inner_payload["human_review_summary"] = format_human_review_summary(inner_payload)
            ctx.mark_blocked("m3_admission_blocked", "; ".join(reasons[:3]))
            return {"ok": False, "status": "blocked", "errors": [{"code": r, "message": r} for r in reasons], **inner_payload}

        # Admission passed -> build Layer 1 action plan (strictly read-only)
        planned = _build_ingest_plan_actions(
            pkb_root,
            m2_result=m2_result,
            admission=admission,
            source_origin=source_origin,
            subdir=subdir,
            task_key=task_key,
            practice_env=practice_env,
            tested_at=tested_at,
            practice_result=practice_result,
            existing_source_id=existing_source_id,
            relocated_source_path=relocated_source_path,
        )
        prereq_src = planned["prerequisite_source"]
        active_source_note: ParsedNote | None = planned.get("active_source_note")
        actions = planned["actions"]

        # If prerequisite SRC was voided, missing, or identity-mismatched -> block continuation immediately!
        if prereq_src["state"] in {"voided", "missing_or_invalid", "identity_mismatch"}:
            reason_code = f"prerequisite_source_{prereq_src['state']}"
            blocked_plan = {
                "value_summary": str(va.get("incremental_relation_summary") or "前提来源状态异常"),
                "tags": tags_obj,
                "duplicate_items": planned["duplicate_items"],
                "new_increments": planned["new_increments"],
                "actions": [
                    {
                        "action_id": "ACT-01",
                        "action_type": "defer_review",
                        "target_id": prereq_src.get("source_id"),
                        "unit_ids": [u.get("unit_id") for u in (m2_result.get("atomic_units") or []) if isinstance(u, dict)],
                        "title": src_label,
                        "reason": f"前提来源状态异常，暂停续接：{prereq_src['reason']}",
                        "risks": [reason_code],
                        "commit_order": 0,
                        "depends_on_actions": [],
                        "requires_confirmation": False,
                        "requires_astra_review": True,
                    }
                ],
                "pending_actions": [],
                "prerequisite_source": prereq_src,
                "estimated_new_files": 0,
                "estimated_update_files": 0,
                "retention_recommendation": planned["retention_recommendation"],
                "requires_astra_review": True,
                "astra_reasons": [prereq_src["reason"]],
                "ledger_mutated": False,
                "ids_allocated": [],
            }
            esc_res = create_escalation_request(
                eff_audit_root,
                task_goal="M3-INGEST 前提来源失效阻断",
                current_progress=f"前提来源核查失败（{reason_code}），已暂停下游 KNW 续接",
                involved_ids=[prereq_src["source_id"]] if prereq_src.get("source_id") else [],
                completed_actions=["M3 准入核查", "前提来源账本与 Vault 复核"],
                escalation_reasons=[prereq_src["reason"]],
                evidence_refs=[str(m1_ref.get("source_path") or "")],
                qwen_suggestions=["请核实来源状态（是否已作废或丢失），确认后再决定重开任务"],
                decisions_required=["核查作废/缺失来源并决定后续操作"],
                requires_user_authorization=False,
                run_id=ctx.run_id,
            )
            ctx.set_escalation(target="astra", reason=prereq_src["reason"], escalation_ref=esc_res["escalation_id"])
            inner_payload = {
                "schema_version": SCHEMA_VERSION,
                "module": "M3-INGEST",
                "mode": mode,
                "status": "blocked",
                "auto_committed": False,
                "commit_note": "前提来源作废/缺失或身份不一致，已拒绝续接生成 KNW 预览。",
                "source_identity": source_identity,
                "admission_check": {k: v for k, v in admission.items() if k != "notes_by_id"},
                "ingest_plan": blocked_plan,
                "previews": [],
                "escalation": {"escalation_required": True, "escalation_id": esc_res["escalation_id"], "handoff_target": "Astra"},
                "metrics": {"model_calls": 0, "token_usage": None},
            }
            inner_payload["human_review_summary"] = format_human_review_summary(inner_payload)
            ctx.mark_blocked(reason_code, prereq_src["reason"])
            return {"ok": False, "status": "blocked", "errors": [{"code": reason_code, "message": prereq_src["reason"]}], **inner_payload}
        est_new = sum(1 for a in actions if a["action_type"] in {"create_source", "create_knowledge", "create_practice"})
        est_upd = sum(1 for a in actions if a["action_type"] == "update_knowledge")
        req_astra = bool(planned["requires_astra_review"])

        esc_id = None
        if req_astra:
            esc_res = create_escalation_request(
                eff_audit_root,
                task_goal="M3-INGEST 计划涉及高风险对象复核",
                current_progress=f"M3 计划检测到高风险更新目标或外部 EXP 拦截（mode={mode}）",
                involved_ids=[str(a.get("target_id")) for a in actions if a.get("target_id")],
                completed_actions=["M3 独立准入通过", "M3 动作分类与目标状态核对"],
                escalation_reasons=planned["astra_reasons"],
                evidence_refs=[str(m1_ref.get("source_path") or "")],
                qwen_suggestions=[a["reason"] for a in actions if a["action_type"] == "defer_review"],
                decisions_required=["Astra 复核高风险对象后决定是否放行更新"],
                requires_user_authorization=True,
                run_id=ctx.run_id,
            )
            esc_id = esc_res["escalation_id"]
            ctx.set_escalation(target="astra", reason="; ".join(planned["astra_reasons"][:2]), escalation_ref=esc_id)

        ingest_plan = {
            "value_summary": str(va.get("incremental_relation_summary") or "已完成 M2 消化与 M4 对照"),
            "tags": tags_obj,
            "effective_origin": planned["effective_origin"],
            "origin_notes": planned["origin_notes"],
            "duplicate_items": planned["duplicate_items"],
            "new_increments": planned["new_increments"],
            "actions": actions,
            "pending_actions": [],
            "prerequisite_source": prereq_src,
            "step_phase": "phase1_plan",
            "estimated_new_files": est_new,
            "estimated_update_files": est_upd,
            "retention_recommendation": planned["retention_recommendation"],
            "requires_astra_review": req_astra,
            "astra_reasons": planned["astra_reasons"],
            "ledger_mutated": False,
            "ids_allocated": [],
        }

        if mode == "plan":
            status_val = "reference_only" if (actions and all(a["action_type"] == "reference_only" for a in actions)) else (
                "skip_recommended" if (actions and all(a["action_type"] == "skip_recommended" for a in actions)) else "plan_ready"
            )
            inner_payload = {
                "schema_version": SCHEMA_VERSION,
                "module": "M3-INGEST",
                "mode": "plan",
                "status": status_val,
                "auto_committed": False,
                "commit_note": "第 1 层只读入库计划：未发号、未修改账本、未生成任何正式笔记或预览文件。",
                "source_identity": source_identity,
                "admission_check": {k: v for k, v in admission.items() if k != "notes_by_id"},
                "ingest_plan": ingest_plan,
                "previews": [],
                "escalation": {"escalation_required": esc_id is not None, "escalation_id": esc_id, "handoff_target": "Astra"},
                "metrics": {"model_calls": 0, "token_usage": None},
            }
            inner_payload["human_review_summary"] = format_human_review_summary(inner_payload)
            return {"ok": True, "status": status_val, **inner_payload}

        # Layer 2: mode == "preview" -> strict staged execution (SRC active before downstream KNW/EXP preview)
        akus_by_id = {u["unit_id"]: u for u in (m2_result.get("atomic_units") or []) if isinstance(u, dict)}
        notes_by_id: dict[str, ParsedNote] = admission["notes_by_id"]
        _, reg_now = _load_registry(pkb_root)
        reg_by_task_key: dict[str, dict[str, Any]] = {}
        for entry in reg_now.get("entries") or []:
            if isinstance(entry, dict) and entry.get("task_key"):
                tk = str(entry["task_key"])
                if tk not in reg_by_task_key or entry.get("status") == "active":
                    reg_by_task_key[tk] = entry

        previews: list[dict[str, Any]] = []
        pending_actions: list[dict[str, Any]] = []
        ids_allocated: list[str] = []
        action_id_to_reserved: dict[str, str] = {}
        preflight_errors: list[str] = []
        src_action_ids = {a["action_id"] for a in actions if a.get("action_type") == "create_source"}
        src_committed_active = bool(prereq_src.get("state") == "active" and active_source_note is not None)

        # Process in deterministic commit_order; hold downstream actions pending until SRC is active
        ordered_actions = sorted(actions, key=lambda x: (int(x.get("commit_order", 0)), x["action_id"]))
        for act in ordered_actions:
            atype = act["action_type"]
            if atype in {"reference_only", "defer_review", "skip_recommended"}:
                continue

            if atype in {"create_knowledge", "update_knowledge", "create_practice"}:
                dep_acts = list(act.get("depends_on_actions") or [])
                if not src_committed_active and (any(d in src_action_ids for d in dep_acts) or prereq_src.get("state") in {"not_created", "reserved"}):
                    prereq_id = (
                        next((action_id_to_reserved[d] for d in dep_acts if d in action_id_to_reserved), None)
                        or prereq_src.get("source_id")
                    )
                    pending_actions.append(
                        {
                            "action_id": act["action_id"],
                            "action_type": atype,
                            "target_id": act.get("target_id"),
                            "title": act.get("title"),
                            "status": "pending_prerequisite_src",
                            "prerequisite_source_id": prereq_id,
                            "reason": f"严格分步：前提来源 {prereq_id or 'SRC'} 尚未提交为 active，暂不生成可提交预览。",
                            "resume_hint": f"请先确认并提交 {prereq_id or 'SRC'}，再以相同 task_key=`{planned['base_task_key']}` 续接本动作。",
                        }
                    )
                    continue

                if atype in {"create_knowledge", "create_practice"}:
                    existing_tk_entry = reg_by_task_key.get(str(act.get("task_key") or ""))
                    if existing_tk_entry and existing_tk_entry.get("status") == "active":
                        pending_actions.append(
                            {
                                "action_id": act["action_id"],
                                "action_type": atype,
                                "id": existing_tk_entry.get("id"),
                                "target_id": existing_tk_entry.get("id"),
                                "title": act.get("title"),
                                "status": "already_committed",
                                "prerequisite_source_id": prereq_src.get("source_id"),
                                "reason": f"任务键对应条目 {existing_tk_entry.get('id')} 已为 active 状态，幂等跳过重复发号。",
                            }
                        )
                        continue

            act_units = [akus_by_id[uid] for uid in act.get("unit_ids") or [] if uid in akus_by_id]
            today = dt.date.today().isoformat()

            if atype == "create_source":
                src_lims = list(
                    ((m2_result.get("value_assessment") or {}).get("evidence_credibility") or {}).get("credibility_summary")
                    and [m2_result["value_assessment"]["evidence_credibility"]["credibility_summary"]]
                    or []
                )
                media_ev = m1_result.get("media_evidence") if isinstance(m1_result, dict) and isinstance(m1_result.get("media_evidence"), dict) else None
                if media_ev:
                    src_lims.append(
                        f"原件媒体身份：{media_ev.get('media_type')} | 时长={media_ev.get('duration_seconds')}s | "
                        f"原件SHA-256={media_ev.get('source_sha256')} | ASR覆盖率={media_ev.get('asr_coverage_ratio')} | "
                        f"视觉帧数={media_ev.get('visual_frames_analyzed')}（中间转写与截图仅为派生证据，未执行原件搬运）"
                    )
                    if media_ev.get("uncovered_ranges"):
                        src_lims.append(f"未转写/未覆盖范围：{media_ev['uncovered_ranges']}")
                body_md = _render_source_body(
                    short_title=act["title"],
                    summary=act["summary"],
                    source_display=str(act.get("source") or src_label),
                    akus=act_units or list(akus_by_id.values()),
                    author_claims_isolated=list(m2_result.get("author_claims_isolated") or []),
                    limitations=src_lims,
                )
                probe_md = (
                    "---\n"
                    + yaml.safe_dump(
                        {
                            "id": "SRC-000000",
                            "type": "source",
                            "summary": act["summary"],
                            "evidence": act["evidence"],
                            "stage": act["stage"],
                            "status": act["status"],
                            "review_required": False,
                            "retention": act["retention"],
                            "source_kept": act["source_kept"],
                            "source": act["source"],
                            "tags": act["tags"],
                            "updated": today,
                        },
                        allow_unicode=True,
                        sort_keys=False,
                    ).strip()
                    + f"\n---\n\n{body_md}\n"
                )
                errs = _preflight_validate_draft(
                    pkb_root,
                    markdown_text=probe_md,
                    note_type="source",
                    entry_id="SRC-000000",
                    short_title=act["title"],
                    subdir="",
                    notes_by_id=notes_by_id,
                )
                if errs:
                    preflight_errors.extend(errs)
                    continue
                wres = new_entry(
                    pkb_root,
                    note_type="source",
                    short_title=act["title"],
                    summary=act["summary"],
                    tags=act["tags"],
                    task_key=act["task_key"],
                    evidence=act["evidence"],
                    stage=act["stage"],
                    status=act["status"],
                    retention=act["retention"],
                    source_kept=act["source_kept"],
                    source=act["source"],
                    raw_path="",
                    body_content=body_md,
                )
                if not wres.get("ok"):
                    preflight_errors.append(f"new_entry_source_failed:{wres.get('reason')}:{wres.get('message')}")
                    continue
                action_id_to_reserved[act["action_id"]] = wres["id"]
                if not wres.get("reused_task"):
                    ids_allocated.append(wres["id"])
                previews.append(
                    {
                        "action_id": act["action_id"],
                        "action_type": atype,
                        "operation": "create",
                        "id": wres["id"],
                        "target_rel_path": wres["target_rel_path"],
                        "preview_json": wres["preview_json"],
                        "preview_md": wres["preview_md"],
                        "reused_task": bool(wres.get("reused_task")),
                        "confirmed": False,
                        "applied": False,
                        "commit_order": act["commit_order"],
                        "depends_on_actions": act["depends_on_actions"],
                        "depends_on_ids": [],
                        "diff_preview": None,
                        "confirm_cmd_hint": f"pkb.py --root {pkb_root} confirm-preview --preview \"{wres['preview_json']}\"",
                        "apply_cmd_hint": f"pkb.py --root {pkb_root} apply-update --preview \"{wres['preview_json']}\"",
                    }
                )

            elif atype == "create_knowledge":
                if active_source_note is None:
                    preflight_errors.append("create_knowledge_missing_active_source")
                    continue
                active_src_id = str(active_source_note.meta.get("id") or prereq_src.get("source_id") or "")
                dep_ids = [active_src_id] if active_src_id else []
                dep_line = f"- [依据] [[{active_source_note.stem}|{active_source_note.title}]] — 本轮入库来源依据"
                src_label_txt = f"`[[{active_source_note.stem}]]`"
                body_md = _render_knowledge_body(
                    short_title=act["title"],
                    summary=act["summary"],
                    akus=act_units,
                    source_dep_line=dep_line,
                    source_id_label=src_label_txt,
                    no_match_caveat=any(u.get("relation_to_existing") == "no_match_found" for u in act_units),
                )
                probe_md = (
                    "---\n"
                    + yaml.safe_dump(
                        {
                            "id": "KNW-000000",
                            "type": "knowledge",
                            "summary": act["summary"],
                            "status": act["status"],
                            "review_required": False,
                            "evidence": act["evidence"],
                            "stage": act["stage"],
                            "tags": act["tags"],
                            "updated": today,
                            "scope": act["scope"],
                            "limitations": act["limitations"],
                        },
                        allow_unicode=True,
                        sort_keys=False,
                    ).strip()
                    + f"\n---\n\n{body_md}\n"
                )
                errs = _preflight_validate_draft(
                    pkb_root,
                    markdown_text=probe_md,
                    note_type="knowledge",
                    entry_id="KNW-000000",
                    short_title=act["title"],
                    subdir=act["subdir"],
                    notes_by_id=notes_by_id,
                )
                if errs:
                    preflight_errors.extend(errs)
                    continue
                wres = new_entry(
                    pkb_root,
                    note_type="knowledge",
                    short_title=act["title"],
                    summary=act["summary"],
                    tags=act["tags"],
                    subdir=act["subdir"],
                    task_key=act["task_key"],
                    evidence=act["evidence"],
                    stage=act["stage"],
                    status=act["status"],
                    scope=act["scope"],
                    limitations=act["limitations"],
                    body_content=body_md,
                )
                if not wres.get("ok"):
                    preflight_errors.append(f"new_entry_knowledge_failed:{wres.get('reason')}:{wres.get('message')}")
                    continue
                action_id_to_reserved[act["action_id"]] = wres["id"]
                if not wres.get("reused_task"):
                    ids_allocated.append(wres["id"])
                previews.append(
                    {
                        "action_id": act["action_id"],
                        "action_type": atype,
                        "operation": "create",
                        "id": wres["id"],
                        "target_rel_path": wres["target_rel_path"],
                        "preview_json": wres["preview_json"],
                        "preview_md": wres["preview_md"],
                        "reused_task": bool(wres.get("reused_task")),
                        "confirmed": False,
                        "applied": False,
                        "commit_order": act["commit_order"],
                        "depends_on_actions": act["depends_on_actions"],
                        "depends_on_ids": dep_ids,
                        "diff_preview": None,
                        "confirm_cmd_hint": f"pkb.py --root {pkb_root} confirm-preview --preview \"{wres['preview_json']}\"",
                        "apply_cmd_hint": f"pkb.py --root {pkb_root} apply-update --preview \"{wres['preview_json']}\"",
                    }
                )

            elif atype == "create_practice":
                active_src_id = str(active_source_note.meta.get("id") or prereq_src.get("source_id") or "") if active_source_note is not None else ""
                dep_ids = [active_src_id] if active_src_id else []
                exp_src_display = (
                    f"[[{active_source_note.stem}|{active_source_note.title}]]"
                    if active_source_note is not None
                    else str(m1_ref.get("source_path") or src_label)
                )
                body_md = _render_practice_body(
                    short_title=act["title"],
                    summary=act["summary"],
                    env=act["env"],
                    result=act["result"],
                    akus=act_units,
                    source_display=exp_src_display,
                )
                probe_md = (
                    "---\n"
                    + yaml.safe_dump(
                        {
                            "id": "EXP-000000",
                            "type": "practice",
                            "summary": act["summary"],
                            "evidence": act["evidence"],
                            "status": act["status"],
                            "review_required": False,
                            "env": act["env"],
                            "tested_at": act["tested_at"],
                            "verified_at": act["tested_at"],
                            "result": act["result"],
                            "tags": act["tags"],
                            "updated": today,
                        },
                        allow_unicode=True,
                        sort_keys=False,
                    ).strip()
                    + f"\n---\n\n{body_md}\n"
                )
                errs = _preflight_validate_draft(
                    pkb_root,
                    markdown_text=probe_md,
                    note_type="practice",
                    entry_id="EXP-000000",
                    short_title=act["title"],
                    subdir="",
                    notes_by_id=notes_by_id,
                )
                if errs:
                    preflight_errors.extend(errs)
                    continue
                wres = new_entry(
                    pkb_root,
                    note_type="practice",
                    short_title=act["title"],
                    summary=act["summary"],
                    tags=act["tags"],
                    task_key=act["task_key"],
                    evidence=act["evidence"],
                    status=act["status"],
                    env=act["env"],
                    tested_at=act["tested_at"],
                    verified_at=act["tested_at"],
                    result=act["result"],
                    body_content=body_md,
                )
                if not wres.get("ok"):
                    preflight_errors.append(f"new_entry_practice_failed:{wres.get('reason')}:{wres.get('message')}")
                    continue
                action_id_to_reserved[act["action_id"]] = wres["id"]
                if not wres.get("reused_task"):
                    ids_allocated.append(wres["id"])
                previews.append(
                    {
                        "action_id": act["action_id"],
                        "action_type": atype,
                        "operation": "create",
                        "id": wres["id"],
                        "target_rel_path": wres["target_rel_path"],
                        "preview_json": wres["preview_json"],
                        "preview_md": wres["preview_md"],
                        "reused_task": bool(wres.get("reused_task")),
                        "confirmed": False,
                        "applied": False,
                        "commit_order": act["commit_order"],
                        "depends_on_actions": act["depends_on_actions"],
                        "depends_on_ids": dep_ids,
                        "diff_preview": None,
                        "confirm_cmd_hint": f"pkb.py --root {pkb_root} confirm-preview --preview \"{wres['preview_json']}\"",
                        "apply_cmd_hint": f"pkb.py --root {pkb_root} apply-update --preview \"{wres['preview_json']}\"",
                    }
                )

            elif atype == "update_knowledge":
                knw_id = act["target_id"]
                note_obj = notes_by_id.get(knw_id)
                if note_obj is None:
                    preflight_errors.append(f"update_target_missing:{knw_id}")
                    continue
                active_src_id = str(active_source_note.meta.get("id") or prereq_src.get("source_id") or "") if active_source_note is not None else ""
                dep_ids = [active_src_id] if active_src_id else []
                src_ref_note = active_src_id or src_label
                patch = _build_knw_incremental_patch(
                    target_note=note_obj,
                    akus=act_units,
                    add_tags=act["tags"][:3],
                    source_ref_note=str(src_ref_note),
                    today=today,
                    active_source_note=active_source_note,
                )
                errs = _preflight_validate_draft(
                    pkb_root,
                    markdown_text=patch["new_content"],
                    note_type="knowledge",
                    entry_id=knw_id,
                    short_title=note_obj.title,
                    subdir="",
                    notes_by_id=notes_by_id,
                )
                if errs:
                    preflight_errors.extend(errs)
                    continue
                ures = prepare_update(pkb_root, entry_id=knw_id, new_content=patch["new_content"])
                if not ures.get("ok"):
                    preflight_errors.append(f"prepare_update_failed:{ures.get('reason')}:{ures.get('message')}")
                    continue
                previews.append(
                    {
                        "action_id": act["action_id"],
                        "action_type": atype,
                        "operation": "update",
                        "id": knw_id,
                        "target_rel_path": ures["target_rel_path"],
                        "base_hash": ures["base_hash"],
                        "preview_json": ures["preview_json"],
                        "preview_md": ures["preview_md"],
                        "reused_task": False,
                        "confirmed": False,
                        "applied": False,
                        "commit_order": act["commit_order"],
                        "depends_on_actions": act["depends_on_actions"],
                        "depends_on_ids": dep_ids,
                        "diff_preview": patch["unified_diff"],
                        "change_summary": patch["change_summary"],
                        "confirm_cmd_hint": f"pkb.py --root {pkb_root} confirm-preview --preview \"{ures['preview_json']}\"",
                        "apply_cmd_hint": f"pkb.py --root {pkb_root} apply-update --preview \"{ures['preview_json']}\"",
                    }
                )

        ingest_plan["pending_actions"] = pending_actions
        ingest_plan["ledger_mutated"] = bool(ids_allocated)
        ingest_plan["ids_allocated"] = ids_allocated
        ingest_plan["preflight_errors"] = preflight_errors
        has_pending_src = any(pa.get("status") == "pending_prerequisite_src" for pa in pending_actions)
        if has_pending_src:
            ingest_plan["step_phase"] = "phase2_source_preview_only"
            ingest_plan["stepwise_commit_protocol"] = (
                "严格分步协议：当前仅生成前提来源 SRC 预览；依赖该来源的 KNW/EXP 保持 pending，"
                "请先 confirm-preview + apply-update 提交 SRC，再以相同 task_key 续接生成下游 KNW 预览。"
            )
        elif src_committed_active and previews:
            ingest_plan["step_phase"] = "phase3_downstream_preview_ready"
            ingest_plan["stepwise_commit_protocol"] = (
                "第 3 阶段续接完成：已绑定 active 来源正式 [[SRC-ID|标题]] 依据；"
                "未执行 confirm-preview 与 apply-update 前不会修改正式库。"
            )
        elif any(pa.get("status") == "already_committed" for pa in pending_actions) and not previews:
            ingest_plan["step_phase"] = "phase4_already_committed"
            ingest_plan["stepwise_commit_protocol"] = "对应来源及下游条目均已为 active 状态，幂等续接未重复发号或新建预览。"
        else:
            ingest_plan["step_phase"] = "phase2_preview_ready"
            ingest_plan["stepwise_commit_protocol"] = (
                "预览生成与正式写入属于不同操作，未执行 confirm-preview 与 apply-update 前不会修改正式库。"
            )

        if preflight_errors and not previews:
            ctx.mark_blocked("preflight_validation_failed", "; ".join(preflight_errors[:3]))
            inner_payload = {
                "schema_version": SCHEMA_VERSION,
                "module": "M3-INGEST",
                "mode": "preview",
                "status": "blocked",
                "auto_committed": False,
                "commit_note": "预览前校验失败，已中止发号与写入。",
                "source_identity": source_identity,
                "admission_check": {k: v for k, v in admission.items() if k != "notes_by_id"},
                "ingest_plan": ingest_plan,
                "previews": [],
                "escalation": {"escalation_required": esc_id is not None, "escalation_id": esc_id, "handoff_target": "Astra"},
                "metrics": {"model_calls": 0, "token_usage": None},
            }
            inner_payload["human_review_summary"] = format_human_review_summary(inner_payload)
            return {"ok": False, "status": "blocked", "errors": [{"code": e, "message": e} for e in preflight_errors], **inner_payload}

        preview_status = (
            "preview_ready"
            if previews
            else (
                "already_committed"
                if any(pa.get("status") == "already_committed" for pa in pending_actions)
                else ("reference_only" if all(a["action_type"] == "reference_only" for a in actions) else "plan_ready")
            )
        )
        out_audit_ids = [p["id"] for p in previews]
        if src_ver.get("relocated"):
            out_audit_ids.append(f"RELOC_VERIFIED:{src_ver.get('relocated_source_path')}")
        ctx.set_outputs(out_audit_ids)
        inner_payload = {
            "schema_version": SCHEMA_VERSION,
            "module": "M3-INGEST",
            "mode": "preview",
            "status": preview_status,
            "auto_committed": False,
            "commit_note": ingest_plan["stepwise_commit_protocol"],
            "source_identity": source_identity,
            "admission_check": {k: v for k, v in admission.items() if k != "notes_by_id"},
            "ingest_plan": ingest_plan,
            "previews": previews,
            "escalation": {"escalation_required": esc_id is not None, "escalation_id": esc_id, "handoff_target": "Astra"},
            "metrics": {"model_calls": 0, "token_usage": None},
        }
        inner_payload["human_review_summary"] = format_human_review_summary(inner_payload)
        return {"ok": True, "status": preview_status, **inner_payload}

    audit_inputs = [f"RAW:{src_label}"]
    if m2_run_id:
        audit_inputs.append(f"M2:{m2_run_id}")
    if m1_ref.get("source_sha256"):
        audit_inputs.append(f"SHA256:{str(m1_ref['source_sha256'])[:16]}")
    if task_key:
        audit_inputs.append(f"TASK:{task_key}")
    if existing_source_id:
        audit_inputs.append(f"EXISTING_SRC:{existing_source_id}")
    if relocated_source_path is not None:
        audit_inputs.append(f"RELOC_OLD:{m1_ref.get('source_path') or src_label}")
        audit_inputs.append(f"RELOC_NEW:{str(relocated_source_path)}")

    audit_res = run_audited_task(
        eff_audit_root,
        task_module="M3-INGEST",
        task_summary=f"M3-INGEST ({mode}): {src_label[:70]}",
        actor="deterministic",
        model=None,
        skill_version="qwen4-pkb-manager-04d4a",
        input_ids=audit_inputs,
        fn=_exec,
    )

    out = dict(inner_payload)
    out["run_id"] = audit_res["run_id"]
    out["audit_status"] = audit_res["status"]
    out["audit_root"] = str(eff_audit_root)
    return out


def format_batch_review_summary(results: list[dict[str, Any]]) -> str:
    """Format overview-first batch triage summary before individual diff inspection."""
    total = len(results)
    ready_cnt = sum(1 for r in results if (r.get("admission_check") or {}).get("passed"))
    blocked_cnt = sum(1 for r in results if r.get("status") == "blocked")
    new_files = sum((r.get("ingest_plan") or {}).get("estimated_new_files", 0) for r in results)
    upd_files = sum((r.get("ingest_plan") or {}).get("estimated_update_files", 0) for r in results)
    lines = [
        f"## 批量入库审阅汇总（共 {total} 份资料）",
        f"- 准入通过：{ready_cnt} 份 | 阻断拦截：{blocked_cnt} 份 | 预计新建：{new_files} 篇 | 预计局部更新：{upd_files} 篇",
        "",
    ]
    for idx, r in enumerate(results, start=1):
        src = Path(str((r.get("source_identity") or {}).get("source_path") or "未知")).name
        acts = ", ".join(a.get("action_type", "?") for a in ((r.get("ingest_plan") or {}).get("actions") or []))
        lines.append(f"{idx}. **{src}** — `status={r.get('status')}` | 动作：[{acts}] | Astra复核：{(r.get('escalation') or {}).get('escalation_required')}")
    return "\n".join(lines)


def run_m3_batch_plan(
    pkb_root: Path,
    items: list[dict[str, Any]],
    *,
    audit_root: Path | None = None,
    verify_disk_hash: bool = True,
) -> dict[str, Any]:
    """Run read-only Layer 1 M3 plans across multiple M2 outputs and produce an overview summary."""
    results = [
        run_m3_ingest(
            pkb_root,
            m2_result=item.get("m2_result"),
            m2_json_path=item.get("m2_json_path"),
            m1_result=item.get("m1_result"),
            m1_json_path=item.get("m1_json_path"),
            mode="plan",
            source_origin=str(item.get("source_origin") or "external"),
            subdir=str(item.get("subdir") or ""),
            task_key=str(item.get("task_key") or ""),
            practice_env=str(item.get("practice_env") or ""),
            audit_root=audit_root,
            verify_disk_hash=verify_disk_hash,
        )
        for item in items
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "module": "M3-INGEST-BATCH",
        "mode": "plan",
        "count": len(results),
        "batch_summary": format_batch_review_summary(results),
        "items": results,
    }
