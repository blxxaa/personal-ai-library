"""Controlled deterministic write operations for PKB (V0.5 + 03-B).

Implements:
- URL normalization (removing explicit tracking params only) & multi-role hash deduplication
- Serial ID allocation cross-checked against registry and vault files (no reuse)
- new-entry (preview-first), abandon-entry, prepare-update, confirm-preview, apply-update
- WAL-based crash recovery (recover) and registry migration (migrate-registry)
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import yaml

from pkb_core import (
    FRONTMATTER_RE,
    ID_RE,
    TYPE_DIR_MAP,
    build_index,
    check_index_freshness,
    discover_formal_notes,
    extract_title,
    resolve_safe_relpath,
    sha256_bytes,
    sha256_file,
    validate_pkb,
)
from pkb_lock import (
    WriteLock,
    atomic_write_bytes,
    atomic_write_text,
    cleanup_orphaned_publish_tmps,
    clear_wal,
    read_wal,
    write_wal,
)

# Only explicit tracking/analytics parameters are stripped during URL normalization.
# Content/resource/version params (v, p, t, list, id, version, rev, page, tab, etc.) are preserved.
TRACKING_PARAM_EXACT = {
    "spm",
    "spm_id_from",
    "vd_source",
    "bbid",
    "ts",
    "from_spmid",
    "plat_id",
    "buvid",
    "is_story_h5",
    "fbclid",
    "gclid",
    "yclid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "si",
    "ref_src",
    "ref_url",
    "share_source",
    "share_medium",
    "share_plat",
    "share_session_id",
    "share_tag",
    "share_times",
    "share_from",
    "unique_k",
}

SIMILARITY_WARN_THRESHOLD = 0.65

ORIGINAL_MEDIA_EXTS = {
    ".m4a",
    ".mp3",
    ".wav",
    ".flac",
    ".mp4",
    ".mkv",
    ".mov",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".zip",
}
TRANSCRIPT_EXTS = {".srt", ".vtt"}


def normalize_url(raw_url: str) -> str:
    """Normalize a URL while strictly preserving resource/version/content query params."""
    s = raw_url.strip()
    if not s:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        return s
    parts = urlsplit(s)
    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]

    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    kept_params: list[tuple[str, str]] = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        kl = k.lower()
        if kl.startswith("utm_") or kl.startswith("share_") or kl in TRACKING_PARAM_EXACT:
            continue
        kept_params.append((k, v))
    kept_params.sort(key=lambda kv: (kv[0], kv[1]))
    query = urlencode(kept_params, doseq=True)
    return urlunsplit((scheme, netloc, path, query, ""))


def _check_pending_wal(root: Path) -> dict[str, Any] | None:
    wal = read_wal(root)
    if wal is not None:
        return {
            "ok": False,
            "reason": "pending_wal_exists",
            "wal": wal,
            "message": f"存在未完成的写入事务 (tx_id={wal.get('tx_id')}, id={wal.get('id')}, stage={wal.get('stage')})，禁止覆盖或开启新写入，请先执行 recover",
        }
    return None


def build_confirmation_manifest(
    pmeta: dict[str, Any],
    preview_md_sha256: str,
    *,
    files_override: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Canonical operation manifest bound during confirm_preview and verified before apply_update."""
    op = str(pmeta.get("operation") or "")
    if op in ("multi_update", "rename_entry"):
        files_src = files_override if files_override is not None else (pmeta.get("files") or [])
        norm_files = [
            {
                "role": str(f.get("role") or ""),
                "id": str(f.get("id") or "").strip(),
                "type": str(f.get("type") or ""),
                "source_rel_path": str(f.get("source_rel_path") or f.get("target_rel_path") or "").replace("\\", "/"),
                "target_rel_path": str(f.get("target_rel_path") or "").replace("\\", "/"),
                "preview_md_rel_path": str(f.get("preview_md_rel_path") or "").replace("\\", "/"),
                "base_hash": str(f.get("base_hash") or ""),
                "preview_md_sha256": str(f.get("preview_md_sha256") or ""),
            }
            for f in files_src
        ]
        return {
            "schema_version": str(pmeta.get("schema_version") or "0.5-03c"),
            "operation": op,
            "id": str(pmeta.get("id") or "").strip(),
            "old_rel_path": str(pmeta.get("old_rel_path") or "").replace("\\", "/"),
            "new_rel_path": str(pmeta.get("new_rel_path") or "").replace("\\", "/"),
            "files": norm_files,
        }
    return {
        "schema_version": str(pmeta.get("schema_version") or "0.5-03b"),
        "operation": op,
        "id": str(pmeta.get("id") or "").strip(),
        "type": str(pmeta.get("type") or ""),
        "target_rel_path": str(pmeta.get("target_rel_path") or "").replace("\\", "/"),
        "preview_md_rel_path": str(pmeta.get("preview_md_rel_path") or "").replace("\\", "/"),
        "base_hash": str(pmeta.get("base_hash") or ""),
        "preview_md_sha256": preview_md_sha256,
        "source_normalized": str(pmeta.get("source_normalized") or ""),
        "raw_path": str(pmeta.get("raw_path") or ""),
        "raw_sha256": str(pmeta.get("raw_sha256") or ""),
        "raw_hash_target": str(pmeta.get("raw_hash_target") or ""),
        "raw_hash_role": str(pmeta.get("raw_hash_role") or ""),
    }


def compute_manifest_sha256(manifest: dict[str, Any]) -> str:
    canonical = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256_bytes(canonical.encode("utf-8"))


def _load_registry(root: Path) -> tuple[Path, dict[str, Any]]:
    reg_path = root.resolve() / ".pkb" / "id-registry.json"
    if not reg_path.is_file():
        return reg_path, {
            "schema_version": "0.5-03b",
            "mode": "deterministic",
            "counters": {"SRC": 0, "KNW": 0, "EXP": 0},
            "entries": [],
        }
    reg = json.loads(reg_path.read_text(encoding="utf-8-sig"))
    return reg_path, reg


def _save_registry(reg_path: Path, reg: dict[str, Any]) -> None:
    text = json.dumps(reg, ensure_ascii=False, indent=2) + "\n"
    atomic_write_text(reg_path, text, tmp_name=f"id-registry.json.tmp.{os.getpid()}")


def _bigrams(text: str) -> set[str]:
    clean = re.sub(r"\s+", "", text.lower())
    if len(clean) < 2:
        return {clean} if clean else set()
    return {clean[i : i + 2] for i in range(len(clean) - 1)}


def _jaccard_sim(a: str, b: str) -> float:
    sa, sb = _bigrams(a), _bigrams(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def _sanitize_short_title(short_title: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|]+', "_", short_title.strip())
    cleaned = re.sub(r"\s+", "_", cleaned).strip("_")
    return cleaned


def _infer_hash_role(entry: dict[str, Any]) -> tuple[str, str]:
    target = str(entry.get("raw_hash_target") or "").strip()
    etype = str(entry.get("type") or "")
    name = Path(target).name.lower()
    ext = Path(target).suffix.lower()

    if etype == "practice":
        return "derived", "实践经验条目下的实验原始输出/对照文件归类为 derived"
    if "transcript" in name or ext in TRANSCRIPT_EXTS:
        return "transcript", "转写或字幕文件归类为 transcript（不代表完整原视频）"
    if ext in ORIGINAL_MEDIA_EXTS and etype == "source":
        return "original", "不可再生媒体/原始资料文件本身归类为 original"
    return "derived", "网页节点解析文本或辅助产物归类为 derived"


def allocate_next_id(root: Path, note_type: str, reg: dict[str, Any]) -> str:
    """Allocate next 6-digit ID cross-checked against registry (active/reserved/voided) & vault."""
    if note_type not in TYPE_DIR_MAP:
        raise ValueError(f"不支持的条目类型: {note_type}")
    _, prefix = TYPE_DIR_MAP[note_type]
    counters = reg.setdefault("counters", {"SRC": 0, "KNW": 0, "EXP": 0})
    max_num = int(counters.get(prefix, 0) or 0)

    for entry in reg.get("entries", []):
        m = ID_RE.match(str(entry.get("id", "")))
        if m and m.group(1) == prefix:
            max_num = max(max_num, int(m.group(2)))

    vault_dir = root.resolve() / "vault"
    for p in discover_formal_notes(vault_dir):
        m_stem = re.match(r"^(SRC|KNW|EXP)-(\d{6})(?:-|$)", p.stem)
        if m_stem and m_stem.group(1) == prefix:
            max_num = max(max_num, int(m_stem.group(2)))
        try:
            raw_text = p.read_text(encoding="utf-8-sig")
            fm = FRONTMATTER_RE.match(raw_text)
            if fm:
                data = yaml.safe_load(fm.group(1))
                if isinstance(data, dict):
                    m_id = ID_RE.match(str(data.get("id", "")))
                    if m_id and m_id.group(1) == prefix:
                        max_num = max(max_num, int(m_id.group(2)))
        except Exception:
            pass

    next_num = max_num + 1
    counters[prefix] = next_num
    return f"{prefix}-{next_num:06d}"


def check_duplicates(
    root: Path,
    *,
    reg: dict[str, Any],
    short_title: str,
    summary: str,
    source_url: str | None = None,
    raw_file_for_hash: Path | None = None,
    raw_hash_role: str | None = None,
) -> dict[str, Any]:
    root = root.resolve()
    hard_duplicates: list[dict[str, Any]] = []
    similar_warnings: list[dict[str, Any]] = []

    norm_url = normalize_url(source_url or "")
    is_http_url = bool(re.match(r"^https?://", norm_url))
    input_original_sha = ""
    if raw_file_for_hash is not None:
        if not raw_file_for_hash.is_file():
            raise FileNotFoundError(f"待查重文件不存在: {raw_file_for_hash}")
        if raw_hash_role == "original":
            input_original_sha = sha256_file(raw_file_for_hash)

    from pkb_archive import bindings
    receipts = bindings(root) if input_original_sha else {}
    for entry in reg.get("entries", []):
        if entry.get("status") not in ("active", "reserved"):
            continue
        eid = entry.get("id")
        if is_http_url:
            entry_url = normalize_url(str(entry.get("source_normalized") or ""))
            if entry_url and entry_url == norm_url:
                hard_duplicates.append(
                    {
                        "reason": "normalized_url",
                        "matched_id": eid,
                        "status": entry.get("status"),
                        "normalized_url": norm_url,
                    }
                )
        if input_original_sha:
            entry_role = str(entry.get("raw_hash_role") or "")
            entry_sha = str(entry.get("raw_sha256") or "").strip().upper()
            # Only original file hashes participate in content-identity deduplication
            receipt_sha = receipts.get(eid, {}).get("original_sha256", "").upper()
            if (entry_role == "original" and entry_sha == input_original_sha) or receipt_sha == input_original_sha:
                hard_duplicates.append(
                    {
                        "reason": "original_sha256",
                        "matched_id": eid,
                        "status": entry.get("status"),
                        "sha256": input_original_sha,
                    }
                )

    # Soft similarity warnings against existing Vault notes (never block or auto-merge)
    vault_dir = root / "vault"
    for p in discover_formal_notes(vault_dir):
        try:
            raw_text = p.read_text(encoding="utf-8-sig")
            fm = FRONTMATTER_RE.match(raw_text)
            if not fm:
                continue
            meta = yaml.safe_load(fm.group(1))
            if not isinstance(meta, dict):
                continue
            nid = str(meta.get("id") or "")
            ntitle = extract_title(raw_text[fm.end() :], p.stem)
            nsum = str(meta.get("summary") or "")
            t_sim = _jaccard_sim(short_title, ntitle)
            s_sim = _jaccard_sim(summary, nsum)
            if t_sim >= SIMILARITY_WARN_THRESHOLD or s_sim >= SIMILARITY_WARN_THRESHOLD:
                similar_warnings.append(
                    {
                        "matched_id": nid,
                        "title": ntitle,
                        "title_similarity": round(t_sim, 2),
                        "summary_similarity": round(s_sim, 2),
                        "note": "疑似内容相似（仅供参考，不自动合并或拦截）",
                    }
                )
        except Exception:
            continue

    return {
        "hard_duplicates": hard_duplicates,
        "similar_warnings": similar_warnings,
        "normalized_url": norm_url if is_http_url else "",
        "computed_original_sha256": input_original_sha,
    }


def _render_entry_markdown(
    *,
    entry_id: str,
    note_type: str,
    short_title: str,
    summary: str,
    tags: list[str],
    today: str,
    evidence: str | None = None,
    stage: str | None = None,
    status: str = "unverified",
    retention: str = "L1",
    source_kept: str = "link_only",
    source: str = "",
    raw_path: str = "",
    env: str = "",
    tested_at: str = "",
    verified_at: str = "",
    result: str = "pass",
    scope: str = "",
    limitations: str = "",
    extraction_gaps: str = "",
    priority: str = "",
    body_content: str = "",
) -> str:
    meta: dict[str, Any] = {
        "id": entry_id,
        "type": note_type,
        "summary": summary,
    }
    if note_type == "source":
        meta["evidence"] = evidence or "E4"
        meta["stage"] = stage or "pending"
        meta["status"] = status
        meta["review_required"] = False
        meta["retention"] = retention
        meta["source_kept"] = source_kept
        meta["source"] = source
        if raw_path:
            meta["raw_path"] = raw_path
    elif note_type == "knowledge":
        meta["status"] = status
        meta["review_required"] = False
        if evidence:
            meta["evidence"] = evidence
        if stage:
            meta["stage"] = stage
    elif note_type == "practice":
        meta["evidence"] = evidence or "E1"
        meta["status"] = status
        meta["review_required"] = False
        meta["env"] = env
        meta["tested_at"] = tested_at or today
        meta["verified_at"] = verified_at or tested_at or today
        meta["result"] = result
        if stage:
            meta["stage"] = stage
        if raw_path:
            meta["raw_path"] = raw_path

    meta["tags"] = tags
    meta["updated"] = today
    if verified_at and note_type != "practice":
        meta["verified_at"] = verified_at
    if scope:
        meta["scope"] = scope
    if priority:
        meta["priority"] = priority
    if extraction_gaps and note_type == "source":
        meta["extraction_gaps"] = extraction_gaps
    if limitations and note_type in ("knowledge", "practice"):
        meta["limitations"] = limitations

    yaml_str = yaml.safe_dump(meta, allow_unicode=True, sort_keys=False, default_flow_style=None).strip()

    if body_content.strip():
        body = body_content.strip()
    elif note_type == "source":
        ref_line = f"- [原件] `{raw_path}`" if raw_path else f"- [原件] {source}"
        body = (
            f"# {short_title}\n\n"
            "## 核心摘要与关键事实\n\n"
            f"- {summary}\n\n"
            "## 关键结论证据表\n\n"
            "| 结论编号 | 结论摘要 | 证据层级 | 状态 | 适用范围 | 验证情况与日期 | 局限/待核实 |\n"
            "|---|---|---|---|---|---|---|\n"
            f"| C1 | {summary} | {meta['evidence']} | {status} | 待补充 | 未实测 | 待核实 |\n\n"
            "## 局限、争议与提取盲区\n\n"
            "- 待补充。\n\n"
            "## 依据与引用\n\n"
            f"{ref_line}"
        )
    elif note_type == "knowledge":
        body = (
            f"# {short_title}\n\n"
            "## 核心结论\n\n"
            f"- {summary}\n\n"
            "## 关键结论证据表\n\n"
            "| 结论编号 | 具体结论 | 证据层级 | 状态 | 依据来源 | 适用范围 | 验证日期 | 局限说明 |\n"
            "|---|---|---|---|---|---|---|---|\n"
            f"| C1 | {summary} | {meta.get('evidence', 'E4')} | {status} | 待补充 | 待补充 | 未核验 | 待补充 |\n\n"
            "## 适用场景与操作指南\n\n"
            "- 待补充。\n\n"
            "## 冲突对比与历史演进\n\n"
            "- 暂无。\n\n"
            "## 依据与引用\n\n"
            "- [参考] 待补充依据来源"
        )
    else:
        body = (
            f"# {short_title}\n\n"
            "## 实验目标与假设\n\n"
            f"- {summary}\n\n"
            "## 实测步骤与关键参数\n\n"
            f"- 环境：{env}\n\n"
            "## 实测结果与客观数据\n\n"
            f"- 测试结果：{result}\n\n"
            "## 对已有资料的验证或修正结论\n\n"
            "- 待补充。\n\n"
            "## 依据与引用\n\n"
            "- [原件] 待补充实测证据"
        )

    return f"---\n{yaml_str}\n---\n\n{body}\n"


def new_entry(
    root: Path,
    *,
    note_type: str,
    short_title: str,
    summary: str,
    tags: list[str],
    subdir: str = "",
    task_key: str = "",
    evidence: str | None = None,
    stage: str | None = None,
    status: str | None = None,
    retention: str = "L1",
    source_kept: str = "link_only",
    source: str = "",
    raw_path: str = "",
    raw_file_for_hash: Path | None = None,
    raw_hash_target: str = "",
    raw_hash_role: str = "",
    env: str = "",
    tested_at: str = "",
    verified_at: str = "",
    result: str = "pass",
    scope: str = "",
    limitations: str = "",
    extraction_gaps: str = "",
    priority: str = "",
    body_content: str = "",
    force_duplicate: bool = False,
) -> dict[str, Any]:
    """Allocate ID and generate preview in work/preview/ (never writes vault/ directly)."""
    root = root.resolve()
    if note_type not in TYPE_DIR_MAP:
        return {"ok": False, "reason": "invalid_type", "message": f"无效类型: {note_type}"}

    clean_short = _sanitize_short_title(short_title)
    if not clean_short:
        return {"ok": False, "reason": "invalid_title", "message": "短标题不能为空"}
    if not tags:
        return {"ok": False, "reason": "missing_tags", "message": "至少需要提供一个标签"}

    today = dt.date.today().isoformat()
    effective_status = status or ("active" if note_type == "practice" else "unverified")

    if note_type == "source" and not source.strip():
        return {"ok": False, "reason": "missing_source", "message": "来源档案必须提供 source"}
    if note_type == "practice" and not env.strip():
        return {"ok": False, "reason": "missing_env", "message": "实践经验必须提供 env"}
    if note_type == "knowledge" and effective_status == "active" and not verified_at:
        return {"ok": False, "reason": "missing_verified_at", "message": "主题知识 status=active 时必须提供 verified_at"}

    raw_hash_val = ""
    if raw_file_for_hash is not None:
        if not raw_file_for_hash.is_file():
            return {"ok": False, "reason": "hash_file_missing", "message": f"指定哈希文件不存在: {raw_file_for_hash}"}
        if raw_hash_role not in ("original", "transcript", "derived"):
            return {"ok": False, "reason": "invalid_hash_role", "message": "提供本地文件哈希时须明确 raw_hash_role (original|transcript|derived)"}
        raw_hash_val = sha256_file(raw_file_for_hash)
        if not raw_hash_target:
            raw_dir = root / "raw"
            try:
                raw_hash_target = raw_file_for_hash.resolve().relative_to(raw_dir.resolve()).as_posix()
            except ValueError:
                raw_hash_target = raw_file_for_hash.name

    with WriteLock(root, owner="new-entry") as lock:
        pending = _check_pending_wal(root)
        if pending is not None:
            return pending
        cleanup_orphaned_publish_tmps(root)
        reg_path, reg = _load_registry(root)

        # Idempotent task recognition: if same task_key already reserved a preview, reuse it
        if task_key:
            for existing in reg.get("entries", []):
                if existing.get("status") == "reserved" and existing.get("task_key") == task_key:
                    prev_json_rel = existing.get("preview_rel_path", "")
                    prev_json = root / prev_json_rel
                    if prev_json.is_file():
                        prev_meta = json.loads(prev_json.read_text(encoding="utf-8"))
                        return {
                            "ok": True,
                            "reused_task": True,
                            "id": existing["id"],
                            "target_rel_path": existing["vault_rel_path"],
                            "preview_json": str(prev_json),
                            "preview_md": str(root / prev_meta["preview_md_rel_path"]),
                            "similar_warnings": prev_meta.get("similar_warnings", []),
                            "message": f"检测到重复任务标识 '{task_key}'，复用已有预占编号 {existing['id']}，未重复发号。",
                        }

        # Duplicate check (normalized URL + original SHA-256 + similarity warning)
        dup = check_duplicates(
            root,
            reg=reg,
            short_title=short_title,
            summary=summary,
            source_url=source if note_type == "source" else None,
            raw_file_for_hash=raw_file_for_hash,
            raw_hash_role=raw_hash_role,
        )
        if dup["hard_duplicates"] and not force_duplicate:
            return {
                "ok": False,
                "reason": "duplicate_detected",
                "duplicates": dup["hard_duplicates"],
                "similar_warnings": dup["similar_warnings"],
                "message": f"查重命中现有条目 ({dup['hard_duplicates'][0]['matched_id']})，已中止发号",
            }

        type_root_dir, _ = TYPE_DIR_MAP[note_type]
        vault_dir = root / "vault"
        if subdir.strip():
            sub_clean = subdir.strip().replace("\\", "/").strip("/")
            rel_candidate = f"{type_root_dir}/{sub_clean}/PRECHECK.md"
            resolved_dir_test, path_err = resolve_safe_relpath(vault_dir / type_root_dir, f"{sub_clean}/PRECHECK.md")
            if path_err or resolved_dir_test is None:
                return {"ok": False, "reason": "unsafe_target_path", "message": f"子目录路径越界或不合法: {path_err}"}
            target_dir_rel = f"{type_root_dir}/{sub_clean}"
        else:
            target_dir_rel = type_root_dir

        new_id = allocate_next_id(root, note_type, reg)
        target_rel_path = f"{target_dir_rel}/{new_id}-{clean_short}.md"

        md_text = _render_entry_markdown(
            entry_id=new_id,
            note_type=note_type,
            short_title=short_title.strip(),
            summary=summary.strip(),
            tags=[t.strip() for t in tags if t.strip()],
            today=today,
            evidence=evidence,
            stage=stage,
            status=effective_status,
            retention=retention,
            source_kept=source_kept,
            source=source.strip(),
            raw_path=raw_path.strip(),
            env=env.strip(),
            tested_at=tested_at.strip(),
            verified_at=verified_at.strip(),
            result=result,
            scope=scope.strip(),
            limitations=limitations.strip(),
            extraction_gaps=extraction_gaps.strip(),
            priority=priority.strip(),
            body_content=body_content,
        )

        preview_dir = root / "work" / "preview"
        preview_dir.mkdir(parents=True, exist_ok=True)
        preview_md_rel = f"work/preview/{new_id}-{clean_short}.preview.md"
        preview_json_rel = f"work/preview/{new_id}.preview.json"
        preview_md_path = root / preview_md_rel
        preview_json_path = root / preview_json_rel

        atomic_write_text(preview_md_path, md_text)
        draft_sha = sha256_file(preview_md_path)

        preview_meta = {
            "schema_version": "0.5-03b",
            "operation": "create",
            "id": new_id,
            "type": note_type,
            "target_rel_path": target_rel_path,
            "preview_md_rel_path": preview_md_rel,
            "base_hash": "",
            "draft_sha256": draft_sha,
            "confirmed": False,
            "confirmed_sha256": "",
            "confirmed_at": "",
            "applied": False,
            "task_key": task_key,
            "source_normalized": dup["normalized_url"] or source.strip(),
            "raw_path": raw_path.strip(),
            "raw_sha256": raw_hash_val,
            "raw_hash_target": raw_hash_target,
            "raw_hash_role": raw_hash_role,
            "similar_warnings": dup["similar_warnings"],
            "created_at": dt.datetime.now().isoformat(timespec="seconds"),
            "tx_id": lock.tx_id,
        }
        atomic_write_text(preview_json_path, json.dumps(preview_meta, ensure_ascii=False, indent=2) + "\n")

        reg.setdefault("entries", []).append(
            {
                "id": new_id,
                "type": note_type,
                "vault_rel_path": target_rel_path,
                "source_normalized": dup["normalized_url"] or source.strip(),
                "raw_path": raw_path.strip(),
                "raw_sha256": raw_hash_val,
                "raw_hash_target": raw_hash_target,
                "raw_hash_role": raw_hash_role,
                "status": "reserved",
                "task_key": task_key,
                "preview_rel_path": preview_json_rel,
                "created_at": today,
            }
        )
        _save_registry(reg_path, reg)

    return {
        "ok": True,
        "reused_task": False,
        "id": new_id,
        "type": note_type,
        "target_rel_path": target_rel_path,
        "preview_json": str(preview_json_path),
        "preview_md": str(preview_md_path),
        "similar_warnings": dup["similar_warnings"],
        "message": f"已预占编号 {new_id} 并生成未确认预览（尚未写入正式库）",
    }


def abandon_entry(root: Path, entry_id: str, *, reason: str = "user_abandoned") -> dict[str, Any]:
    """Void a reserved ID permanently without decrementing counters."""
    root = root.resolve()
    eid = entry_id.strip().upper()
    with WriteLock(root, owner="abandon-entry"):
        pending = _check_pending_wal(root)
        if pending is not None:
            return pending
        cleanup_orphaned_publish_tmps(root)
        reg_path, reg = _load_registry(root)
        target_entry = next((e for e in reg.get("entries", []) if e.get("id") == eid), None)
        if target_entry is None:
            return {"ok": False, "reason": "not_found", "message": f"账本中未找到编号: {eid}"}
        if target_entry.get("status") != "reserved":
            return {
                "ok": False,
                "reason": "invalid_state",
                "message": f"仅可作废 reserved 状态的预占编号，当前状态为: {target_entry.get('status')}",
            }

        prev_rel = target_entry.get("preview_rel_path")
        if prev_rel:
            pjson = root / prev_rel
            if pjson.is_file():
                try:
                    pmeta = json.loads(pjson.read_text(encoding="utf-8"))
                    pmd_rel = pmeta.get("preview_md_rel_path")
                    if pmd_rel:
                        (root / pmd_rel).unlink(missing_ok=True)
                except Exception:
                    pass
                pjson.unlink(missing_ok=True)

        target_entry["status"] = "voided"
        target_entry["void_reason"] = reason
        target_entry["voided_at"] = dt.datetime.now().isoformat(timespec="seconds")
        _save_registry(reg_path, reg)

    return {"ok": True, "id": eid, "status": "voided", "message": f"已永久作废预占编号 {eid}（永不复用）"}


def prepare_update(
    root: Path,
    *,
    entry_id: str,
    new_content: str,
) -> dict[str, Any]:
    """Create an update preview for an existing note, recording its current base_hash."""
    root = root.resolve()
    eid = entry_id.strip().upper()
    vault_dir = root / "vault"

    with WriteLock(root, owner="prepare-update") as lock:
        pending = _check_pending_wal(root)
        if pending is not None:
            return pending
        cleanup_orphaned_publish_tmps(root)
        reg_path, reg = _load_registry(root)
        reg_entry = next((e for e in reg.get("entries", []) if e.get("id") == eid and e.get("status") == "active"), None)
        if reg_entry is None:
            return {"ok": False, "reason": "not_found", "message": f"未找到 active 状态的条目: {eid}"}

        target_rel = reg_entry["vault_rel_path"]
        target_abs, path_err = resolve_safe_relpath(vault_dir, target_rel)
        if path_err or target_abs is None or not target_abs.is_file():
            return {"ok": False, "reason": "target_missing", "message": f"目标笔记不存在或越界: {target_rel}"}

        fm = FRONTMATTER_RE.match(new_content)
        if not fm:
            return {"ok": False, "reason": "invalid_yaml", "message": "修改草稿缺少 YAML Frontmatter"}
        try:
            meta = yaml.safe_load(fm.group(1))
        except yaml.YAMLError as exc:
            return {"ok": False, "reason": "invalid_yaml", "message": f"YAML 解析失败: {exc}"}
        if not isinstance(meta, dict) or str(meta.get("id", "")).strip() != eid:
            return {"ok": False, "reason": "id_mismatch", "message": f"草稿 YAML id 必须严格为 {eid}"}

        base_hash = sha256_file(target_abs)
        preview_dir = root / "work" / "preview"
        preview_dir.mkdir(parents=True, exist_ok=True)
        preview_md_rel = f"work/preview/{eid}.update.preview.md"
        preview_json_rel = f"work/preview/{eid}.update.preview.json"
        preview_md_path = root / preview_md_rel
        preview_json_path = root / preview_json_rel

        atomic_write_text(preview_md_path, new_content)
        draft_sha = sha256_file(preview_md_path)

        preview_meta = {
            "schema_version": "0.5-03b",
            "operation": "update",
            "id": eid,
            "type": reg_entry["type"],
            "target_rel_path": target_rel,
            "preview_md_rel_path": preview_md_rel,
            "base_hash": base_hash,
            "draft_sha256": draft_sha,
            "confirmed": False,
            "confirmed_sha256": "",
            "confirmed_at": "",
            "applied": False,
            "created_at": dt.datetime.now().isoformat(timespec="seconds"),
            "tx_id": lock.tx_id,
        }
        atomic_write_text(preview_json_path, json.dumps(preview_meta, ensure_ascii=False, indent=2) + "\n")

    return {
        "ok": True,
        "id": eid,
        "target_rel_path": target_rel,
        "base_hash": base_hash,
        "preview_json": str(preview_json_path),
        "preview_md": str(preview_md_path),
        "message": f"已生成 {eid} 的更新预览（base_hash 已锁定，待确认后方可写入）",
    }


def confirm_preview(root: Path, preview_json: Path) -> dict[str, Any]:
    """Explicitly confirm a single-file or multi-file preview by binding full operation manifest."""
    root = root.resolve()
    pjson = preview_json if preview_json.is_absolute() else (root / preview_json)
    with WriteLock(root, owner="confirm-preview"):
        if not pjson.is_file():
            return {"ok": False, "reason": "preview_missing", "message": f"预览文件不存在: {pjson}"}
        meta = json.loads(pjson.read_text(encoding="utf-8"))
        op = str(meta.get("operation") or "")

        if op in ("multi_update", "rename_entry"):
            files_spec = meta.get("files") or []
            if not files_spec:
                return {"ok": False, "reason": "empty_preview_files", "message": "多文件预览单缺少 files 清单"}
            files_bound: list[dict[str, Any]] = []
            for fspec in files_spec:
                pmd = root / str(fspec.get("preview_md_rel_path") or "")
                if not pmd.is_file():
                    return {"ok": False, "reason": "preview_md_missing", "message": f"预览正文不存在: {pmd}"}
                fcopy = dict(fspec)
                fcopy["preview_md_sha256"] = sha256_bytes(pmd.read_bytes())
                files_bound.append(fcopy)
            confirmed_sha = ""
            manifest = build_confirmation_manifest(meta, "", files_override=files_bound)
            meta["files"] = files_bound
        else:
            pmd = root / meta["preview_md_rel_path"]
            if not pmd.is_file():
                return {"ok": False, "reason": "preview_md_missing", "message": f"预览正文不存在: {pmd}"}
            confirmed_sha = sha256_bytes(pmd.read_bytes())
            manifest = build_confirmation_manifest(meta, confirmed_sha)

        manifest_sha = compute_manifest_sha256(manifest)
        meta["confirmed"] = True
        meta["confirmed_sha256"] = confirmed_sha
        meta["confirmed_manifest"] = manifest
        meta["confirmed_manifest_sha256"] = manifest_sha
        meta["confirmed_at"] = dt.datetime.now().isoformat(timespec="seconds")
        atomic_write_text(pjson, json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    return {
        "ok": True,
        "id": meta["id"],
        "operation": op,
        "confirmed_sha256": confirmed_sha,
        "confirmed_manifest_sha256": manifest_sha,
        "preview_json": str(pjson),
        "message": f"已确认预览与完整操作清单 {meta['id']} (manifest: {manifest_sha[:12]}...)",
    }


def apply_update(
    root: Path,
    preview_json: Path,
    *,
    _before_note_written_wal_hook: Callable[[], None] | None = None,
    _after_note_write_hook: Callable[[], None] | None = None,
    _after_registry_update_hook: Callable[[], None] | None = None,
    _after_first_file_hook: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Apply a confirmed preview safely using WriteLock, manifest guard, base_hash, backup, WAL, and re-index."""
    root = root.resolve()
    vault_dir = root / "vault"
    pjson = preview_json if preview_json.is_absolute() else (root / preview_json)

    # Route multi-file operations (multi_update, rename_entry) to pkb_ops.apply_multi_preview
    if pjson.is_file():
        try:
            peek = json.loads(pjson.read_text(encoding="utf-8"))
            if isinstance(peek, dict) and peek.get("operation") in ("multi_update", "rename_entry"):
                from pkb_ops import apply_multi_preview

                return apply_multi_preview(
                    root,
                    pjson,
                    peek,
                    _after_first_file_hook=_after_first_file_hook,
                    _after_registry_update_hook=_after_registry_update_hook,
                )
        except json.JSONDecodeError:
            pass

    with WriteLock(root, owner="apply-update") as lock:
        pending = _check_pending_wal(root)
        if pending is not None:
            return pending
        cleanup_orphaned_publish_tmps(root)
        if not pjson.is_file():
            return {"ok": False, "reason": "preview_missing", "message": f"预览配置不存在: {pjson}"}
        try:
            pmeta = json.loads(pjson.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return {"ok": False, "reason": "preview_corrupted", "message": f"预览 JSON 损坏: {exc}"}

        if pmeta.get("applied"):
            return {"ok": False, "reason": "already_applied", "message": f"预览 {pmeta.get('id')} 已执行写入，禁止重复提交"}

        # 1. Confirm guard
        if not pmeta.get("confirmed"):
            return {
                "ok": False,
                "reason": "preview_not_confirmed",
                "message": "预览尚未经过确认 (confirmed!=true)，拒绝写入正式知识库",
            }

        pmd_rel = str(pmeta.get("preview_md_rel_path") or "")
        pmd, pmd_err = resolve_safe_relpath(root, pmd_rel)
        if pmd_err or pmd is None or not pmd.is_file():
            return {"ok": False, "reason": "preview_md_missing", "message": f"预览正文路径异常或不存在: {pmd_rel}"}

        # 2. Single-read draft bytes (prevents TOCTOU between verification and disk write)
        draft_bytes = pmd.read_bytes()
        actual_preview_sha = sha256_bytes(draft_bytes)
        if actual_preview_sha != str(pmeta.get("confirmed_sha256") or ""):
            return {
                "ok": False,
                "reason": "preview_modified_after_confirm",
                "message": "确认后预览正文内容已发生变化，拒绝提交；请重新审核并确认后再写入",
            }

        # 3. Full operation manifest verification (covers operation, id, type, target_rel_path, base_hash, raw fields, etc.)
        recorded_manifest_sha = str(pmeta.get("confirmed_manifest_sha256") or "")
        current_manifest = build_confirmation_manifest(pmeta, actual_preview_sha)
        current_manifest_sha = compute_manifest_sha256(current_manifest)
        if not recorded_manifest_sha or current_manifest_sha != recorded_manifest_sha:
            return {
                "ok": False,
                "reason": "confirmation_manifest_mismatch",
                "message": "确认后的操作清单关键字段与确认凭证不一致，拒绝提交；请重新确认",
            }

        # 4. Target path safety & type-dir containment
        eid = str(pmeta.get("id") or "").strip()
        op = str(pmeta.get("operation") or "")
        ntype = str(pmeta.get("type") or "")
        target_rel = str(pmeta.get("target_rel_path") or "").replace("\\", "/")

        if ntype not in TYPE_DIR_MAP:
            return {"ok": False, "reason": "invalid_type", "message": f"预览类型无效: {ntype}"}
        expected_dir, expected_prefix = TYPE_DIR_MAP[ntype]

        target_abs, path_err = resolve_safe_relpath(vault_dir, target_rel)
        if path_err or target_abs is None:
            return {"ok": False, "reason": "unsafe_target_path", "message": f"目标路径越界或不合法: {path_err}"}
        if not target_abs.is_relative_to((vault_dir / expected_dir).resolve()):
            return {
                "ok": False,
                "reason": "unsafe_target_path",
                "message": f"目标路径 '{target_rel}' 未落在对应类型目录 '{expected_dir}/' 下",
            }
        if not target_abs.stem.startswith(eid + "-") or not eid.startswith(expected_prefix + "-"):
            return {"ok": False, "reason": "filename_id_mismatch", "message": f"目标文件名与 ID {eid} 不匹配"}

        # 5. Validate draft YAML from exact confirmed draft_bytes
        try:
            draft_text = draft_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            return {"ok": False, "reason": "invalid_encoding", "message": f"预览编码非 UTF-8: {exc}"}
        fm = FRONTMATTER_RE.match(draft_text)
        if not fm:
            return {"ok": False, "reason": "invalid_yaml", "message": "预览缺少合法 YAML Frontmatter"}
        try:
            draft_meta = yaml.safe_load(fm.group(1))
        except yaml.YAMLError as exc:
            return {"ok": False, "reason": "invalid_yaml", "message": f"预览 YAML 解析失败: {exc}"}
        if not isinstance(draft_meta, dict) or str(draft_meta.get("id", "")).strip() != eid:
            return {"ok": False, "reason": "id_mismatch", "message": f"预览正文 YAML id 与预览单 id ({eid}) 不一致"}

        # 6. Registry target consistency & base_hash conflict check
        reg_path, reg = _load_registry(root)
        reg_bytes_backup = reg_path.read_bytes() if reg_path.is_file() else b""
        reg_entry = next((e for e in reg.get("entries", []) if e.get("id") == eid), None)
        if reg_entry is None:
            return {"ok": False, "reason": "registry_missing_id", "message": f"账本中无此编号: {eid}"}
        if str(reg_entry.get("type") or "") != ntype or str(reg_entry.get("vault_rel_path") or "").replace("\\", "/") != target_rel:
            return {
                "ok": False,
                "reason": "registry_target_mismatch",
                "message": f"提交目标路径/类型 ({ntype}: {target_rel}) 与账本登记 ({reg_entry.get('type')}: {reg_entry.get('vault_rel_path')}) 不一致",
            }

        backup_path_rel = ""
        old_target_bytes: bytes | None = None

        if op == "create":
            if reg_entry.get("status") != "reserved":
                return {"ok": False, "reason": "invalid_registry_status", "message": f"新建条目在账本中须为 reserved，当前为 {reg_entry.get('status')}"}
            if target_abs.exists():
                return {"ok": False, "reason": "target_already_exists", "message": f"目标文件已存在，拒绝覆盖: {target_rel}"}
        elif op == "update":
            if reg_entry.get("status") != "active":
                return {"ok": False, "reason": "invalid_registry_status", "message": f"更新条目在账本中须为 active，当前为 {reg_entry.get('status')}"}
            if not target_abs.is_file():
                return {"ok": False, "reason": "target_missing", "message": f"待更新目标文件不存在: {target_rel}"}
            current_disk_hash = sha256_file(target_abs)
            if current_disk_hash != str(pmeta.get("base_hash") or ""):
                return {
                    "ok": False,
                    "reason": "base_hash_conflict",
                    "expected_base_hash": pmeta.get("base_hash"),
                    "actual_disk_hash": current_disk_hash,
                    "message": "检测到目标文件在预览生成后被人工或其他进程修改 (base_hash 冲突)，已拒绝覆盖",
                }
            old_target_bytes = target_abs.read_bytes()
        else:
            return {"ok": False, "reason": "invalid_operation", "message": f"未知操作类型: {op}"}

        # 7. Prepare registry payload & backup existing note BEFORE writing target note
        tx_id = lock.tx_id
        registry_payload: dict[str, Any] = {
            "status": "active",
            "vault_rel_path": target_rel,
            "updated_at": dt.date.today().isoformat(),
        }
        if op == "create":
            registry_payload["source_normalized"] = pmeta.get("source_normalized", reg_entry.get("source_normalized", ""))
            registry_payload["raw_path"] = pmeta.get("raw_path", reg_entry.get("raw_path", ""))
            registry_payload["raw_sha256"] = pmeta.get("raw_sha256", reg_entry.get("raw_sha256", ""))
            registry_payload["raw_hash_target"] = pmeta.get("raw_hash_target", reg_entry.get("raw_hash_target", ""))
            registry_payload["raw_hash_role"] = pmeta.get("raw_hash_role", reg_entry.get("raw_hash_role", ""))

        if op == "update" and old_target_bytes is not None:
            ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
            backup_dir = root / "work" / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup_name = f"{ts}-{tx_id}-{target_abs.name}.bak.md"
            backup_abs = backup_dir / backup_name
            backup_abs.write_bytes(old_target_bytes)
            backup_path_rel = f"work/backups/{backup_name}"

        # Write complete WAL BEFORE touching target note so crashes in 'started' have full 3-way hashes
        wal_data: dict[str, Any] = {
            "schema_version": "0.5-03b1",
            "tx_id": tx_id,
            "operation": op,
            "id": eid,
            "type": ntype,
            "target_rel_path": target_rel,
            "preview_json_rel_path": str(pjson.relative_to(root).as_posix()) if pjson.is_relative_to(root) else str(pjson),
            "base_hash": str(pmeta.get("base_hash") or ""),
            "expected_sha256": actual_preview_sha,
            "backup_rel_path": backup_path_rel,
            "registry_payload": registry_payload,
            "stage": "started",
            "started_at": dt.datetime.now().isoformat(timespec="seconds"),
        }
        write_wal(root, wal_data)

        # 8. Atomic write target note using exact confirmed draft_bytes
        atomic_write_bytes(target_abs, draft_bytes, tmp_name=f"{target_abs.name}.pkb.tmp.{os.getpid()}.{tx_id}")
        if _before_note_written_wal_hook is not None:
            _before_note_written_wal_hook()
        wal_data["stage"] = "note_written"
        write_wal(root, wal_data)

        if _after_note_write_hook is not None:
            _after_note_write_hook()

        # 9. Update registry & post-write full validation
        for k, v in registry_payload.items():
            reg_entry[k] = v
        _save_registry(reg_path, reg)

        post_val = validate_pkb(root)
        if post_val["error_count"] > 0:
            if op == "create":
                target_abs.unlink(missing_ok=True)
            elif old_target_bytes is not None:
                atomic_write_bytes(target_abs, old_target_bytes)
            if reg_bytes_backup:
                atomic_write_text(reg_path, reg_bytes_backup.decode("utf-8"))
            clear_wal(root)
            return {
                "ok": False,
                "reason": "post_write_validation_failed",
                "issues": [i for i in post_val["issues"] if i["level"] == "ERROR"],
                "message": "写入后全库校验失败，已自动回滚目标笔记与账本",
            }

        wal_data["stage"] = "registry_updated"
        write_wal(root, wal_data)

        if _after_registry_update_hook is not None:
            _after_registry_update_hook()

        # 10. Rebuild index atomically (reentrant WriteLock)
        bld = build_index(root, _allow_with_wal=True)
        if not bld.get("ok"):
            return {
                "ok": False,
                "reason": "post_write_index_failed",
                "build_result": bld,
                "message": "笔记与账本已提交，但索引构建失败；可运行 recover 完成后续索引恢复",
            }

        pmeta["applied"] = True
        pmeta["applied_at"] = dt.datetime.now().isoformat(timespec="seconds")
        pmeta["backup_rel_path"] = backup_path_rel
        atomic_write_text(pjson, json.dumps(pmeta, ensure_ascii=False, indent=2) + "\n")
        clear_wal(root)

    return {
        "ok": True,
        "id": eid,
        "operation": op,
        "target_rel_path": target_rel,
        "backup_rel_path": backup_path_rel,
        "index_sha256": bld.get("index_sha256"),
        "message": f"已安全落盘 {eid} 并更新账本与索引",
    }


def _mark_preview_recovered(root: Path, wal: dict[str, Any]) -> None:
    pjson_rel = str(wal.get("preview_json_rel_path") or "")
    if not pjson_rel:
        return
    pjson = root / pjson_rel
    if pjson.is_file():
        try:
            pm = json.loads(pjson.read_text(encoding="utf-8"))
            pm["applied"] = True
            pm["recovered_at"] = dt.datetime.now().isoformat(timespec="seconds")
            atomic_write_text(pjson, json.dumps(pm, ensure_ascii=False, indent=2) + "\n")
        except Exception:
            pass


def _recover_multi_file_wal(
    root: Path,
    wal: dict[str, Any],
    reg_path: Path,
    reg: dict[str, Any],
    actions: list[str],
    *,
    _during_rollback_hook: Callable[[], None] | None = None,
) -> dict[str, Any] | None:
    """Recover or rollback interrupted multi_update / rename_entry WAL transactions."""
    import hashlib

    root_resolved = root.resolve()
    vault_dir = root / "vault"
    op = str(wal.get("operation") or "")
    stage = str(wal.get("stage") or "")
    wal_files = wal.get("files") or []
    reg_backup = reg_path.read_bytes() if reg_path.is_file() else b""

    if not wal_files:
        return {
            "ok": False,
            "reason": "recovery_conflict",
            "actions": actions,
            "message": f"多文件 WAL 事务缺少文件记录 ({op})，已保留现场等待人工检查",
        }

    states: list[dict[str, Any]] = []
    any_conflict = False

    for wf in wal_files:
        src_rel = str(wf.get("source_rel_path") or "")
        tgt_rel = str(wf.get("target_rel_path") or "")
        base_h = str(wf.get("base_hash") or "").upper()
        exp_h = str(wf.get("expected_sha256") or "").upper()
        bak_rel = str(wf.get("backup_rel_path") or "")

        src_abs, src_err = resolve_safe_relpath(vault_dir, src_rel) if src_rel else (None, "空源路径")
        tgt_abs, tgt_err = resolve_safe_relpath(vault_dir, tgt_rel) if tgt_rel else (None, "空目标路径")

        if src_err or tgt_err or src_abs is None or tgt_abs is None or (not base_h) or (not exp_h):
            states.append(
                {
                    "wf": wf,
                    "state": "conflict",
                    "src_state": "invalid",
                    "tgt_state": "invalid",
                    "tgt_abs": tgt_abs,
                    "src_abs": src_abs,
                    "tgt_hash": "",
                    "src_hash": "",
                    "bak_rel": bak_rel,
                }
            )
            any_conflict = True
            continue

        tgt_exists = tgt_abs.is_file()
        src_exists = src_abs.is_file()
        tgt_hash = sha256_file(tgt_abs) if tgt_exists else ""
        src_hash = sha256_file(src_abs) if src_exists else ""

        if src_rel != tgt_rel:
            if not src_exists:
                src_state = "missing"
            elif src_hash == base_h:
                src_state = "base"
            else:
                src_state = "modified"

            if not tgt_exists:
                tgt_state = "missing"
            elif tgt_hash == exp_h:
                tgt_state = "expected"
            else:
                tgt_state = "modified"

            if src_state == "modified" or tgt_state == "modified":
                st = "conflict"
                any_conflict = True
            elif src_state == "missing" and tgt_state == "missing":
                st = "conflict"
                any_conflict = True
            elif src_state == "base" and tgt_state == "missing":
                st = "base"
            elif src_state == "base" and tgt_state == "expected":
                st = "both_clean"
            elif src_state == "missing" and tgt_state == "expected":
                st = "expected"
            else:
                st = "conflict"
                any_conflict = True
        else:
            if not tgt_exists:
                tgt_state = "missing"
            elif tgt_hash == exp_h:
                tgt_state = "expected"
            elif tgt_hash == base_h:
                tgt_state = "base"
            else:
                tgt_state = "modified"
            src_state = tgt_state

            if tgt_state == "expected":
                st = "expected"
            elif tgt_state == "base":
                st = "base"
            else:
                st = "conflict"
                any_conflict = True

        states.append(
            {
                "wf": wf,
                "state": st,
                "src_state": src_state,
                "tgt_state": tgt_state,
                "tgt_abs": tgt_abs,
                "src_abs": src_abs,
                "tgt_hash": tgt_hash,
                "src_hash": src_hash,
                "bak_rel": bak_rel,
            }
        )

    if any_conflict:
        return {
            "ok": False,
            "reason": "recovery_conflict",
            "actions": actions,
            "conflict": {
                "operation": op,
                "stage": stage,
                "id": wal.get("id"),
                "files": [
                    {
                        "id": s["wf"]["id"],
                        "source_rel_path": s["wf"].get("source_rel_path"),
                        "target_rel_path": s["wf"]["target_rel_path"],
                        "state": s["state"],
                        "source_state": s["src_state"],
                        "target_state": s["tgt_state"],
                        "actual_source_hash": s["src_hash"],
                        "actual_target_hash": s["tgt_hash"],
                        "expected_sha256": s["wf"]["expected_sha256"],
                        "base_hash": s["wf"]["base_hash"],
                        "backup_rel_path": s["bak_rel"],
                    }
                    for s in states
                ],
            },
            "message": f"多文件事务恢复冲突 ({op}): 源文件或目标文件存在未预期修改或异常缺失，已保留 WAL、备份与全部磁盘内容",
        }

    can_forward = (stage != "rolling_back") and all(s["state"] in ("expected", "both_clean") for s in states)

    if can_forward:
        # All target files already hold confirmed bytes and no source file has third-party edits -> finish forward cleanly
        if op == "rename_entry":
            old_rel = str(wal.get("old_rel_path") or "")
            new_rel = str(wal.get("new_rel_path") or "")
            if old_rel and new_rel and old_rel != new_rel:
                old_abs, old_err = resolve_safe_relpath(vault_dir, old_rel)
                if old_err is None and old_abs is not None:
                    old_abs.unlink(missing_ok=True)
            reg_entry = next((e for e in reg.get("entries", []) if e.get("id") == wal.get("id")), None)
            if reg_entry is not None:
                reg_entry["vault_rel_path"] = new_rel
                reg_entry["updated_at"] = dt.date.today().isoformat()
        else:
            today = dt.date.today().isoformat()
            changed_ids = {str(wf["id"]) for wf in wal_files}
            for reg_e in reg.get("entries", []):
                if reg_e.get("id") in changed_ids:
                    reg_e["updated_at"] = today
        _save_registry(reg_path, reg)
        post_val = validate_pkb(root)
        if post_val["error_count"] > 0:
            if reg_backup:
                atomic_write_bytes(reg_path, reg_backup)
            return {
                "ok": False,
                "reason": "recovery_validation_failed",
                "actions": actions,
                "issues": [i for i in post_val["issues"] if i["level"] == "ERROR"],
                "message": "多文件补齐提交后全库校验存在 ERROR，已保留 WAL 现场",
            }
        _mark_preview_recovered(root, wal)
        wal["stage"] = "registry_updated"
        write_wal(root, wal)
        actions.append(f"多文件目标已全量就绪，完成账本同步 ({op})")
        return None

    # Pre-check ALL backups before touching ANY file on disk during rollback
    rollback_payloads: list[tuple[dict[str, Any], bytes]] = []
    backup_errors: list[dict[str, Any]] = []
    for s in states:
        wf = s["wf"]
        bak_rel = str(wf.get("backup_rel_path") or "")
        bak_abs, bak_err = resolve_safe_relpath(root_resolved, bak_rel) if bak_rel else (None, "空备份路径")
        if bak_err or bak_abs is None or not bak_abs.is_file():
            backup_errors.append(
                {
                    "id": wf.get("id"),
                    "backup_rel_path": bak_rel,
                    "error": bak_err or "backup_missing",
                }
            )
            continue
        bak_bytes = bak_abs.read_bytes()
        bak_hash = hashlib.sha256(bak_bytes).hexdigest().upper()
        exp_base_hash = str(wf.get("base_hash") or "").upper()
        if bak_hash != exp_base_hash:
            backup_errors.append(
                {
                    "id": wf.get("id"),
                    "backup_rel_path": bak_rel,
                    "error": "backup_hash_mismatch",
                    "actual_backup_hash": bak_hash,
                    "expected_base_hash": exp_base_hash,
                }
            )
            continue
        rollback_payloads.append((s, bak_bytes))

    if backup_errors:
        return {
            "ok": False,
            "reason": "recovery_backup_corrupted",
            "actions": actions,
            "backup_errors": backup_errors,
            "message": f"需要回滚 ({op}) 但备份缺失或哈希不匹配，已在修改任何文件前停止并保留现场",
        }

    # Record rolling_back stage before modifying files so interrupted rollbacks stay in rollback direction
    if stage != "rolling_back":
        wal["stage"] = "rolling_back"
        write_wal(root, wal)

    # Restore source files FIRST, then remove new target files when source_rel_path != target_rel_path
    for idx, (s, bak_bytes) in enumerate(rollback_payloads):
        wf = s["wf"]
        exp_base_hash = str(wf.get("base_hash") or "").upper()
        src_abs = s["src_abs"]
        tgt_abs = s["tgt_abs"]
        if (not src_abs.is_file()) or (sha256_file(src_abs) != exp_base_hash):
            atomic_write_bytes(src_abs, bak_bytes)
        if wf["source_rel_path"] != wf["target_rel_path"]:
            tgt_abs.unlink(missing_ok=True)
        if idx == 0 and _during_rollback_hook is not None:
            _during_rollback_hook()

    if op == "rename_entry":
        reg_entry = next((e for e in reg.get("entries", []) if e.get("id") == wal.get("id")), None)
        if reg_entry is not None and wal.get("old_rel_path"):
            reg_entry["vault_rel_path"] = wal["old_rel_path"]
            _save_registry(reg_path, reg)

    wal["stage"] = "rolled_back"
    write_wal(root, wal)
    actions.append(f"检测到部分写入或待回滚的 {op} 事务，已从已校验备份全量安全回滚")
    return None


def recover_pkb(
    root: Path,
    *,
    void_stale_reserved: bool = False,
    _before_recover_index_hook: Callable[[], None] | None = None,
    _during_rollback_hook: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Recover from interrupted publish/write transactions with 3-way hash verification."""
    root = root.resolve()
    vault_dir = root / "vault"
    actions: list[str] = []

    with WriteLock(root, owner="recover"):
        cleaned_tmps = cleanup_orphaned_publish_tmps(root)
        if cleaned_tmps:
            actions.append(f"清理孤立受控临时文件: {', '.join(cleaned_tmps)}")

        wal = read_wal(root)
        reg_path, reg = _load_registry(root)

        if wal is not None:
            stage = str(wal.get("stage") or "")
            op = str(wal.get("operation") or "")
            eid = str(wal.get("id") or "")
            actions.append(f"发现未完成 WAL 事务 (tx_id={wal.get('tx_id')}, op={op}, id={eid}, stage={stage})")

            if op in ("multi_update", "rename_entry"):
                err_res = _recover_multi_file_wal(
                    root,
                    wal,
                    reg_path,
                    reg,
                    actions,
                    _during_rollback_hook=_during_rollback_hook,
                )
                if err_res is not None:
                    return err_res
            else:
                target_rel = str(wal.get("target_rel_path") or "")
                base_hash = str(wal.get("base_hash") or "").upper()
                expected_hash = str(wal.get("expected_sha256") or "").upper()
                backup_rel = str(wal.get("backup_rel_path") or "")

                target_abs, path_err = resolve_safe_relpath(vault_dir, target_rel) if target_rel else (None, "空路径")
                exists = bool(target_abs is not None and target_abs.is_file())
                actual_hash = sha256_file(target_abs) if (exists and target_abs is not None) else ""

                if path_err or not expected_hash:
                    return {
                        "ok": False,
                        "reason": "recovery_conflict",
                        "actions": actions,
                        "message": f"WAL 信息不完整或路径异常，已保留全部恢复证据: {path_err or 'missing expected_sha256'}",
                    }

                # 3-way hash decision matrix (works identically even if WAL stayed at 'started')
                if exists and actual_hash == expected_hash:
                    entry = next((e for e in reg.get("entries", []) if e.get("id") == eid), None)
                    if entry is None:
                        return {
                            "ok": False,
                            "reason": "recovery_conflict",
                            "actions": actions,
                            "message": f"磁盘内容与预期提交一致，但账本缺失 {eid}，已保留现场待人工检查",
                        }
                    reg_backup = reg_path.read_bytes() if reg_path.is_file() else b""
                    payload = wal.get("registry_payload") or {"status": "active", "vault_rel_path": target_rel, "updated_at": dt.date.today().isoformat()}
                    for k, v in payload.items():
                        entry[k] = v
                    _save_registry(reg_path, reg)

                    post_val = validate_pkb(root)
                    if post_val["error_count"] > 0:
                        if reg_backup:
                            atomic_write_text(reg_path, reg_backup.decode("utf-8"))
                        return {
                            "ok": False,
                            "reason": "recovery_validation_failed",
                            "actions": actions,
                            "issues": [i for i in post_val["issues"] if i["level"] == "ERROR"],
                            "message": "补齐账本后全库校验仍存在 ERROR，已保留 WAL 现场并停止提交",
                        }
                    _mark_preview_recovered(root, wal)
                    wal["stage"] = "registry_updated"
                    write_wal(root, wal)
                    actions.append(f"核对磁盘 SHA-256 与预期一致，补齐账本提交 ({eid} -> active)")

                elif op == "create" and (not exists) and stage == "started":
                    wal["stage"] = "rolled_back"
                    write_wal(root, wal)
                    actions.append(f"核对新建目标尚不存在且 WAL 为 started，确认未落盘，保留预占编号 {eid}")

                elif op == "update" and exists and actual_hash == base_hash and stage == "started":
                    wal["stage"] = "rolled_back"
                    write_wal(root, wal)
                    actions.append("核对更新目标仍为原始 base_hash 且 WAL 为 started，确认尚未替换，保留原文件与备份")

                else:
                    return {
                        "ok": False,
                        "reason": "recovery_conflict",
                        "actions": actions,
                        "conflict": {
                            "id": eid,
                            "operation": op,
                            "stage": stage,
                            "target_rel_path": target_rel,
                            "target_exists": exists,
                            "base_hash": base_hash,
                            "expected_sha256": expected_hash,
                            "actual_disk_hash": actual_hash,
                            "backup_rel_path": backup_rel,
                        },
                        "message": (
                            f"恢复冲突 ({eid}): 磁盘文件当前哈希 ({actual_hash or 'MISSING'}) 既不匹配预期提交 "
                            f"({expected_hash}) 也不匹配原始版本 ({base_hash or 'NONE'})；已中止自动提交并完整保留 WAL、备份与磁盘现状"
                        ),
                    }

        # Inspect any leftover reserved entries
        stale_reserved: list[str] = []
        changed_voided = False
        for entry in reg.get("entries", []):
            if entry.get("status") == "reserved":
                eid = entry["id"]
                stale_reserved.append(eid)
                if void_stale_reserved:
                    tpath = vault_dir / str(entry.get("vault_rel_path") or "")
                    if not tpath.is_file():
                        entry["status"] = "voided"
                        entry["void_reason"] = "recovered_stale_reserved"
                        entry["voided_at"] = dt.datetime.now().isoformat(timespec="seconds")
                        actions.append(f"将未落盘预占编号作废: {eid}")
                        changed_voided = True
        if changed_voided:
            _save_registry(reg_path, reg)

        freshness = check_index_freshness(root)
        if not freshness["fresh"] or wal is not None or changed_voided or cleaned_tmps:
            if _before_recover_index_hook is not None:
                _before_recover_index_hook()
            bld = build_index(root, _allow_with_wal=True)
            if not bld.get("ok"):
                # Keep WAL intact so subsequent recover can safely resume!
                return {
                    "ok": False,
                    "actions": actions,
                    "stale_reserved": stale_reserved,
                    "build_result": bld,
                    "message": "恢复清理后重建索引失败（已保留 WAL 现场，修复错误或重试 recover 即可恢复）",
                }
            if wal is not None:
                clear_wal(root)
                actions.append("索引重建成功，已安全清除 WAL 进度单")
            actions.append("已原子重建 INDEX.tsv 与 index-state.json")
            index_sha = bld.get("index_sha256")
            already_clean = False
        else:
            actions.append("当前无待恢复事务且索引已一致，未执行多余修改")
            index_sha = json.loads((root / ".pkb" / "index-state.json").read_text(encoding="utf-8")).get("index_sha256")
            already_clean = True

    return {
        "ok": True,
        "already_clean": already_clean,
        "actions": actions,
        "cleaned_tmps": cleaned_tmps,
        "stale_reserved": stale_reserved,
        "index_sha256": index_sha,
        "message": "恢复完成，索引与账本已保持一致",
    }


def migrate_registry(root: Path, *, apply: bool = False) -> dict[str, Any]:
    """Preview (or apply with backup) adding raw_hash_role to legacy registry entries."""
    root = root.resolve()
    raw_dir = root / "raw"

    def _compute_plan(reg: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
        plan: list[dict[str, Any]] = []
        errors: list[str] = []
        for entry in reg.get("entries", []):
            eid = str(entry.get("id") or "")
            r_hash = str(entry.get("raw_sha256") or "").strip().upper()
            r_target = str(entry.get("raw_hash_target") or "").strip()
            r_role = str(entry.get("raw_hash_role") or "").strip()
            if not r_hash or r_role:
                continue
            if not r_target:
                errors.append(f"{eid}: 有 raw_sha256 但缺少 raw_hash_target，无法推断角色")
                continue
            target_abs, perr = resolve_safe_relpath(raw_dir, r_target)
            if perr or target_abs is None or not target_abs.is_file():
                errors.append(f"{eid}: 目标文件缺失或越界 ({r_target})")
                continue
            actual_sha = sha256_file(target_abs)
            if actual_sha != r_hash:
                errors.append(f"{eid}: 文件 {r_target} 实测 SHA-256 ({actual_sha}) 与账本 ({r_hash}) 不符")
                continue
            inferred_role, reason = _infer_hash_role(entry)
            plan.append(
                {
                    "id": eid,
                    "type": entry.get("type"),
                    "raw_hash_target": r_target,
                    "verified_sha256": actual_sha,
                    "proposed_raw_hash_role": inferred_role,
                    "reason": reason,
                }
            )
        return plan, errors

    if not apply:
        reg_path, reg = _load_registry(root)
        plan, errors = _compute_plan(reg)
        return {
            "ok": len(errors) == 0,
            "mode": "preview_only",
            "registry_path": str(reg_path),
            "changes": plan,
            "errors": errors,
            "message": f"只读预览完成：拟补充 {len(plan)} 条 raw_hash_role，错误 {len(errors)} 条（未改动任何文件）",
        }

    with WriteLock(root, owner="migrate-registry") as lock:
        pending = _check_pending_wal(root)
        if pending is not None:
            return pending
        cleanup_orphaned_publish_tmps(root)
        reg_path, reg = _load_registry(root)
        plan, errors = _compute_plan(reg)
        if errors:
            return {
                "ok": False,
                "mode": "apply",
                "changes": plan,
                "errors": errors,
                "message": "核对物理文件失败，已中止迁移，原账本未改动",
            }
        backup_dir = root / "work" / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True)
        ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        backup_path = backup_dir / f"{ts}-{lock.tx_id}-id-registry.json.bak"
        backup_path.write_bytes(reg_path.read_bytes())

        role_by_id = {item["id"]: item["proposed_raw_hash_role"] for item in plan}
        for entry in reg.get("entries", []):
            eid = str(entry.get("id") or "")
            if eid in role_by_id:
                entry["raw_hash_role"] = role_by_id[eid]
        reg["schema_version"] = "0.5-03b"
        _save_registry(reg_path, reg)
        val = validate_pkb(root)

    return {
        "ok": val["error_count"] == 0,
        "mode": "apply",
        "backup_path": str(backup_path),
        "migrated_count": len(plan),
        "changes": plan,
        "post_validate": {
            "error_count": val["error_count"],
            "warning_count": val["warning_count"],
            "info_count": val["info_count"],
        },
        "message": f"账本迁移完成，已备份原账本并消除 {len(plan)} 条角色缺失警告",
    }
