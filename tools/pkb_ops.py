"""Controlled impact analysis, review clearing, and safe rename/move operations for PKB (V0.5 + 03-C).

All write-preparing and applying operations strictly reuse WriteLock, WAL, preview/confirm,
base_hash guards, backups, and post-write full validation.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
from collections import deque
from pathlib import Path
from typing import Any, Callable

import yaml

from pkb_core import (
    FRONTMATTER_RE,
    ID_RE,
    TYPE_DIR_MAP,
    WIKILINK_RE,
    build_index,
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
    write_wal,
)
from pkb_write import (
    _check_pending_wal,
    _load_registry,
    _sanitize_short_title,
    _save_registry,
    build_confirmation_manifest,
    compute_manifest_sha256,
    prepare_update,
)

REASON_ITEM_RE = re.compile(r"^\[((?:SRC|KNW|EXP)-\d{6}):\s*(.+?)\]$")


def update_note_frontmatter(raw_text: str, updater: Callable[[dict[str, Any]], dict[str, Any]]) -> bytes:
    """Update YAML frontmatter keys while preserving the Markdown body byte-for-byte."""
    m = FRONTMATTER_RE.match(raw_text)
    if not m:
        raise ValueError("笔记缺少合法的 YAML Frontmatter")
    meta = yaml.safe_load(m.group(1))
    if not isinstance(meta, dict):
        raise ValueError("YAML Frontmatter 顶层须为字典")
    new_meta = updater(dict(meta))
    yaml_str = yaml.safe_dump(new_meta, allow_unicode=True, sort_keys=False, default_flow_style=None).strip()
    body_part = raw_text[m.end() :]
    return f"---\n{yaml_str}\n---\n{body_part}".encode("utf-8")


def parse_review_reasons(existing: str) -> tuple[dict[str, str], list[str]]:
    """Parse existing review_reason string into (ordered_id_map, freeform_items)."""
    id_map: dict[str, str] = {}
    freeform: list[str] = []
    if not existing or not existing.strip():
        return id_map, freeform
    for part in existing.split(";"):
        item = part.strip()
        if not item:
            continue
        m = REASON_ITEM_RE.match(item)
        if m:
            id_map[m.group(1)] = m.group(2).strip()
        elif item not in freeform:
            freeform.append(item)
    return id_map, freeform


def format_review_reasons(id_map: dict[str, str], freeform: list[str]) -> str:
    parts = [f"[{uid}: {id_map[uid]}]" for uid in sorted(id_map)]
    parts.extend(freeform)
    return "; ".join(parts)


def merge_review_reasons(existing: str, additions: list[tuple[str, str]]) -> str:
    """Merge upstream review reasons deterministically with ID deduplication."""
    id_map, freeform = parse_review_reasons(existing)
    for uid, tag in additions:
        id_map[uid.strip().upper()] = tag.strip()
    return format_review_reasons(id_map, freeform)


def remove_review_reasons(
    existing: str,
    *,
    upstream_ids: list[str] | None = None,
    clear_all: bool = False,
) -> str:
    if clear_all:
        return ""
    id_map, freeform = parse_review_reasons(existing)
    for uid in upstream_ids or []:
        id_map.pop(uid.strip().upper(), None)
    return format_review_reasons(id_map, freeform)


def check_impact(
    root: Path,
    upstream_ids: list[str],
    *,
    depth: int = 1,
    custom_reason: str = "",
) -> dict[str, Any]:
    """Read-only impact analysis strictly along [依据]/[验证] formal dependency edges."""
    root = root.resolve()
    val = validate_pkb(root)
    if val["error_count"] > 0:
        return {
            "ok": False,
            "reason": "validation_failed",
            "issues": [i for i in val["issues"] if i["level"] == "ERROR"],
            "message": "资料库校验存在 ERROR，无法执行影响分析",
        }

    notes = val["notes"]
    by_id = {str(n.meta["id"]).strip(): n for n in notes}
    clean_ups: list[str] = []
    for raw_uid in upstream_ids:
        uid = raw_uid.strip().upper()
        if uid not in by_id:
            return {"ok": False, "reason": "upstream_not_found", "message": f"未找到上游条目: {uid}"}
        if uid not in clean_ups:
            clean_ups.append(uid)

    # Reverse adjacency: upstream_id -> sorted list of direct downstream_ids
    rev_adj: dict[str, list[str]] = {nid: [] for nid in by_id}
    for n in notes:
        nid = str(n.meta["id"]).strip()
        for up_id in n.formal_dep_ids:
            if up_id in rev_adj and nid not in rev_adj[up_id]:
                rev_adj[up_id].append(nid)
    for k in rev_adj:
        rev_adj[k].sort()

    # Depth 1 (direct dependents) with merged review_reason preview
    direct_sources: dict[str, list[tuple[str, str]]] = {}
    for uid in clean_ups:
        up_note = by_id[uid]
        tag = custom_reason.strip() or str(up_note.meta.get("status") or "updated")
        for dn_id in rev_adj.get(uid, []):
            direct_sources.setdefault(dn_id, []).append((uid, tag))

    direct_dependents: list[dict[str, Any]] = []
    for dn_id in sorted(direct_sources):
        dn = by_id[dn_id]
        cur_req = bool(dn.meta.get("review_required"))
        cur_reason = str(dn.meta.get("review_reason") or "")
        proposed_reason = merge_review_reasons(cur_reason, direct_sources[dn_id])
        direct_dependents.append(
            {
                "id": dn_id,
                "type": dn.meta.get("type"),
                "title": dn.title,
                "current_status": dn.meta.get("status"),
                "current_review_required": cur_req,
                "current_review_reason": cur_reason,
                "triggered_by": [u for u, _ in sorted(direct_sources[dn_id])],
                "proposed_review_required": True,
                "proposed_review_reason": proposed_reason,
                "will_change": (not cur_req) or (cur_reason != proposed_reason),
                "rel_path": dn.rel_path,
            }
        )

    # Optional multi-layer read-only preview (never auto-marks layer >= 2)
    layers: list[dict[str, Any]] = []
    if depth > 1:
        visited = set(clean_ups)
        q: deque[tuple[str, int]] = deque((uid, 0) for uid in clean_ups)
        by_layer: dict[int, dict[str, list[str]]] = {}
        while q:
            cur_id, cur_d = q.popleft()
            if cur_d >= depth:
                continue
            for nxt in rev_adj.get(cur_id, []):
                by_layer.setdefault(cur_d + 1, {}).setdefault(nxt, []).append(cur_id)
                if nxt not in visited:
                    visited.add(nxt)
                    q.append((nxt, cur_d + 1))
        for lvl in sorted(by_layer):
            items = []
            for nid in sorted(by_layer[lvl]):
                n = by_id[nid]
                items.append(
                    {
                        "id": nid,
                        "title": n.title,
                        "current_status": n.meta.get("status"),
                        "via_layer_prev": sorted(set(by_layer[lvl][nid])),
                        "rel_path": n.rel_path,
                    }
                )
            layers.append({"layer": lvl, "preview_only": lvl > 1, "entries": items})

    return {
        "ok": True,
        "upstream_ids": clean_ups,
        "depth": depth,
        "direct_count": len(direct_dependents),
        "direct_dependents": direct_dependents,
        "layers": layers,
        "message": f"影响分析完成：共发现 {len(direct_dependents)} 个直接下游条目（仅分析，未写入）",
    }


def prepare_impact_mark(
    root: Path,
    upstream_ids: list[str],
    *,
    custom_reason: str = "",
) -> dict[str, Any]:
    """Generate a confirmed-required multi_update preview marking direct dependents review_required=true."""
    root = root.resolve()
    vault_dir = root / "vault"
    with WriteLock(root, owner="prepare-impact-mark") as lock:
        pending = _check_pending_wal(root)
        if pending is not None:
            return pending
        cleanup_orphaned_publish_tmps(root)

        analysis = check_impact(root, upstream_ids, depth=1, custom_reason=custom_reason)
        if not analysis["ok"]:
            return analysis

        targets = [d for d in analysis["direct_dependents"] if d["will_change"]]
        if not targets:
            return {
                "ok": True,
                "no_changes": True,
                "upstream_ids": analysis["upstream_ids"],
                "direct_count": analysis["direct_count"],
                "message": "所有直接下游条目均已包含最新复核标记与原因，无需重复写入",
            }

        today = dt.date.today().isoformat()
        preview_dir = root / "work" / "preview"
        preview_dir.mkdir(parents=True, exist_ok=True)
        tx_id = lock.tx_id
        preview_json_rel = f"work/preview/IMPACT-{tx_id}.preview.json"
        preview_json_abs = root / preview_json_rel

        files_meta: list[dict[str, Any]] = []
        for item in targets:
            dn_id = item["id"]
            rel = item["rel_path"]
            abs_p = vault_dir / rel
            orig_bytes = abs_p.read_bytes()
            base_hash = sha256_bytes(orig_bytes)
            orig_text = orig_bytes.decode("utf-8-sig")

            def _upd(meta: dict[str, Any], _reason: str = item["proposed_review_reason"]) -> dict[str, Any]:
                # Keep original status intact; only mark review_required + review_reason + updated
                meta["review_required"] = True
                meta["review_reason"] = _reason
                meta["updated"] = today
                return meta

            new_bytes = update_note_frontmatter(orig_text, _upd)
            pmd_rel = f"work/preview/IMPACT-{tx_id}-{dn_id}.preview.md"
            atomic_write_bytes(root / pmd_rel, new_bytes)
            files_meta.append(
                {
                    "id": dn_id,
                    "type": item["type"],
                    "target_rel_path": rel,
                    "preview_md_rel_path": pmd_rel,
                    "base_hash": base_hash,
                    "draft_sha256": sha256_bytes(new_bytes),
                }
            )

        pmeta = {
            "schema_version": "0.5-03c",
            "operation": "multi_update",
            "id": f"IMPACT-{tx_id}",
            "upstream_ids": analysis["upstream_ids"],
            "files": files_meta,
            "confirmed": False,
            "confirmed_manifest_sha256": "",
            "applied": False,
            "created_at": dt.datetime.now().isoformat(timespec="seconds"),
            "tx_id": tx_id,
        }
        atomic_write_text(preview_json_abs, json.dumps(pmeta, ensure_ascii=False, indent=2) + "\n")

    return {
        "ok": True,
        "no_changes": False,
        "upstream_ids": analysis["upstream_ids"],
        "file_count": len(files_meta),
        "files": files_meta,
        "preview_json": str(preview_json_abs),
        "message": f"已生成 {len(files_meta)} 个直接下游的待复核预览（未确认，尚未写入正式库）",
    }


def prepare_clear_review(
    root: Path,
    entry_id: str,
    *,
    upstream_ids: list[str] | None = None,
    clear_all: bool = False,
) -> dict[str, Any]:
    """Prepare an update preview clearing specific or all review_reasons on an entry."""
    root = root.resolve()
    eid = entry_id.strip().upper()
    if not clear_all and not upstream_ids:
        return {"ok": False, "reason": "missing_upstream_or_all", "message": "请指定 --upstream 或 --all"}

    _, reg = _load_registry(root)
    reg_entry = next((e for e in reg.get("entries", []) if e.get("id") == eid and e.get("status") == "active"), None)
    if reg_entry is None:
        return {"ok": False, "reason": "not_found", "message": f"未找到 active 状态的条目: {eid}"}

    target_abs = root / "vault" / reg_entry["vault_rel_path"]
    if not target_abs.is_file():
        return {"ok": False, "reason": "target_missing", "message": f"笔记文件不存在: {reg_entry['vault_rel_path']}"}

    orig_text = target_abs.read_text(encoding="utf-8-sig")
    today = dt.date.today().isoformat()

    def _upd(meta: dict[str, Any]) -> dict[str, Any]:
        cur_reason = str(meta.get("review_reason") or "")
        rem = remove_review_reasons(cur_reason, upstream_ids=upstream_ids, clear_all=clear_all)
        if rem:
            meta["review_required"] = True
            meta["review_reason"] = rem
        else:
            meta["review_required"] = False
            meta.pop("review_reason", None)
        meta["updated"] = today
        return meta

    new_text = update_note_frontmatter(orig_text, _upd).decode("utf-8")
    return prepare_update(root, entry_id=eid, new_content=new_text)


def _rewrite_wikilink_token(
    inner: str,
    *,
    old_stem: str,
    old_rel_no_ext: str,
    new_stem: str,
    new_rel_no_ext: str,
) -> tuple[str, bool]:
    """Rewrite a single [[...]] inner text if target matches old_stem or old_rel_no_ext."""
    if "|" in inner:
        left, alias_part = inner.split("|", 1)
        has_alias = True
    else:
        left, alias_part = inner, ""
        has_alias = False

    if "#" in left:
        target_part, heading_part = left.split("#", 1)
        has_heading = True
    else:
        target_part, heading_part = left, ""
        has_heading = False

    t_norm = target_part.strip().replace("\\", "/")
    t_no_ext = t_norm[:-3] if t_norm.endswith(".md") else t_norm
    had_ext = t_norm.endswith(".md")

    if t_no_ext == old_stem:
        replaced_base = new_stem
    elif t_no_ext == old_rel_no_ext:
        replaced_base = new_rel_no_ext
    else:
        return inner, False

    new_target = f"{replaced_base}.md" if had_ext else replaced_base
    new_left = f"{new_target}#{heading_part}" if has_heading else new_target
    new_inner = f"{new_left}|{alias_part}" if has_alias else new_left
    return new_inner, new_inner != inner


def _rewrite_text_segment_wikilinks(
    segment: str,
    *,
    old_stem: str,
    old_rel_no_ext: str,
    new_stem: str,
    new_rel_no_ext: str,
) -> tuple[str, int]:
    count = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal count
        new_inner, changed = _rewrite_wikilink_token(
            m.group(1),
            old_stem=old_stem,
            old_rel_no_ext=old_rel_no_ext,
            new_stem=new_stem,
            new_rel_no_ext=new_rel_no_ext,
        )
        if changed:
            count += 1
        return f"[[{new_inner}]]"

    return WIKILINK_RE.sub(_repl, segment), count


def _rewrite_non_code_wikilinks(
    body: str,
    *,
    old_stem: str,
    old_rel_no_ext: str,
    new_stem: str,
    new_rel_no_ext: str,
) -> tuple[str, int]:
    """Rewrite [[...]] in Markdown body while strictly skipping fenced and inline code."""
    token_re = re.compile(r"(```.*?```|`[^`\r\n]+`)", re.DOTALL)
    out: list[str] = []
    pos = 0
    total = 0
    for m in token_re.finditer(body):
        plain = body[pos : m.start()]
        rewritten, cnt = _rewrite_text_segment_wikilinks(
            plain,
            old_stem=old_stem,
            old_rel_no_ext=old_rel_no_ext,
            new_stem=new_stem,
            new_rel_no_ext=new_rel_no_ext,
        )
        total += cnt
        out.append(rewritten)
        out.append(m.group(0))  # untouched code block / inline code
        pos = m.end()
    tail, cnt = _rewrite_text_segment_wikilinks(
        body[pos:],
        old_stem=old_stem,
        old_rel_no_ext=old_rel_no_ext,
        new_stem=new_stem,
        new_rel_no_ext=new_rel_no_ext,
    )
    total += cnt
    out.append(tail)
    return "".join(out), total


def rewrite_wikilinks_safely(
    raw_text: str,
    *,
    old_stem: str,
    old_rel_no_ext: str,
    new_stem: str,
    new_rel_no_ext: str,
) -> tuple[str, int]:
    """Safely rewrite wikilinks in frontmatter (superseded_by) and non-code body."""
    m = FRONTMATTER_RE.match(raw_text)
    if not m:
        return _rewrite_non_code_wikilinks(
            raw_text,
            old_stem=old_stem,
            old_rel_no_ext=old_rel_no_ext,
            new_stem=new_stem,
            new_rel_no_ext=new_rel_no_ext,
        )

    fm_raw = m.group(1)
    body = raw_text[m.end() :]
    meta = yaml.safe_load(fm_raw)
    fm_changes = 0
    if isinstance(meta, dict) and isinstance(meta.get("superseded_by"), str):
        rewritten_sup, cnt = _rewrite_text_segment_wikilinks(
            meta["superseded_by"],
            old_stem=old_stem,
            old_rel_no_ext=old_rel_no_ext,
            new_stem=new_stem,
            new_rel_no_ext=new_rel_no_ext,
        )
        if cnt > 0:
            meta["superseded_by"] = rewritten_sup
            fm_changes = cnt

    new_body, body_changes = _rewrite_non_code_wikilinks(
        body,
        old_stem=old_stem,
        old_rel_no_ext=old_rel_no_ext,
        new_stem=new_stem,
        new_rel_no_ext=new_rel_no_ext,
    )
    if fm_changes == 0 and body_changes == 0:
        return raw_text, 0
    if fm_changes > 0:
        yaml_str = yaml.safe_dump(meta, allow_unicode=True, sort_keys=False, default_flow_style=None).strip()
        fm_block = f"---\n{yaml_str}\n---\n"
    else:
        fm_block = raw_text[: m.end()]
    return fm_block + new_body, fm_changes + body_changes


def prepare_rename(
    root: Path,
    *,
    entry_id: str,
    new_title: str = "",
    new_subdir: str | None = None,
) -> dict[str, Any]:
    """Generate a preview for renaming short title and/or moving subdir within same type root."""
    root = root.resolve()
    vault_dir = root / "vault"
    eid = entry_id.strip().upper()

    with WriteLock(root, owner="prepare-rename") as lock:
        pending = _check_pending_wal(root)
        if pending is not None:
            return pending
        cleanup_orphaned_publish_tmps(root)

        _, reg = _load_registry(root)
        reg_entry = next((e for e in reg.get("entries", []) if e.get("id") == eid and e.get("status") == "active"), None)
        if reg_entry is None:
            return {"ok": False, "reason": "not_found", "message": f"未找到 active 状态的条目: {eid}"}

        ntype = str(reg_entry["type"])
        type_root_dir, _ = TYPE_DIR_MAP[ntype]
        old_rel = str(reg_entry["vault_rel_path"]).replace("\\", "/")
        old_abs = vault_dir / old_rel
        old_stem = old_abs.stem
        old_rel_no_ext = old_rel[:-3] if old_rel.endswith(".md") else old_rel

        # Determine new short title (keeping permanent ID prefix invariant)
        if new_title.strip():
            clean_short = _sanitize_short_title(new_title)
            if not clean_short:
                return {"ok": False, "reason": "invalid_title", "message": "新短标题不能为空或全为非法字符"}
            new_stem = f"{eid}-{clean_short}"
        else:
            new_stem = old_stem

        # Determine destination directory strictly inside same type root
        type_root_abs = (vault_dir / type_root_dir).resolve()
        if new_subdir is not None:
            sub_clean = new_subdir.strip().replace("\\", "/").strip("/")
            dest_rel = f"{type_root_dir}/{sub_clean}/{new_stem}.md" if sub_clean else f"{type_root_dir}/{new_stem}.md"
        else:
            old_parent_rel = Path(old_rel).parent.as_posix()
            dest_rel = f"{old_parent_rel}/{new_stem}.md"

        dest_abs, path_err = resolve_safe_relpath(vault_dir, dest_rel)
        if path_err or dest_abs is None:
            return {"ok": False, "reason": "unsafe_target_path", "message": f"目标路径越界或不合法: {path_err}"}
        if not dest_abs.is_relative_to(type_root_abs):
            return {
                "ok": False,
                "reason": "unsafe_target_path",
                "message": f"禁止跨类型或越界移动：'{dest_rel}' 不在 '{type_root_dir}/' 内",
            }
        if dest_rel == old_rel:
            return {"ok": False, "reason": "no_change", "message": "目标路径与原路径完全一致，无需改名"}
        if dest_abs.exists():
            return {"ok": False, "reason": "target_already_exists", "message": f"目标文件名冲突，已存在: {dest_rel}"}

        val = validate_pkb(root)
        if val["error_count"] > 0:
            return {
                "ok": False,
                "reason": "validation_failed",
                "issues": [i for i in val["issues"] if i["level"] == "ERROR"],
                "message": "改名前全库校验存在 ERROR，请先修复再改名",
            }

        new_rel_no_ext = dest_rel[:-3] if dest_rel.endswith(".md") else dest_rel

        # Scan all formal notes for affected wikilinks + update renamed file's own content if title/self-links changed
        preview_dir = root / "work" / "preview"
        preview_dir.mkdir(parents=True, exist_ok=True)
        tx_id = lock.tx_id
        files_meta: list[dict[str, Any]] = []

        # 1. Renamed note itself (rewrite any self-links; optionally keep existing body/H1)
        src_bytes = old_abs.read_bytes()
        src_base_hash = sha256_bytes(src_bytes)
        src_text = src_bytes.decode("utf-8-sig")
        new_src_text, self_link_cnt = rewrite_wikilinks_safely(
            src_text,
            old_stem=old_stem,
            old_rel_no_ext=old_rel_no_ext,
            new_stem=new_stem,
            new_rel_no_ext=new_rel_no_ext,
        )
        src_pmd_rel = f"work/preview/RENAME-{tx_id}-{eid}.preview.md"
        src_new_bytes = new_src_text.encode("utf-8")
        atomic_write_bytes(root / src_pmd_rel, src_new_bytes)
        files_meta.append(
            {
                "role": "renamed_entry",
                "id": eid,
                "type": ntype,
                "source_rel_path": old_rel,
                "target_rel_path": dest_rel,
                "preview_md_rel_path": src_pmd_rel,
                "base_hash": src_base_hash,
                "draft_sha256": sha256_bytes(src_new_bytes),
                "rewritten_links": self_link_cnt,
            }
        )

        # 2. Referencing notes whose wikilinks are impacted
        affected_refs: list[dict[str, Any]] = []
        for pn in val["notes"]:
            if pn.rel_path == old_rel:
                continue
            p_bytes = pn.abs_path.read_bytes()
            p_text = p_bytes.decode("utf-8-sig")
            rewritten_text, cnt = rewrite_wikilinks_safely(
                p_text,
                old_stem=old_stem,
                old_rel_no_ext=old_rel_no_ext,
                new_stem=new_stem,
                new_rel_no_ext=new_rel_no_ext,
            )
            if cnt > 0:
                ref_id = str(pn.meta["id"]).strip()
                ref_pmd_rel = f"work/preview/RENAME-{tx_id}-{ref_id}.preview.md"
                ref_new_bytes = rewritten_text.encode("utf-8")
                atomic_write_bytes(root / ref_pmd_rel, ref_new_bytes)
                files_meta.append(
                    {
                        "role": "referencing_note",
                        "id": ref_id,
                        "type": str(pn.meta["type"]),
                        "source_rel_path": pn.rel_path,
                        "target_rel_path": pn.rel_path,
                        "preview_md_rel_path": ref_pmd_rel,
                        "base_hash": sha256_bytes(p_bytes),
                        "draft_sha256": sha256_bytes(ref_new_bytes),
                        "rewritten_links": cnt,
                    }
                )
                affected_refs.append({"id": ref_id, "rel_path": pn.rel_path, "rewritten_links": cnt})

        preview_json_rel = f"work/preview/RENAME-{tx_id}-{eid}.preview.json"
        preview_json_abs = root / preview_json_rel
        pmeta = {
            "schema_version": "0.5-03c",
            "operation": "rename_entry",
            "id": eid,
            "type": ntype,
            "old_rel_path": old_rel,
            "new_rel_path": dest_rel,
            "files": files_meta,
            "confirmed": False,
            "confirmed_manifest_sha256": "",
            "applied": False,
            "created_at": dt.datetime.now().isoformat(timespec="seconds"),
            "tx_id": tx_id,
        }
        atomic_write_text(preview_json_abs, json.dumps(pmeta, ensure_ascii=False, indent=2) + "\n")

    return {
        "ok": True,
        "id": eid,
        "old_rel_path": old_rel,
        "new_rel_path": dest_rel,
        "affected_ref_count": len(affected_refs),
        "affected_refs": affected_refs,
        "preview_json": str(preview_json_abs),
        "message": f"已生成受控改名预览：{old_rel} -> {dest_rel}（影响 {len(affected_refs)} 篇引用笔记，待确认）",
    }


def apply_multi_preview(
    root: Path,
    pjson: Path,
    pmeta: dict[str, Any],
    *,
    _after_first_file_hook: Callable[[], None] | None = None,
    _after_registry_update_hook: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Execute confirmed multi_update or rename_entry transaction safely with backups & WAL."""
    root = root.resolve()
    vault_dir = root / "vault"
    op = str(pmeta.get("operation") or "")
    files_spec = pmeta.get("files") or []
    if not files_spec:
        return {"ok": False, "reason": "empty_preview_files", "message": "多文件预览单缺少 files 清单"}

    with WriteLock(root, owner=f"apply-{op}") as lock:
        pending = _check_pending_wal(root)
        if pending is not None:
            return pending
        cleanup_orphaned_publish_tmps(root)

        if pmeta.get("applied"):
            return {"ok": False, "reason": "already_applied", "message": f"预览 {pmeta.get('id')} 已执行，禁止重复提交"}
        if not pmeta.get("confirmed"):
            return {"ok": False, "reason": "preview_not_confirmed", "message": "预览尚未经过确认，拒绝执行"}

        # 1. Single-read all preview bytes and verify manifest
        loaded_files: list[dict[str, Any]] = []
        manifest_files_input: list[dict[str, Any]] = []
        for fspec in files_spec:
            pmd_rel = str(fspec.get("preview_md_rel_path") or "")
            pmd_abs, perr = resolve_safe_relpath(root, pmd_rel)
            if perr or pmd_abs is None or not pmd_abs.is_file():
                return {"ok": False, "reason": "preview_md_missing", "message": f"预览正文缺失或越界: {pmd_rel}"}
            draft_bytes = pmd_abs.read_bytes()
            draft_sha = sha256_bytes(draft_bytes)
            fcopy = dict(fspec)
            fcopy["preview_md_sha256"] = draft_sha
            manifest_files_input.append(fcopy)
            loaded_files.append({"spec": fspec, "draft_bytes": draft_bytes, "draft_sha": draft_sha})

        recorded_msha = str(pmeta.get("confirmed_manifest_sha256") or "")
        current_msha = compute_manifest_sha256(build_confirmation_manifest(pmeta, "", files_override=manifest_files_input))
        if not recorded_msha or current_msha != recorded_msha:
            return {
                "ok": False,
                "reason": "confirmation_manifest_mismatch",
                "message": "确认后的操作清单发生变更，拒绝执行；请重新确认",
            }

        # 2. Verify every target path safety & base_hash before any disk write
        reg_path, reg = _load_registry(root)
        reg_bytes_backup = reg_path.read_bytes() if reg_path.is_file() else b""
        tx_id = lock.tx_id

        wal_files: list[dict[str, Any]] = []
        for entry in loaded_files:
            fspec = entry["spec"]
            fid = str(fspec.get("id") or "")
            ftype = str(fspec.get("type") or "")
            if ftype not in TYPE_DIR_MAP:
                return {"ok": False, "reason": "invalid_type", "message": f"无效条目类型: {ftype}"}
            type_root_dir, expected_prefix = TYPE_DIR_MAP[ftype]

            src_rel = str(fspec.get("source_rel_path") or fspec.get("target_rel_path") or "").replace("\\", "/")
            tgt_rel = str(fspec.get("target_rel_path") or "").replace("\\", "/")

            src_abs, serr = resolve_safe_relpath(vault_dir, src_rel)
            tgt_abs, terr = resolve_safe_relpath(vault_dir, tgt_rel)
            if serr or terr or src_abs is None or tgt_abs is None:
                return {"ok": False, "reason": "unsafe_target_path", "message": f"路径越界或不合法: {serr or terr}"}
            if not tgt_abs.is_relative_to((vault_dir / type_root_dir).resolve()):
                return {"ok": False, "reason": "unsafe_target_path", "message": f"目标路径不在 {type_root_dir}/ 内: {tgt_rel}"}
            if not tgt_abs.stem.startswith(fid + "-") or not fid.startswith(expected_prefix + "-"):
                return {"ok": False, "reason": "filename_id_mismatch", "message": f"目标文件名与 ID {fid} 不匹配"}
            if not src_abs.is_file():
                return {"ok": False, "reason": "target_missing", "message": f"源文件缺失: {src_rel}"}

            # If target path differs from source path (rename/move), destination must not exist
            if src_rel != tgt_rel and tgt_abs.exists():
                return {"ok": False, "reason": "target_already_exists", "message": f"目标文件已存在，拒绝覆盖: {tgt_rel}"}

            disk_hash = sha256_file(src_abs)
            if disk_hash != str(fspec.get("base_hash") or ""):
                return {
                    "ok": False,
                    "reason": "base_hash_conflict",
                    "file": src_rel,
                    "expected_base_hash": fspec.get("base_hash"),
                    "actual_disk_hash": disk_hash,
                    "message": f"检测到 {src_rel} 在预览后被人工修改 (base_hash 冲突)，已中止全部操作",
                }

            entry["src_rel"] = src_rel
            entry["tgt_rel"] = tgt_rel
            entry["src_abs"] = src_abs
            entry["tgt_abs"] = tgt_abs
            entry["old_bytes"] = src_abs.read_bytes()

        # 3. Backup all affected files before modifying anything
        ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        backup_dir = root / "work" / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True)

        for entry in loaded_files:
            src_abs = entry["src_abs"]
            bak_name = f"{ts}-{tx_id}-{src_abs.name}.bak.md"
            (backup_dir / bak_name).write_bytes(entry["old_bytes"])
            bak_rel = f"work/backups/{bak_name}"
            entry["backup_rel"] = bak_rel
            wal_files.append(
                {
                    "id": entry["spec"]["id"],
                    "role": entry["spec"].get("role", "update"),
                    "source_rel_path": entry["src_rel"],
                    "target_rel_path": entry["tgt_rel"],
                    "base_hash": entry["spec"]["base_hash"],
                    "expected_sha256": entry["draft_sha"],
                    "backup_rel_path": bak_rel,
                }
            )

        wal_data: dict[str, Any] = {
            "schema_version": "0.5-03c",
            "tx_id": tx_id,
            "operation": op,
            "id": str(pmeta.get("id") or ""),
            "old_rel_path": str(pmeta.get("old_rel_path") or ""),
            "new_rel_path": str(pmeta.get("new_rel_path") or ""),
            "preview_json_rel_path": str(pjson.relative_to(root).as_posix()) if pjson.is_relative_to(root) else str(pjson),
            "files": wal_files,
            "stage": "started",
            "started_at": dt.datetime.now().isoformat(timespec="seconds"),
        }
        write_wal(root, wal_data)

        # 4. Write all target files atomically
        for idx, entry in enumerate(loaded_files):
            tgt_abs = entry["tgt_abs"]
            atomic_write_bytes(tgt_abs, entry["draft_bytes"], tmp_name=f"{tgt_abs.name}.pkb.tmp.{os.getpid()}.{tx_id}")
            if idx == 0 and _after_first_file_hook is not None:
                _after_first_file_hook()

        # Remove old file only after new target file and referencing updates are safely written
        if op == "rename_entry":
            old_rel = str(pmeta.get("old_rel_path") or "")
            new_rel = str(pmeta.get("new_rel_path") or "")
            if old_rel and new_rel and old_rel != new_rel:
                (vault_dir / old_rel).unlink(missing_ok=True)
            reg_entry = next((e for e in reg.get("entries", []) if e.get("id") == pmeta["id"]), None)
            if reg_entry is not None:
                reg_entry["vault_rel_path"] = new_rel
                reg_entry["updated_at"] = dt.date.today().isoformat()
        else:
            today = dt.date.today().isoformat()
            changed_ids = {str(e["spec"]["id"]) for e in loaded_files}
            for reg_e in reg.get("entries", []):
                if reg_e.get("id") in changed_ids:
                    reg_e["updated_at"] = today
        _save_registry(reg_path, reg)

        # 5. Post-write full validation; verify backups & disk state before rolling back if any ERROR occurs
        post_val = validate_pkb(root)
        if post_val["error_count"] > 0:
            rb_errors: list[dict[str, Any]] = []
            for entry in loaded_files:
                base_h = str(entry["spec"]["base_hash"]).upper()
                exp_h = str(entry["draft_sha"]).upper()
                bak_abs = root / str(entry.get("backup_rel") or "")
                if sha256_bytes(entry["old_bytes"]) != base_h:
                    rb_errors.append({"id": entry["spec"]["id"], "error": "memory_backup_mismatch"})
                elif not bak_abs.is_file() or sha256_file(bak_abs) != base_h:
                    rb_errors.append({"id": entry["spec"]["id"], "error": "disk_backup_corrupted", "backup_rel_path": entry.get("backup_rel")})
                tgt_abs = entry["tgt_abs"]
                src_abs = entry["src_abs"]
                if tgt_abs.is_file():
                    t_h = sha256_file(tgt_abs)
                    if t_h not in (exp_h, base_h):
                        rb_errors.append({"id": entry["spec"]["id"], "error": "unexpected_target_modification", "target_rel_path": entry["tgt_rel"]})
                if entry["src_rel"] != entry["tgt_rel"] and src_abs.is_file():
                    s_h = sha256_file(src_abs)
                    if s_h != base_h:
                        rb_errors.append({"id": entry["spec"]["id"], "error": "unexpected_source_modification", "source_rel_path": entry["src_rel"]})

            if rb_errors:
                return {
                    "ok": False,
                    "reason": "rollback_conflict",
                    "issues": [i for i in post_val["issues"] if i["level"] == "ERROR"],
                    "rollback_errors": rb_errors,
                    "message": "全库校验失败且回滚前状态/备份核对发现异常，已中止自动回滚并保留 WAL 与当前磁盘内容",
                }

            wal_data["stage"] = "rolling_back"
            write_wal(root, wal_data)
            for entry in loaded_files:
                base_h = str(entry["spec"]["base_hash"]).upper()
                if (not entry["src_abs"].is_file()) or (sha256_file(entry["src_abs"]) != base_h):
                    atomic_write_bytes(entry["src_abs"], entry["old_bytes"])
                if entry["src_rel"] != entry["tgt_rel"]:
                    entry["tgt_abs"].unlink(missing_ok=True)
            if reg_bytes_backup:
                atomic_write_bytes(reg_path, reg_bytes_backup)
            clear_wal(root)
            return {
                "ok": False,
                "reason": "post_write_validation_failed",
                "issues": [i for i in post_val["issues"] if i["level"] == "ERROR"],
                "message": "多文件写入后全库校验失败，已全量回滚全部笔记与账本",
            }

        wal_data["stage"] = "registry_updated"
        write_wal(root, wal_data)
        if _after_registry_update_hook is not None:
            _after_registry_update_hook()

        # 6. Rebuild index before clearing WAL
        bld = build_index(root, _allow_with_wal=True)
        if not bld.get("ok"):
            return {
                "ok": False,
                "reason": "post_write_index_failed",
                "build_result": bld,
                "message": "多文件与账本已提交但索引构建失败；WAL 已保留，请执行 recover",
            }

        pmeta["applied"] = True
        pmeta["applied_at"] = dt.datetime.now().isoformat(timespec="seconds")
        atomic_write_text(pjson, json.dumps(pmeta, ensure_ascii=False, indent=2) + "\n")
        clear_wal(root)

    return {
        "ok": True,
        "id": pmeta.get("id"),
        "operation": op,
        "file_count": len(loaded_files),
        "backups": [e["backup_rel"] for e in loaded_files],
        "index_sha256": bld.get("index_sha256"),
        "message": f"已完成 {op}（共更新 {len(loaded_files)} 个文件并重建索引）",
    }
