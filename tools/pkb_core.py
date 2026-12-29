"""Core validation, indexing, and search engine for Personal Knowledge Base (PKB V0.5 + 03-A).

Zero external dependencies beyond PyYAML and Python standard library.
All paths are resolved relative to the configured PKB root to support cross-drive migration.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from pkb_lock import (
    WriteLock,
    cleanup_orphaned_publish_tmps,
    is_write_locked,
    list_controlled_publish_tmps,
    read_wal,
)

# Canonical mappings aligned with V0.5 + 03-A supplement
TYPE_DIR_MAP: dict[str, tuple[str, str]] = {
    "source": ("01-资料档案", "SRC"),
    "knowledge": ("02-主题知识", "KNW"),
    "practice": ("03-实践经验", "EXP"),
}
TYPE_ORDER: dict[str, int] = {"source": 1, "knowledge": 2, "practice": 3}

ID_RE = re.compile(r"^(SRC|KNW|EXP)-(\d{6})$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RAW_SUBDIR_RE = re.compile(r"^\d{4}/\d{2}/(SRC|EXP)-\d{6}(/.*)?$")

EVIDENCE_ENUM = {"E1", "E2", "E3", "E4", "E5"}
STAGE_ENUM = {"pending", "processed", "reviewed"}
STATUS_ENUM = {"unverified", "active", "disputed", "outdated", "superseded"}
RETENTION_ENUM = {"L1", "L2", "L3"}
SOURCE_KEPT_ENUM = {"kept", "temp", "cleaned", "link_only", "external"}
RESULT_ENUM = {"pass", "partial", "fail", "blocked"}
PRIORITY_ENUM = {"now", "todo", "archive", "drop"}
HASH_ROLE_ENUM = {"original", "transcript", "derived"}

DERIVED_FORBIDDEN_FIELDS = {"title", "rel_path", "referenced_by", "file_hash"}

INDEX_COLUMNS = [
    "id",
    "type",
    "title",
    "summary",
    "tags",
    "evidence",
    "status",
    "review_required",
    "updated",
    "depends_on",
    "rel_path",
]

FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)", re.DOTALL)
H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
DEP_HEADING_RE = re.compile(r"^##\s+依据与引用\s*$")
NEXT_H12_RE = re.compile(r"^#{1,2}\s+\S")
DEP_ITEM_RE = re.compile(r"^\s*-\s*\[(依据|验证|参考|被验证|原件)\]\s*(.+)$")
WIKILINK_RE = re.compile(r"\[\[([^\[\]]+)\]\]")
FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`\r\n]+`")


@dataclass
class Issue:
    level: str  # ERROR | WARNING | INFO
    code: str
    file: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "level": self.level,
            "code": self.code,
            "file": self.file,
            "message": self.message,
        }


@dataclass
class ParsedNote:
    abs_path: Path
    rel_path: str  # relative to vault/, POSIX forward slashes
    stem: str
    meta: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    title: str = ""
    formal_dep_raw_targets: list[str] = field(default_factory=list)
    formal_dep_ids: list[str] = field(default_factory=list)
    all_wikilinks: list[str] = field(default_factory=list)
    file_size: int = 0
    file_mtime_ns: int = 0
    file_sha256: str = ""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def resolve_safe_relpath(base_dir: Path, rel_str: str) -> tuple[Path | None, str | None]:
    """Resolve a relative path safely inside base_dir, rejecting absolute paths and traversal."""
    cleaned = rel_str.strip()
    if not cleaned:
        return None, "路径为空"
    if re.match(r"^[A-Za-z]:", cleaned) or cleaned.startswith(("/", "\\")):
        return None, f"禁止使用绝对路径或盘符: {rel_str}"
    norm = cleaned.replace("\\", "/")
    p = Path(norm)
    if ".." in p.parts:
        return None, f"路径包含非法父级跳转 '..': {rel_str}"
    try:
        base_resolved = base_dir.resolve()
        target_resolved = (base_resolved / p).resolve()
    except OSError as exc:
        return None, f"路径解析失败 ({rel_str}): {exc}"
    if not target_resolved.is_relative_to(base_resolved):
        return None, f"路径越界至基准目录之外: {rel_str}"
    return target_resolved, None


def normalize_date(value: Any) -> tuple[str | None, str | None]:
    """Validate YAML date (datetime.date or YYYY-MM-DD str, rejecting datetime.datetime)."""
    if isinstance(value, dt.datetime):
        return None, f"日期不得含时间部分: {value}"
    if isinstance(value, dt.date):
        return value.isoformat(), None
    if isinstance(value, str) and DATE_RE.match(value.strip()):
        s = value.strip()
        try:
            dt.date.fromisoformat(s)
            return s, None
        except ValueError:
            return None, f"无效公历日期: {s}"
    return None, f"日期格式须为 YYYY-MM-DD，当前为: {value!r}"


def is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def clean_wikilink_target(raw_inner: str) -> str:
    """Extract target part from [[target|alias]] or [[target#heading|alias]]."""
    target = raw_inner.split("|", 1)[0].split("#", 1)[0].strip()
    return target.replace("\\", "/")


def extract_dep_and_links(body: str) -> tuple[list[str], list[str]]:
    """Return (formal_dep_targets, all_body_wikilink_targets)."""
    lines = body.splitlines()
    in_dep_section = False
    formal_targets: list[str] = []

    for line in lines:
        if not in_dep_section:
            if DEP_HEADING_RE.match(line.strip()):
                in_dep_section = True
            continue
        if NEXT_H12_RE.match(line) and not DEP_HEADING_RE.match(line.strip()):
            break
        m = DEP_ITEM_RE.match(line)
        if m:
            tag, rest = m.group(1), m.group(2)
            if tag in ("依据", "验证"):
                for wl in WIKILINK_RE.findall(rest):
                    tgt = clean_wikilink_target(wl)
                    if tgt:
                        formal_targets.append(tgt)

    stripped_code = INLINE_CODE_RE.sub("", FENCE_RE.sub("", body))
    all_links = [
        clean_wikilink_target(wl)
        for wl in WIKILINK_RE.findall(stripped_code)
        if clean_wikilink_target(wl)
    ]
    return formal_targets, all_links


def discover_formal_notes(vault_dir: Path) -> list[Path]:
    """Scan only 01-资料档案, 02-主题知识, 03-实践经验 for formal .md notes."""
    files: list[Path] = []
    for folder, _ in TYPE_DIR_MAP.values():
        sub = vault_dir / folder
        if not sub.exists():
            continue
        for p in sub.rglob("*.md"):
            rel_parts = p.relative_to(vault_dir).parts
            if any(part.startswith(".") for part in rel_parts):
                continue
            if p.name.endswith((".bak.md", ".tmp.md")):
                continue
            files.append(p)
    files.sort(key=lambda x: x.relative_to(vault_dir).as_posix())
    return files


def extract_title(body: str, stem: str) -> str:
    m = H1_RE.search(body)
    if m:
        return m.group(1).strip()
    m_id = re.match(r"^(?:SRC|KNW|EXP)-\d{6}-(.+)$", stem)
    if m_id:
        return m_id.group(1).strip()
    return stem


def parse_note_file(vault_dir: Path, path: Path, issues: list[Issue]) -> ParsedNote | None:
    rel = path.relative_to(vault_dir).as_posix()
    try:
        st_before = path.stat()
        raw_bytes = path.read_bytes()
        st_after = path.stat()
    except OSError as exc:
        issues.append(Issue("ERROR", "READ_ERROR", rel, f"读取失败: {exc}"))
        return None

    if st_before.st_size != st_after.st_size or st_before.st_mtime_ns != st_after.st_mtime_ns:
        issues.append(Issue("ERROR", "CONCURRENT_READ_MODIFIED", rel, "文件在读取过程中发生并发修改，请重试"))
        return None

    file_hash = sha256_bytes(raw_bytes)
    try:
        raw_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        issues.append(Issue("ERROR", "ENCODING_ERROR", rel, f"文件非合法 UTF-8 编码: {exc}"))
        return None

    m = FRONTMATTER_RE.match(raw_text)
    if not m:
        issues.append(Issue("ERROR", "YAML_MISSING", rel, "缺少合法的顶部 YAML Frontmatter (--- ... ---)"))
        return None

    yaml_text = m.group(1)
    body = raw_text[m.end():]
    try:
        loaded = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        issues.append(Issue("ERROR", "YAML_SYNTAX", rel, f"YAML 解析失败: {exc}"))
        return None

    if not isinstance(loaded, dict):
        issues.append(Issue("ERROR", "YAML_NOT_DICT", rel, "YAML Frontmatter 顶层必须为键值对映射"))
        return None

    # Enforce 100% flat structure compatible with Obsidian Properties
    for k, v in loaded.items():
        if isinstance(v, dict):
            issues.append(Issue("ERROR", "YAML_NESTED", rel, f"字段 '{k}' 不允许使用嵌套字典"))
        elif isinstance(v, list) and any(isinstance(item, (dict, list)) for item in v):
            issues.append(Issue("ERROR", "YAML_NESTED_LIST", rel, f"列表字段 '{k}' 内不允许嵌套对象或子列表"))

    formal_targets, all_links = extract_dep_and_links(body)
    title = extract_title(body, path.stem)
    return ParsedNote(
        abs_path=path,
        rel_path=rel,
        stem=path.stem,
        meta=loaded,
        body=body,
        title=title,
        formal_dep_raw_targets=formal_targets,
        all_wikilinks=all_links,
        file_size=len(raw_bytes),
        file_mtime_ns=st_after.st_mtime_ns,
        file_sha256=file_hash,
    )


def validate_note_metadata(note: ParsedNote, raw_dir: Path, issues: list[Issue]) -> None:
    m = note.meta
    rel = note.rel_path

    for forbidden in DERIVED_FORBIDDEN_FIELDS:
        if forbidden in m:
            issues.append(Issue("WARNING", "REDUNDANT_DERIVED_FIELD", rel, f"YAML 不应手工登记可推导字段 '{forbidden}'"))

    note_id = m.get("id")
    note_type = m.get("type")

    if not is_nonempty_str(note_id) or not ID_RE.match(note_id.strip()):
        issues.append(Issue("ERROR", "INVALID_ID", rel, f"字段 'id' 缺失或格式不符 (须为 SRC/KNW/EXP-6位数字): {note_id!r}"))
        note_id_clean = ""
    else:
        note_id_clean = note_id.strip()

    if note_type not in TYPE_DIR_MAP:
        issues.append(Issue("ERROR", "INVALID_TYPE", rel, f"字段 'type' 无效: {note_type!r}"))
    elif note_id_clean:
        expected_dir, expected_prefix = TYPE_DIR_MAP[note_type]
        if not note_id_clean.startswith(expected_prefix + "-"):
            issues.append(Issue("ERROR", "ID_TYPE_MISMATCH", rel, f"type={note_type} 要求 ID 前缀为 {expected_prefix}-，实际为 {note_id_clean}"))
        top_dir = rel.split("/", 1)[0]
        if top_dir != expected_dir:
            issues.append(Issue("ERROR", "DIR_TYPE_MISMATCH", rel, f"type={note_type} 必须位于 '{expected_dir}/' 下，实际位于 '{top_dir}/'"))
        if not note.stem.startswith(note_id_clean + "-"):
            issues.append(Issue("ERROR", "FILENAME_ID_MISMATCH", rel, f"文件名必须以 '{note_id_clean}-' 开头，实际为 '{note.stem}.md'"))

    summary = m.get("summary")
    if not is_nonempty_str(summary):
        issues.append(Issue("ERROR", "MISSING_SUMMARY", rel, "必填字段 'summary' 缺失或为空"))
    elif any(ch in summary for ch in ("\n", "\r", "\t")):
        issues.append(Issue("ERROR", "INVALID_SUMMARY_CHARS", rel, "字段 'summary' 不得包含换行符或制表符"))

    status = m.get("status")
    if status not in STATUS_ENUM:
        issues.append(Issue("ERROR", "INVALID_STATUS", rel, f"必填字段 'status' 无效: {status!r}"))

    rev_req = m.get("review_required")
    if not isinstance(rev_req, bool):
        issues.append(Issue("ERROR", "INVALID_REVIEW_REQUIRED", rel, f"必填字段 'review_required' 须为布尔值 true/false，实际为 {rev_req!r}"))
    else:
        rev_reason = m.get("review_reason")
        if rev_req and not is_nonempty_str(rev_reason):
            issues.append(Issue("ERROR", "MISSING_REVIEW_REASON", rel, "当 review_required=true 时，'review_reason' 必须非空"))
        elif (not rev_req) and is_nonempty_str(rev_reason):
            issues.append(Issue("WARNING", "DANGLING_REVIEW_REASON", rel, "review_required=false 时仍保留了非空 'review_reason'"))

    tags = m.get("tags")
    if not isinstance(tags, list) or len(tags) == 0 or not all(isinstance(t, (str, int, float)) and str(t).strip() for t in tags):
        issues.append(Issue("ERROR", "INVALID_TAGS", rel, "必填字段 'tags' 须为至少包含 1 个非空元素的列表"))
    elif any("," in str(t) or "\n" in str(t) or "\t" in str(t) for t in tags):
        issues.append(Issue("ERROR", "INVALID_TAG_CHAR", rel, "'tags' 元素不得包含半角逗号、制表符或换行"))

    updated_str: str | None = None
    if "updated" not in m or m.get("updated") is None:
        issues.append(Issue("ERROR", "MISSING_UPDATED", rel, "必填字段 'updated' 缺失"))
    else:
        updated_str, err = normalize_date(m.get("updated"))
        if err:
            issues.append(Issue("ERROR", "INVALID_UPDATED", rel, f"字段 'updated' 错误: {err}"))

    # Aliases: optional across all 3 types
    if "aliases" in m and m.get("aliases") is not None:
        aliases = m.get("aliases")
        if not isinstance(aliases, list):
            issues.append(Issue("ERROR", "INVALID_ALIASES", rel, "可选字段 'aliases' 出现时必须为列表"))

    if "priority" in m and m.get("priority") not in (None, "") and m.get("priority") not in PRIORITY_ENUM:
        issues.append(Issue("ERROR", "INVALID_PRIORITY", rel, f"可选字段 'priority' 无效: {m.get('priority')!r}"))

    # Evidence & Stage per type
    ev = m.get("evidence")
    if note_type in ("source", "practice"):
        if ev not in EVIDENCE_ENUM:
            issues.append(Issue("ERROR", "INVALID_EVIDENCE", rel, f"{note_type} 必填字段 'evidence' 无效: {ev!r}"))
        elif note_type == "practice" and ev != "E1":
            issues.append(Issue("INFO", "PRACTICE_NON_E1", rel, f"实践经验 'evidence' 为 {ev}（通常默认 E1）"))
    elif note_type == "knowledge" and ev not in (None, "") and ev not in EVIDENCE_ENUM:
        issues.append(Issue("ERROR", "INVALID_EVIDENCE", rel, f"可选字段 'evidence' 无效: {ev!r}"))

    stage = m.get("stage")
    if note_type == "source":
        if stage not in STAGE_ENUM:
            issues.append(Issue("ERROR", "INVALID_STAGE", rel, f"来源档案必填字段 'stage' 无效: {stage!r}"))
    elif stage not in (None, "") and stage not in STAGE_ENUM:
        issues.append(Issue("ERROR", "INVALID_STAGE", rel, f"可选字段 'stage' 无效: {stage!r}"))

    # verified_at exact conditional rules
    has_verified = "verified_at" in m and m.get("verified_at") not in (None, "")
    verified_str: str | None = None
    if has_verified:
        verified_str, err = normalize_date(m.get("verified_at"))
        if err:
            issues.append(Issue("ERROR", "INVALID_VERIFIED_AT", rel, f"字段 'verified_at' 错误: {err}"))

    if status == "unverified" and has_verified:
        issues.append(Issue("ERROR", "FORBIDDEN_VERIFIED_AT", rel, "当 status=unverified 时禁止填写 'verified_at'"))

    if note_type == "source":
        if status == "active" and ev in ("E1", "E2", "E3") and not has_verified:
            issues.append(Issue("ERROR", "MISSING_VERIFIED_AT", rel, "来源档案 status=active 且 evidence∈{E1,E2,E3} 时必填 'verified_at'"))
    elif note_type == "knowledge":
        if status == "active" and not has_verified:
            issues.append(Issue("ERROR", "MISSING_VERIFIED_AT", rel, "主题知识 status=active 时必填 'verified_at'"))
    elif note_type == "practice":
        if not has_verified:
            issues.append(Issue("ERROR", "MISSING_VERIFIED_AT", rel, "实践经验必填 'verified_at'"))

    if updated_str and verified_str and updated_str < verified_str:
        issues.append(Issue("ERROR", "DATE_ORDER_INVALID", rel, f"'updated' ({updated_str}) 不得早于 'verified_at' ({verified_str})"))

    # Type-specific fields & raw_path
    raw_path_val = m.get("raw_path")
    if note_type == "source":
        if m.get("retention") not in RETENTION_ENUM:
            issues.append(Issue("ERROR", "INVALID_RETENTION", rel, f"来源档案必填字段 'retention' 无效: {m.get('retention')!r}"))
        sk = m.get("source_kept")
        if sk not in SOURCE_KEPT_ENUM:
            issues.append(Issue("ERROR", "INVALID_SOURCE_KEPT", rel, f"来源档案必填字段 'source_kept' 无效: {sk!r}"))
        if not is_nonempty_str(m.get("source")):
            issues.append(Issue("ERROR", "MISSING_SOURCE", rel, "来源档案必填字段 'source' 缺失或为空"))
        if "published_at" in m and m.get("published_at") not in (None, ""):
            _, err = normalize_date(m.get("published_at"))
            if err:
                issues.append(Issue("ERROR", "INVALID_PUBLISHED_AT", rel, f"字段 'published_at' 错误: {err}"))

        if sk in ("kept", "temp"):
            if not is_nonempty_str(raw_path_val):
                issues.append(Issue("ERROR", "MISSING_RAW_PATH", rel, f"source_kept={sk} 时必填 'raw_path'"))
        elif sk in ("link_only", "cleaned") and is_nonempty_str(raw_path_val):
            issues.append(Issue("WARNING", "UNEXPECTED_RAW_PATH", rel, f"source_kept={sk} 时通常不应保留 'raw_path'"))

    elif note_type == "practice":
        if not is_nonempty_str(m.get("env")):
            issues.append(Issue("ERROR", "MISSING_ENV", rel, "实践经验必填字段 'env' 缺失或为空"))
        tested_str: str | None = None
        if "tested_at" not in m or m.get("tested_at") in (None, ""):
            issues.append(Issue("ERROR", "MISSING_TESTED_AT", rel, "实践经验必填字段 'tested_at' 缺失"))
        else:
            tested_str, err = normalize_date(m.get("tested_at"))
            if err:
                issues.append(Issue("ERROR", "INVALID_TESTED_AT", rel, f"字段 'tested_at' 错误: {err}"))
        if m.get("result") not in RESULT_ENUM:
            issues.append(Issue("ERROR", "INVALID_RESULT", rel, f"实践经验必填字段 'result' 无效: {m.get('result')!r}"))
        if tested_str and verified_str and verified_str < tested_str:
            issues.append(Issue("ERROR", "DATE_ORDER_INVALID", rel, f"'verified_at' ({verified_str}) 不得早于 'tested_at' ({tested_str})"))

    if is_nonempty_str(raw_path_val):
        raw_rel = str(raw_path_val).strip().replace("\\", "/")
        resolved_raw, path_err = resolve_safe_relpath(raw_dir, raw_rel)
        if path_err:
            issues.append(Issue("ERROR", "RAW_PATH_UNSAFE", rel, f"'raw_path' 不合法: {path_err}"))
        elif resolved_raw is None or not resolved_raw.exists():
            issues.append(Issue("ERROR", "RAW_PATH_MISSING", rel, f"'raw_path' 指向路径不存在: {raw_rel}"))
        elif not RAW_SUBDIR_RE.match(raw_rel):
            issues.append(Issue("WARNING", "RAW_PATH_CONVENTION", rel, f"'raw_path' 建议使用 YYYY/MM/<SRC-ID或EXP-ID> 结构: {raw_rel}"))


def resolve_wikilink(
    raw_target: str,
    by_rel: dict[str, ParsedNote],
    by_stem: dict[str, list[ParsedNote]],
    by_id: dict[str, ParsedNote],
) -> tuple[ParsedNote | None, str | None]:
    t = raw_target.strip().replace("\\", "/")
    if not t:
        return None, "空链接目标"
    cand_rel = t if t.endswith(".md") else t + ".md"
    if cand_rel in by_rel:
        return by_rel[cand_rel], None
    stem_key = Path(t).stem if t.endswith(".md") else Path(t).name
    matches = by_stem.get(stem_key, [])
    if len(matches) == 1:
        return matches[0], None
    if len(matches) > 1:
        return None, f"链接目标匹配到多个同名文件: {raw_target}"
    if ID_RE.match(t) and t in by_id:
        return by_id[t], None
    return None, f"链接目标不存在: [[{raw_target}]]"


def validate_registry(
    root: Path,
    raw_dir: Path,
    by_id: dict[str, ParsedNote],
    issues: list[Issue],
) -> None:
    reg_path = root / ".pkb" / "id-registry.json"
    if not reg_path.exists():
        issues.append(Issue("ERROR", "REGISTRY_MISSING", ".pkb/id-registry.json", "编号账本文件不存在"))
        return
    try:
        reg = json.loads(reg_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        issues.append(Issue("ERROR", "REGISTRY_INVALID_JSON", ".pkb/id-registry.json", f"账本 JSON 解析失败: {exc}"))
        return

    counters = reg.get("counters")
    entries = reg.get("entries")
    if not isinstance(counters, dict) or not isinstance(entries, list):
        issues.append(Issue("ERROR", "REGISTRY_BAD_SCHEMA", ".pkb/id-registry.json", "账本缺少 counters 或 entries 结构"))
        return

    max_seen: dict[str, int] = {"SRC": 0, "KNW": 0, "EXP": 0}
    reg_active_ids: dict[str, dict[str, Any]] = {}

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            issues.append(Issue("ERROR", "REGISTRY_BAD_ENTRY", ".pkb/id-registry.json", f"第 {idx} 条账本项不是对象"))
            continue
        eid = entry.get("id", "")
        m_id = ID_RE.match(str(eid))
        if not m_id:
            issues.append(Issue("ERROR", "REGISTRY_INVALID_ID", ".pkb/id-registry.json", f"账本存在非法 ID: {eid!r}"))
            continue
        prefix, num = m_id.group(1), int(m_id.group(2))
        if num > max_seen[prefix]:
            max_seen[prefix] = num

        est = entry.get("status")
        if est in ("voided", "reserved"):
            continue
        if est != "active":
            issues.append(Issue("ERROR", "REGISTRY_INVALID_STATUS", ".pkb/id-registry.json", f"{eid} 账本状态无效: {est!r}"))
            continue
        if eid in reg_active_ids:
            issues.append(Issue("ERROR", "REGISTRY_DUPLICATE_ID", ".pkb/id-registry.json", f"账本存在重复 active ID: {eid}"))
            continue
        reg_active_ids[eid] = entry

        # Consistency with Vault note
        note = by_id.get(eid)
        if not note:
            issues.append(Issue("ERROR", "REGISTRY_ORPHAN_ENTRY", ".pkb/id-registry.json", f"账本中 {eid} 在 Vault 中无对应笔记"))
        else:
            if entry.get("vault_rel_path") != note.rel_path:
                issues.append(
                    Issue(
                        "ERROR",
                        "REGISTRY_PATH_MISMATCH",
                        ".pkb/id-registry.json",
                        f"{eid} 账本路径 ({entry.get('vault_rel_path')}) 与实际路径 ({note.rel_path}) 不一致",
                    )
                )
            if entry.get("type") != note.meta.get("type"):
                issues.append(
                    Issue(
                        "ERROR",
                        "REGISTRY_TYPE_MISMATCH",
                        ".pkb/id-registry.json",
                        f"{eid} 账本类型 ({entry.get('type')}) 与笔记类型 ({note.meta.get('type')}) 不一致",
                    )
                )

        # Hash integrity verification (03-A supplement rules)
        r_hash = str(entry.get("raw_sha256") or "").strip().upper()
        r_target = str(entry.get("raw_hash_target") or "").strip()
        r_role = str(entry.get("raw_hash_role") or "").strip()
        if r_hash:
            if not r_target:
                issues.append(
                    Issue(
                        "ERROR",
                        "HASH_TARGET_MISSING",
                        ".pkb/id-registry.json",
                        f"{eid} 已登记 raw_sha256 但缺少 raw_hash_target 明确校验对象",
                    )
                )
            else:
                target_resolved, path_err = resolve_safe_relpath(raw_dir, r_target)
                if path_err:
                    issues.append(Issue("ERROR", "HASH_TARGET_UNSAFE", ".pkb/id-registry.json", f"{eid} raw_hash_target 非法: {path_err}"))
                elif target_resolved is None or not target_resolved.is_file():
                    issues.append(Issue("ERROR", "HASH_TARGET_NOT_FOUND", ".pkb/id-registry.json", f"{eid} raw_hash_target 文件不存在: {r_target}"))
                else:
                    actual_hash = sha256_file(target_resolved)
                    if actual_hash != r_hash:
                        issues.append(
                            Issue(
                                "ERROR",
                                "RAW_HASH_MISMATCH",
                                ".pkb/id-registry.json",
                                f"{eid} ({r_target}) 哈希不一致: 账本 {r_hash} != 实测 {actual_hash}",
                            )
                        )
            if not r_role:
                issues.append(
                    Issue(
                        "WARNING",
                        "HASH_ROLE_MISSING",
                        ".pkb/id-registry.json",
                        f"{eid} 已登记 raw_sha256 ({r_target})，建议补充 raw_hash_role (original|transcript|derived)，不可将单派生文件哈希视作整包唯一身份",
                    )
                )
            elif r_role not in HASH_ROLE_ENUM:
                issues.append(Issue("ERROR", "HASH_ROLE_INVALID", ".pkb/id-registry.json", f"{eid} raw_hash_role 无效: {r_role!r}"))

    for prefix in ("SRC", "KNW", "EXP"):
        c_val = counters.get(prefix)
        if not isinstance(c_val, int) or c_val < max_seen[prefix]:
            issues.append(
                Issue(
                    "ERROR",
                    "REGISTRY_COUNTER_LAG",
                    ".pkb/id-registry.json",
                    f"计数器 {prefix}={c_val!r} 小于已用最大号 {max_seen[prefix]}",
                )
            )

    for nid, note in by_id.items():
        if nid not in reg_active_ids:
            issues.append(Issue("ERROR", "UNREGISTERED_NOTE", note.rel_path, f"正式笔记 {nid} 未在 .pkb/id-registry.json 中登记为 active"))


def detect_cycles(adj: dict[str, list[str]]) -> list[list[str]]:
    """Detect cycles in directed graph (node -> upstream_dep_ids) via 3-color DFS."""
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []
    cycles: list[list[str]] = []

    def dfs(u: str) -> None:
        state[u] = 1
        stack.append(u)
        for v in adj.get(u, []):
            if v not in adj:
                continue
            st = state.get(v, 0)
            if st == 1:
                idx = stack.index(v)
                cycles.append(stack[idx:] + [v])
            elif st == 0:
                dfs(v)
        stack.pop()
        state[u] = 2

    for node in sorted(adj):
        if state.get(node, 0) == 0:
            dfs(node)
    return cycles


def validate_pkb(root: Path) -> dict[str, Any]:
    root = root.resolve()
    vault_dir = root / "vault"
    raw_dir = root / "raw"
    issues: list[Issue] = []

    if not vault_dir.is_dir():
        issues.append(Issue("ERROR", "VAULT_MISSING", "vault", f"未找到 Vault 目录: {vault_dir}"))
        return {
            "root": str(root),
            "note_count": 0,
            "error_count": 1,
            "warning_count": 0,
            "info_count": 0,
            "issues": [i.to_dict() for i in issues],
            "notes": [],
        }

    note_paths = discover_formal_notes(vault_dir)
    parsed_notes: list[ParsedNote] = []
    for p in note_paths:
        pn = parse_note_file(vault_dir, p, issues)
        if pn is not None:
            parsed_notes.append(pn)

    by_id: dict[str, ParsedNote] = {}
    by_rel: dict[str, ParsedNote] = {}
    by_stem: dict[str, list[ParsedNote]] = {}

    for pn in parsed_notes:
        validate_note_metadata(pn, raw_dir, issues)
        by_rel[pn.rel_path] = pn
        by_stem.setdefault(pn.stem, []).append(pn)

        nid_raw = pn.meta.get("id")
        if is_nonempty_str(nid_raw) and ID_RE.match(nid_raw.strip()):
            nid = nid_raw.strip()
            if nid in by_id:
                issues.append(
                    Issue(
                        "ERROR",
                        "DUPLICATE_ID",
                        pn.rel_path,
                        f"存在重复 ID '{nid}'（与 '{by_id[nid].rel_path}' 冲突）",
                    )
                )
            else:
                by_id[nid] = pn

    # Validate wikilinks (both formal deps and general links), superseded_by, and cycles
    adj: dict[str, list[str]] = {}
    for pn in parsed_notes:
        nid = str(pn.meta.get("id") or "").strip()
        dep_ids: list[str] = []

        for raw_tgt in pn.formal_dep_raw_targets:
            target_note, link_err = resolve_wikilink(raw_tgt, by_rel, by_stem, by_id)
            if link_err or target_note is None:
                issues.append(Issue("ERROR", "BROKEN_FORMAL_LINK", pn.rel_path, f"正式引用断链: {link_err}"))
                continue
            tgt_id = str(target_note.meta.get("id") or "").strip()
            m_prefix = re.match(r"^((?:SRC|KNW|EXP)-\d{6})(?:-|$)", Path(raw_tgt).stem)
            if m_prefix and m_prefix.group(1) != tgt_id:
                issues.append(
                    Issue(
                        "ERROR",
                        "LINK_ID_MISMATCH",
                        pn.rel_path,
                        f"正式引用前缀 {m_prefix.group(1)} 与目标实际 ID {tgt_id} 不一致",
                    )
                )
            if tgt_id:
                if nid and tgt_id == nid:
                    issues.append(Issue("ERROR", "SELF_DEPENDENCY", pn.rel_path, f"禁止正式依赖自引用: {nid}"))
                if tgt_id not in dep_ids:
                    dep_ids.append(tgt_id)

        dep_ids.sort()
        pn.formal_dep_ids = dep_ids
        if nid in by_id and by_id[nid] is pn:
            adj[nid] = dep_ids

        # General body wikilink integrity check
        for raw_tgt in pn.all_wikilinks:
            target_note, link_err = resolve_wikilink(raw_tgt, by_rel, by_stem, by_id)
            if link_err or target_note is None:
                issues.append(Issue("ERROR", "BROKEN_WIKILINK", pn.rel_path, f"内部链接断链: {link_err}"))
                continue
            tgt_id = str(target_note.meta.get("id") or "").strip()
            m_prefix = re.match(r"^((?:SRC|KNW|EXP)-\d{6})(?:-|$)", Path(raw_tgt).stem)
            if m_prefix and m_prefix.group(1) != tgt_id:
                issues.append(
                    Issue(
                        "ERROR",
                        "LINK_ID_MISMATCH",
                        pn.rel_path,
                        f"链接前缀 {m_prefix.group(1)} 与目标实际 ID {tgt_id} 不一致",
                    )
                )

        # superseded_by verification
        status = pn.meta.get("status")
        sup = pn.meta.get("superseded_by")
        if status == "superseded":
            if not is_nonempty_str(sup):
                issues.append(Issue("ERROR", "MISSING_SUPERSEDED_BY", pn.rel_path, "当 status=superseded 时必填 'superseded_by'"))
            else:
                sup_clean = clean_wikilink_target(str(sup).strip())
                m_sup_id = re.match(r"^((?:SRC|KNW|EXP)-\d{6})(?:-|$)", Path(sup_clean).stem)
                if m_sup_id:
                    sup_id = m_sup_id.group(1)
                    if sup_id not in by_id:
                        issues.append(Issue("ERROR", "BROKEN_SUPERSEDED_BY", pn.rel_path, f"superseded_by 指向的条目不存在: {sup}"))
                    elif sup_id == nid:
                        issues.append(Issue("ERROR", "SELF_SUPERSEDED_BY", pn.rel_path, "superseded_by 不得指向自身"))
                else:
                    target_note, link_err = resolve_wikilink(sup_clean, by_rel, by_stem, by_id)
                    if link_err or target_note is None:
                        issues.append(Issue("ERROR", "BROKEN_SUPERSEDED_BY", pn.rel_path, f"superseded_by 无法解析到库内条目: {sup}"))
        elif is_nonempty_str(sup):
            issues.append(Issue("WARNING", "UNEXPECTED_SUPERSEDED_BY", pn.rel_path, f"status={status} 时存在非空 'superseded_by'"))

    for cyc in detect_cycles(adj):
        # Format user-friendly upstream -> downstream or dependency loop
        issues.append(Issue("ERROR", "DEPENDENCY_CYCLE", cyc[0], f"检测到正式依赖循环: {' -> '.join(cyc)}"))

    validate_registry(root, raw_dir, by_id, issues)

    err_cnt = sum(1 for i in issues if i.level == "ERROR")
    warn_cnt = sum(1 for i in issues if i.level == "WARNING")
    info_cnt = sum(1 for i in issues if i.level == "INFO")

    file_snapshot = {
        pn.rel_path: {
            "size": pn.file_size,
            "mtime_ns": pn.file_mtime_ns,
            "sha256": pn.file_sha256,
        }
        for pn in parsed_notes
    }

    return {
        "root": str(root),
        "note_count": len(note_paths),
        "error_count": err_cnt,
        "warning_count": warn_cnt,
        "info_count": info_cnt,
        "issues": [i.to_dict() for i in issues],
        "notes": parsed_notes,
        "file_snapshot": file_snapshot,
    }


def sanitize_tsv_cell(val: str) -> str:
    return val.replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()


def compute_vault_snapshot(vault_dir: Path) -> dict[str, dict[str, Any]]:
    snap: dict[str, dict[str, Any]] = {}
    for p in discover_formal_notes(vault_dir):
        rel = p.relative_to(vault_dir).as_posix()
        st = p.stat()
        raw_bytes = p.read_bytes()
        snap[rel] = {
            "size": len(raw_bytes),
            "mtime_ns": st.st_mtime_ns,
            "sha256": sha256_bytes(raw_bytes),
        }
    return snap


def diff_snapshots(
    expected: dict[str, dict[str, Any]],
    current: dict[str, dict[str, Any]],
) -> dict[str, list[str]]:
    added = sorted(set(current) - set(expected))
    removed = sorted(set(expected) - set(current))
    modified = sorted(
        rel
        for rel in (set(current) & set(expected))
        if current[rel].get("sha256") != expected[rel].get("sha256")
    )
    return {"added": added, "removed": removed, "modified": modified}


def build_index(
    root: Path,
    *,
    max_retries: int = 2,
    _before_publish_hook: Callable[[int], None] | None = None,
    _between_replace_hook: Callable[[], None] | None = None,
    _allow_with_wal: bool = False,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    root = root.resolve()
    vault_dir = root / "vault"
    index_path = vault_dir / "00-管理中心" / "INDEX.tsv"
    state_dir = root / ".pkb"
    state_path = state_dir / "index-state.json"

    with WriteLock(root, owner="build-index") as lock:
        if not _allow_with_wal and read_wal(root) is not None:
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            return {
                "ok": False,
                "reason": "pending_wal_exists",
                "elapsed_ms": elapsed_ms,
                "error_count": 1,
                "issues": [],
                "message": "存在未完成的写入事务 (wal.json)，禁止绕过恢复直接重建索引，请先执行 recover",
            }
        # Having acquired the exclusive write lock, any controlled tmp files from prior
        # aborted/crashed processes belong to dead writers and can be safely reclaimed.
        cleaned_orphans = cleanup_orphaned_publish_tmps(root)

        for attempt in range(max_retries + 1):
            val = validate_pkb(root)
            if val["error_count"] > 0:
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                return {
                    "ok": False,
                    "reason": "validation_failed",
                    "attempts": attempt + 1,
                    "cleaned_orphans": cleaned_orphans,
                    "elapsed_ms": elapsed_ms,
                    "note_count": val["note_count"],
                    "error_count": val["error_count"],
                    "warning_count": val["warning_count"],
                    "issues": val["issues"],
                    "message": "校验存在 ERROR，已中止索引构建，原有 INDEX.tsv 保持不变。",
                }

            snapshot_t1: dict[str, dict[str, Any]] = val["file_snapshot"]
            notes: list[ParsedNote] = val["notes"]
            notes_sorted = sorted(
                notes,
                key=lambda n: (TYPE_ORDER[str(n.meta["type"])], str(n.meta["id"]).strip()),
            )

            index_path.parent.mkdir(parents=True, exist_ok=True)
            state_dir.mkdir(parents=True, exist_ok=True)
            tmp_index = index_path.with_name(f"INDEX.tsv.tmp.{os.getpid()}.{lock.tx_id}")
            tmp_state = state_path.with_name(f"index-state.json.tmp.{os.getpid()}.{lock.tx_id}")

            rows: list[list[str]] = []
            for n in notes_sorted:
                m = n.meta
                ntype = str(m["type"])
                nid = str(m["id"]).strip()
                tags_str = ",".join(str(t).strip() for t in m["tags"])
                ev_raw = m.get("evidence")
                ev_str = "" if (ntype == "knowledge" and ev_raw in (None, "")) else str(ev_raw or "").strip()
                updated_str, _ = normalize_date(m.get("updated"))
                deps_str = ",".join(n.formal_dep_ids)
                rows.append([
                    nid,
                    ntype,
                    sanitize_tsv_cell(n.title),
                    sanitize_tsv_cell(str(m["summary"])),
                    sanitize_tsv_cell(tags_str),
                    ev_str,
                    str(m["status"]),
                    "true" if m["review_required"] else "false",
                    updated_str or "",
                    deps_str,
                    n.rel_path,
                ])

            try:
                with tmp_index.open("w", encoding="utf-8", newline="") as f:
                    writer = csv.writer(f, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
                    writer.writerow(INDEX_COLUMNS)
                    writer.writerows(rows)

                # Read-back verification before atomic swap
                with tmp_index.open("r", encoding="utf-8", newline="") as f:
                    parsed_back = list(csv.reader(f, delimiter="\t"))
                if len(parsed_back) != len(rows) + 1 or parsed_back[0] != INDEX_COLUMNS:
                    raise ValueError("临时索引回读表头或行数校验失败")
                if any(len(r) != len(INDEX_COLUMNS) for r in parsed_back):
                    raise ValueError("临时索引存在列数不一致的行")

                index_bytes = tmp_index.read_bytes()
                index_hash = sha256_bytes(index_bytes)

                # Build state strictly from the same file snapshot used to parse notes
                state_obj = {
                    "schema_version": "0.5-03b",
                    "index_rel_path": "vault/00-管理中心/INDEX.tsv",
                    "index_sha256": index_hash,
                    "note_count": len(rows),
                    "files": snapshot_t1,
                }
                tmp_state.write_text(
                    json.dumps(state_obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            except Exception as exc:
                tmp_index.unlink(missing_ok=True)
                tmp_state.unlink(missing_ok=True)
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                return {
                    "ok": False,
                    "reason": "index_write_failed",
                    "attempts": attempt + 1,
                    "cleaned_orphans": cleaned_orphans,
                    "elapsed_ms": elapsed_ms,
                    "error_count": 1,
                    "issues": [{"level": "ERROR", "code": "INDEX_WRITE_FAILED", "file": "INDEX.tsv", "message": str(exc)}],
                    "message": f"索引写入或校验失败，已清理临时文件并保留旧索引: {exc}",
                }

            if _before_publish_hook is not None:
                _before_publish_hook(attempt)

            # Pre-publish consistency check: verify no files changed since validation read
            snapshot_now = compute_vault_snapshot(vault_dir)
            changes = diff_snapshots(snapshot_t1, snapshot_now)
            if changes["added"] or changes["removed"] or changes["modified"]:
                tmp_index.unlink(missing_ok=True)
                tmp_state.unlink(missing_ok=True)
                if attempt < max_retries:
                    continue
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                return {
                    "ok": False,
                    "reason": "concurrent_modification",
                    "attempts": attempt + 1,
                    "cleaned_orphans": cleaned_orphans,
                    "changed_files": changes,
                    "elapsed_ms": elapsed_ms,
                    "error_count": 1,
                    "issues": [
                        {
                            "level": "ERROR",
                            "code": "CONCURRENT_MODIFICATION",
                            "file": "INDEX.tsv",
                            "message": f"索引构建期间源文件发生变化（新增: {changes['added']}, 删除: {changes['removed']}, 修改: {changes['modified']}），已中止发布以防新旧版本错配",
                        }
                    ],
                    "message": "构建期间检测到文件变动，重试后仍不一致，已中止提交并保留原索引。",
                }

            # Publish both files; handle partial interruption cleanly
            try:
                os.replace(tmp_index, index_path)
                if _between_replace_hook is not None:
                    _between_replace_hook()
                os.replace(tmp_state, state_path)
            except Exception as exc:
                tmp_index.unlink(missing_ok=True)
                tmp_state.unlink(missing_ok=True)
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
                return {
                    "ok": False,
                    "reason": "publish_interrupted",
                    "attempts": attempt + 1,
                    "cleaned_orphans": cleaned_orphans,
                    "elapsed_ms": elapsed_ms,
                    "error_count": 1,
                    "issues": [
                        {
                            "level": "ERROR",
                            "code": "PUBLISH_INTERRUPTED",
                            "file": "INDEX.tsv / index-state.json",
                            "message": f"双文件发布阶段发生中断: {exc}；请重新执行 build-index 恢复一致性",
                        }
                    ],
                    "message": f"索引发布过程被中断 ({exc})，当前索引可能处于不一致状态，请重新运行 build-index 恢复。",
                }

            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            return {
                "ok": True,
                "attempts": attempt + 1,
                "cleaned_orphans": cleaned_orphans,
                "elapsed_ms": elapsed_ms,
                "note_count": len(rows),
                "index_path": str(index_path),
                "index_size_bytes": len(index_bytes),
                "index_sha256": index_hash,
                "warning_count": val["warning_count"],
                "issues": val["issues"],
            }

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "ok": False,
            "reason": "concurrent_modification",
            "cleaned_orphans": cleaned_orphans,
            "elapsed_ms": elapsed_ms,
            "error_count": 1,
            "issues": [],
            "message": "构建期间检测到持续并发修改，已中止提交。",
        }


def check_index_freshness(root: Path) -> dict[str, Any]:
    root = root.resolve()
    vault_dir = root / "vault"
    mgmt_dir = vault_dir / "00-管理中心"
    state_dir = root / ".pkb"
    index_path = mgmt_dir / "INDEX.tsv"
    state_path = state_dir / "index-state.json"

    wal = read_wal(root)
    if wal is not None:
        if is_write_locked(root):
            return {
                "fresh": False,
                "reason": "write_in_progress",
                "message": "检测到有写入事务正在运行，请稍后重试检索",
            }
        return {
            "fresh": False,
            "reason": "incomplete_write_tx",
            "message": f"检测到未完成的写入事务 (stage={wal.get('stage')})，请先执行 recover 恢复后再检索",
        }

    leftover_tmps = list_controlled_publish_tmps(root)
    if leftover_tmps:
        if is_write_locked(root):
            return {
                "fresh": False,
                "reason": "publish_in_progress",
                "message": "检测到有索引发布或写入任务正在运行，请稍后重试检索",
            }
        return {
            "fresh": False,
            "reason": "incomplete_publish",
            "message": f"检测到已中断发布任务留下的受控临时文件 ({', '.join(p.name for p in leftover_tmps)})，请先执行 build-index 或 recover 恢复",
        }

    if not index_path.is_file():
        return {"fresh": False, "reason": "missing_index", "message": "INDEX.tsv 不存在，请先执行 build-index"}
    if not state_path.is_file():
        return {"fresh": False, "reason": "missing_state", "message": ".pkb/index-state.json 不存在，无法确认索引新鲜度，请先执行 build-index"}

    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"fresh": False, "reason": "corrupted_state", "message": f"index-state.json 损坏: {exc}"}

    actual_idx_hash = sha256_file(index_path)
    if actual_idx_hash != state.get("index_sha256"):
        return {
            "fresh": False,
            "reason": "index_state_mismatch",
            "message": "INDEX.tsv 与 index-state.json 记录的索引哈希不一致（可能为双文件发布中断或手工篡改），拒绝使用当前索引，请重新执行 build-index",
        }

    recorded_files: dict[str, dict[str, Any]] = state.get("files") or {}
    current_paths = {p.relative_to(vault_dir).as_posix(): p for p in discover_formal_notes(vault_dir)}

    added = sorted(set(current_paths) - set(recorded_files))
    removed = sorted(set(recorded_files) - set(current_paths))
    modified: list[str] = []

    for rel, p in sorted(current_paths.items()):
        if rel not in recorded_files:
            continue
        rec = recorded_files[rel]
        if sha256_file(p) != rec.get("sha256"):
            modified.append(rel)

    if added or removed or modified:
        details: list[str] = []
        if added:
            details.append(f"新增: {', '.join(added)}")
        if removed:
            details.append(f"删除: {', '.join(removed)}")
        if modified:
            details.append(f"修改: {', '.join(modified)}")
        return {
            "fresh": False,
            "reason": "stale",
            "added": added,
            "removed": removed,
            "modified": modified,
            "message": f"检测到索引已过期（{'; '.join(details)}），拒绝返回可能过时结果，请先运行 build-index",
        }

    return {"fresh": True, "reason": "ok", "message": "索引有效且最新"}


def _build_search_item(
    row: dict[str, str],
    row_tags: list[str],
    row_rev: bool,
    *,
    match_type: str = "direct",
    matched_via: list[str] | None = None,
) -> dict[str, Any]:
    flags: list[str] = []
    if row["status"] in ("outdated", "superseded", "disputed", "unverified"):
        flags.append(f"status={row['status']}")
    if row_rev:
        flags.append("review_required=true")
    return {
        "id": row["id"],
        "type": row["type"],
        "title": row["title"],
        "summary": row["summary"],
        "tags": row_tags,
        "evidence": row["evidence"],
        "status": row["status"],
        "review_required": row_rev,
        "updated": row["updated"],
        "depends_on": [d for d in row["depends_on"].split(",") if d],
        "rel_path": row["rel_path"],
        "caution_flags": flags,
        "match_type": match_type,
        "matched_via": matched_via if matched_via is not None else [],
    }


def _row_passes_filters(
    row: dict[str, str],
    *,
    norm_tags: list[str],
    note_type: str | None,
    status: str | None,
    review_required: bool | None,
) -> tuple[bool, list[str], bool]:
    row_rev = row["review_required"].lower() == "true"
    row_tags = [t.strip() for t in row["tags"].split(",") if t.strip()]
    if note_type and row["type"] != note_type:
        return False, row_tags, row_rev
    if status and row["status"] != status:
        return False, row_tags, row_rev
    if review_required is not None and row_rev != review_required:
        return False, row_tags, row_rev
    row_tags_low = [t.lower() for t in row_tags]
    if norm_tags and not all(any(nt in rt for rt in row_tags_low) for nt in norm_tags):
        return False, row_tags, row_rev
    return True, row_tags, row_rev


def _score_query_match(row: dict[str, str], q_low: str) -> int:
    row_tags_low = [t.strip().lower() for t in row["tags"].split(",") if t.strip()]
    score = 0
    if q_low == row["id"].lower():
        score += 100
    if q_low in row["title"].lower():
        score += 40
    if any(q_low in rt for rt in row_tags_low):
        score += 25
    if q_low in row["summary"].lower():
        score += 15
    if q_low in row["rel_path"].lower():
        score += 10
    return score


def search_index(
    root: Path,
    *,
    entry_id: str | None = None,
    query: str | None = None,
    title: str | None = None,
    summary: str | None = None,
    tags: list[str] | None = None,
    note_type: str | None = None,
    status: str | None = None,
    review_required: bool | None = None,
    limit: int = 5,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    root = root.resolve()
    freshness = check_index_freshness(root)
    if not freshness["fresh"]:
        return {
            "ok": False,
            "index_status": freshness["reason"],
            "message": freshness["message"],
            "freshness": freshness,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "results": [],
        }

    index_path = root / "vault" / "00-管理中心" / "INDEX.tsv"
    with index_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="\t")
        rows = list(reader)

    norm_tags = [t.strip().lower() for item in (tags or []) for t in item.split(",") if t.strip()]
    q_low = query.strip().lower() if query else ""
    t_low = title.strip().lower() if title else ""
    s_low = summary.strip().lower() if summary else ""
    id_up = entry_id.strip().upper() if entry_id else ""

    strict_mode = bool(id_up or t_low or s_low or not q_low)
    candidates: list[tuple[int, int, dict[str, Any]]] = []

    if strict_mode:
        # Exact ID / strict title / strict summary / filter-only mode: never expand related items
        for row in rows:
            if id_up and row["id"].upper() != id_up:
                continue
            if t_low and t_low not in row["title"].lower():
                continue
            if s_low and s_low not in row["summary"].lower():
                continue
            ok, row_tags, row_rev = _row_passes_filters(
                row,
                norm_tags=norm_tags,
                note_type=note_type,
                status=status,
                review_required=review_required,
            )
            if not ok:
                continue

            score = 100 if id_up else 0
            if q_low:
                q_score = _score_query_match(row, q_low)
                if q_score == 0:
                    continue
                score += q_score
            if t_low:
                score += 40
            if s_low:
                score += 15
            item = _build_search_item(row, row_tags, row_rev, match_type="direct", matched_via=[])
            candidates.append((0, score, item))
    else:
        # Broad --query mode:
        # 1) Find all direct hits across the whole index before applying type/status/tag/review filters
        direct_hits: dict[str, tuple[int, dict[str, str]]] = {}
        for row in rows:
            score = _score_query_match(row, q_low)
            if score > 0:
                direct_hits[row["id"]] = (score, row)

        # 2) Compute 1-hop formal dependents from direct hits (no recursion, deduplicated)
        merged_map: dict[str, tuple[int, int, dict[str, str], str, list[str]]] = {}
        for nid, (score, row) in direct_hits.items():
            merged_map[nid] = (0, score, row, "direct", [])

        for row in rows:
            nid = row["id"]
            if nid in merged_map:
                continue
            deps = [d for d in row["depends_on"].split(",") if d]
            via = sorted(d for d in deps if d in direct_hits)
            if via:
                merged_map[nid] = (1, len(via) * 10, row, "related", via)

        # 3) Apply final type/status/tag/review filters to the unified candidate set
        for nid, (tier, score, row, mtype, via) in merged_map.items():
            ok, row_tags, row_rev = _row_passes_filters(
                row,
                norm_tags=norm_tags,
                note_type=note_type,
                status=status,
                review_required=review_required,
            )
            if not ok:
                continue
            item = _build_search_item(row, row_tags, row_rev, match_type=mtype, matched_via=via)
            candidates.append((tier, score, item))

    # Direct hits always precede related hits; then descending score, then stable type & id order
    candidates.sort(key=lambda c: (c[0], -c[1], TYPE_ORDER.get(c[2]["type"], 9), c[2]["id"]))
    capped = [item for _, _, item in candidates[: max(1, limit)]]
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    return {
        "ok": True,
        "index_status": "fresh",
        "elapsed_ms": elapsed_ms,
        "total_matched": len(candidates),
        "returned": len(capped),
        "results": capped,
    }
