"""Read-only receipts for external PKB evidence. Never use a transcript as an original."""
from pathlib import Path
import hashlib
import json
import re


class ArchiveError(ValueError):
    pass


def _sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _child(root, key):
    rel = Path(key)
    path = (root / rel).resolve()
    if rel.anchor or ".." in rel.parts or not path.is_relative_to(root.resolve()):
        raise ArchiveError("archive_unsafe_path")
    return path


def bindings(root):
    root = Path(root).resolve()
    cfg = root / "archive-bindings.json"
    index = root.parent / "提取证据/07B_index.json"
    if not cfg.exists() and not index.exists():
        return {}
    try:
        rows = json.loads(cfg.read_bytes())
        result = {}
        for row in rows:
            sid = row["id"]
            if (not re.fullmatch(r"SRC-\d{6}", sid) or sid in result
                    or any(not re.fullmatch(r"[a-f0-9]{64}", row[k])
                           for k in ("manifest_sha256", "original_sha256"))):
                raise ArchiveError("archive_receipt_invalid")
            result[sid] = row
        if not result:
            raise ArchiveError("archive_receipt_empty")
        return result
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise ArchiveError("archive_receipt_invalid") from exc


def inspect_one(root, row):
    base = Path(root).resolve().parent
    sid = row["id"]
    original = row["original_sha256"]
    folder = _child(base, "提取证据/" + sid)
    try:
        data = _child(folder, "manifest.json").read_bytes()
        if hashlib.sha256(data).hexdigest() != row["manifest_sha256"]:
            raise ArchiveError("archive_manifest_mismatch")
        m = json.loads(data)
        if (m["id"] != sid or m["original_sha256"] != original or m["schema"] != 1
                or m["retention"] not in ("L2", "L3") or not m["files"]):
            raise ArchiveError("archive_identity_mismatch")
        for name, item in m["files"].items():
            if _sha(_child(folder, name)) != item["sha256"]:
                raise ArchiveError("archive_evidence_mismatch")
        source = _child(base, m["source"])
        if source.exists() and _sha(source) != original:
            raise ArchiveError("archive_source_changed")
        backup = None
        if m["retention"] == "L3":
            backup = _child(base, m["archive"])
            if _sha(backup) != original:
                raise ArchiveError("archive_original_mismatch")
        return {"id": sid, "retention": m["retention"], "source": source,
                "backup": backup, "files": len(m["files"]), "online": source.is_file()}
    except ArchiveError:
        raise
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ArchiveError("archive_incomplete") from exc


def resolve_source(root, reg, source, sha, explicit="", relocated=None):
    """Find one active receipt, then require actual original bytes before M3."""
    rows = bindings(root)
    sha = sha.lower()
    hits = [sid for sid, row in rows.items() if row["original_sha256"] == sha]
    records = reg.get("entries", [])
    if not hits:
        if explicit.strip().upper() in rows or any(
                e.get("id") in rows and Path(e.get("source_normalized") or "") == Path(source)
                for e in records if source):
            raise ArchiveError("archive_identity_mismatch")
        return None
    native = {e["id"] for e in records if e.get("status") in ("active","reserved")
              and e.get("raw_hash_role") == "original" and (e.get("raw_sha256") or "").lower() == sha}
    if len(set(hits) | native) != 1:
        raise ArchiveError("archive_ambiguous")
    sid = hits[0]
    if explicit.strip() and explicit.strip().upper() != sid:
        raise ArchiveError("archive_identity_mismatch")
    entries = [e for e in records if e.get("id") == sid]
    if len(entries) != 1 or entries[0].get("type") != "source" or entries[0].get("status") != "active":
        raise ArchiveError("archive_inactive_source")
    info = inspect_one(root, rows[sid])
    if Path(entries[0]["source_normalized"]) != info["source"]:
        raise ArchiveError("archive_registry_mismatch")
    candidate = Path(relocated) if relocated is not None else Path(source)
    if relocated is None and source and not candidate.exists():
        candidate = info["source"] if info["online"] else info["backup"]
    if not candidate or not candidate.is_file():
        raise ArchiveError("archive_original_required")
    try:
        if _sha(candidate) != sha:
            raise ArchiveError("archive_input_mismatch")
    except OSError as exc:
        raise ArchiveError("archive_input_unreadable") from exc
    return sid, candidate


def health(root, notes):
    result = {}
    try:
        rows = bindings(root)
    except ArchiveError as exc:
        return {"archive": {"error": str(exc)}}
    by_id = {n.meta.get("id"): n for n in notes}
    for sid, row in rows.items():
        try:
            info = inspect_one(root, row)
            note = by_id.get(sid)
            if (not note or note.meta.get("type") != "source"
                    or Path(note.meta.get("source") or "") != info["source"]
                    or note.meta.get("retention") != info["retention"]):
                raise ArchiveError("archive_note_mismatch")
            result[sid] = {"retention": info["retention"], "files": info["files"],
                           "online": info["online"], "backup_verified": bool(info["backup"])}
        except ArchiveError as exc:
            result[sid] = {"error": str(exc)}
    return result
