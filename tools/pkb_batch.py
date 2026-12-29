"""Lightweight Serial Batch Processing Pipeline for Media & Documents (Task 05-A).

Strictly follows 05-A §6 & §7 constraints:
- Processes ONLY explicitly authorized paths/directories (`validate_authorized_path`).
- Serial execution only (never parallel GPU/VLM contention).
- Deduplicates within a batch by original file SHA-256 (`source_sha256`).
- Supports `--list-only`, checkpoint `--resume`, `--max-items`, and `pause_file` stop.
- Runs `M1-READ -> M2-DIGEST -> M3-INGEST (mode="plan")` ONLY (never auto-confirms or writes Vault).
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import time
from pathlib import Path
from pkb_runtime import WORKSPACE, DATABASE, INBOX
from typing import Any, Callable

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from pkb_audit import run_audited_task  # noqa: E402
from pkb_digest import run_m2_digest  # noqa: E402
from pkb_ingest import run_m3_ingest  # noqa: E402
from pkb_media import (  # noqa: E402
    MEDIA_EXTRACT_SCHEMA,
    SUPPORTED_MEDIA_EXTS,
    BasaltSessionController,
    probe_media_file,
    resolve_media_python,
)
from pkb_qwen_manager import (  # noqa: E402
    BASALT_BASE,
    RAM_GUARD_GIB,
    default_basalt_llm_call,
    get_avail_ram_gb,
)
from pkb_read import (  # noqa: E402
    compute_file_sha256,
    detect_source_format,
    run_m1_read,
    validate_authorized_path,
)

BATCH_SCHEMA_VERSION = "pkb-batch-0.1"
SUPPORTED_BATCH_EXTS = {
    ".txt",
    ".md",
    ".markdown",
    ".html",
    ".htm",
    ".json",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
} | SUPPORTED_MEDIA_EXTS


def _collect_target_files(
    *,
    files: list[Path] | None,
    directory: Path | None,
    recursive: bool,
    allowed_roots: list[Path],
) -> tuple[list[Path], list[dict[str, str]]]:
    candidates: list[Path] = []
    rejected: list[dict[str, str]] = []
    seen_resolved: set[Path] = set()

    def _add(p: Path, *, explicit: bool) -> None:
        ok, rp, err = validate_authorized_path(p, allowed_roots)
        if not ok or rp is None:
            rejected.append({"path": str(p), "reason": f"unauthorized:{err}"})
            return
        if not explicit and rp.suffix.lower() not in SUPPORTED_BATCH_EXTS:
            return
        if rp not in seen_resolved:
            seen_resolved.add(rp)
            candidates.append(rp)

    for fp in files or []:
        _add(Path(fp), explicit=True)

    if directory is not None:
        ok, d_res, d_err = validate_authorized_path(directory, allowed_roots)
        if not ok or d_res is None:
            # validate_authorized_path requires is_file(); validate directory parent/containment directly
            d_abs = Path(directory).resolve()
            inside = any(d_abs == r.resolve() or r.resolve() in d_abs.parents for r in allowed_roots)
            if not inside or not d_abs.is_dir():
                rejected.append({"path": str(directory), "reason": f"unauthorized_or_missing_dir:{d_err}"})
            else:
                it = sorted(d_abs.rglob("*") if recursive else d_abs.glob("*"))
                for child in it:
                    if child.is_file():
                        _add(child, explicit=False)
        elif d_res.is_dir():
            it = sorted(d_res.rglob("*") if recursive else d_res.glob("*"))
            for child in it:
                if child.is_file():
                    _add(child, explicit=False)

    return candidates, rejected


def _build_manifest(paths: list[Path], *, media_python: str | None) -> list[dict[str, Any]]:
    manifest: list[dict[str, Any]] = []
    for idx, p in enumerate(paths, start=1):
        fmt = detect_source_format(p)
        sha = compute_file_sha256(p)
        dur_s: float | None = None
        probe_err: str | None = None
        if fmt["source_type"] in {"audio", "video"} and fmt["supported"]:
            pr = probe_media_file(p, media_python=media_python)
            if pr.get("ok"):
                dur_s = float(pr.get("duration_seconds") or 0.0)
            else:
                probe_err = str(pr.get("error") or "probe_failed")
        manifest.append(
            {
                "index": idx,
                "path": str(p),
                "file_name": p.name,
                "source_type": fmt["source_type"],
                "supported": bool(fmt["supported"]),
                "size_bytes": p.stat().st_size,
                "source_sha256": sha,
                "duration_seconds": dur_s,
                "probe_error": probe_err,
            }
        )
    return manifest


def _format_batch_summary_md(report: dict[str, Any]) -> str:
    c = report["counts"]
    lines: list[str] = [
        f"# 批量消化汇总报告（{report['batch_id']}）",
        "",
        f"- **读取深度**：`{report['mode']}` | **来源性质**：`{report['source_origin']}`",
        f"- **文件总数**：`{c['total']}`（媒体总时长 `{report['total_media_duration_s']:.1f}s`）",
        (
            f"- **执行统计**：完成 `{c['completed']}` | 草稿待审 `{c.get('draft_review', 0)}` | 复用 `{c['reused']}` | "
            f"批内去重跳过 `{c['skipped_duplicate']}` | 待复核 `{c['review_required']}` | "
            f"失败 `{c['failed']}` | 暂停未跑 `{c['pending']}`"
        ),
        (
            f"- **资源与耗时**：总耗时 `{report['total_elapsed_s']:.2f}s` | "
            f"模型请求 `{report['total_model_calls']}` 次 | 总 Token `{report['total_tokens']}` | "
            f"Basalt 重启 `{report['resource_telemetry'].get('basalt_restarts', 0)}` 次 | "
            f"RAM 区间 `{report['resource_telemetry'].get('ram_min_gb')}–{report['resource_telemetry'].get('ram_max_gb')} GiB`"
        ),
        "",
        "## 逐文件消化与入库建议（仅停在 M3 计划，未自动提交）",
    ]
    for item in report["items"]:
        dur_txt = f" ({item['duration_seconds']:.1f}s)" if item.get("duration_seconds") is not None else ""
        lines.append(
            f"- **{item['file_name']}**{dur_txt} | 状态=`{item['status']}` | 原件SHA256前缀=`{item['source_sha256'][:12]}`"
        )
        if item.get("topic_summary"):
            lines.append(f"  - 主题与价值：{item['topic_summary']}")
        if item.get("new_vs_duplicate"):
            lines.append(f"  - 增量与重复：{item['new_vs_duplicate']}")
        if item.get("ingest_recommendation"):
            lines.append(f"  - 入库或暂缓建议：{item['ingest_recommendation']}")
        if item.get("reason"):
            lines.append(f"  - 说明/失败原因：{item['reason']}")
    if report["action_items"]:
        lines.extend(["", "## 需要用户或 Astra 处理的事项"])
        for act in report["action_items"]:
            lines.append(f"- {act}")
    else:
        lines.extend(["", "## 需要用户或 Astra 处理的事项", "- 暂无阻断升级事项；如需入库请对单个推荐条目显式运行 preview 与确认。"])
    return "\n".join(lines)


def run_batch_pipeline(
    pkb_root: Path,
    *,
    files: list[Path] | None = None,
    directory: Path | None = None,
    recursive: bool = False,
    allowed_roots: list[Path] | None = None,
    mode: str = "standard",
    work_dir: Path,
    audit_root: Path | None = None,
    profile_path: Path | None = None,
    source_origin: str = "external",
    user_focus: str | None = None,
    list_only: bool = False,
    resume: bool = False,
    max_items: int | None = None,
    pause_file: Path | None = None,
    allow_non_core_draft: bool = True,
    auto_start_basalt: bool = True,
    basalt_url: str = BASALT_BASE,
    recycle_ram_gb: float = 5.5,
    llm_call: Callable[..., dict[str, Any]] | None = None,
    asr_runner: Callable[..., dict[str, Any]] | None = None,
    visual_runner: Callable[..., dict[str, Any]] | None = None,
    probe_runner: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Serial batch M1->M2->M3(plan) runner with checkpoint resume, dedup, and audit logging."""
    pkb_root = Path(pkb_root).resolve()
    ws_root = WORKSPACE
    eff_roots = [Path(r).resolve() for r in allowed_roots] if allowed_roots is not None else [INBOX, ws_root / "raw", ws_root / "knowledge"]
    eff_audit_root = Path(audit_root).resolve() if audit_root is not None else pkb_root
    eff_work = Path(work_dir).resolve()
    eff_work.mkdir(parents=True, exist_ok=True)
    batch_id = f"batch-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}"
    t_batch_0 = time.perf_counter()

    media_py = None if (probe_runner and asr_runner and visual_runner) else resolve_media_python()
    paths, rejected_paths = _collect_target_files(files=files, directory=directory, recursive=recursive, allowed_roots=eff_roots)
    manifest = _build_manifest(paths, media_python=media_py)

    if list_only:
        return {
            "ok": True,
            "schema_version": BATCH_SCHEMA_VERSION,
            "status": "list_only",
            "batch_id": batch_id,
            "mode": mode,
            "files_count": len(manifest),
            "total_media_duration_s": round(sum(float(m.get("duration_seconds") or 0.0) for m in manifest), 2),
            "manifest": manifest,
            "rejected_paths": rejected_paths,
            "auto_committed": False,
        }

    state_file = eff_work / "batch_state.json"
    prev_completed_by_sha: dict[str, dict[str, Any]] = {}
    if resume and state_file.is_file():
        try:
            prev_obj = json.loads(state_file.read_text(encoding="utf-8"))
            for prev_item in prev_obj.get("items") or []:
                if (
                    isinstance(prev_item, dict)
                    and prev_item.get("status") in {"completed", "reused_completed"}
                    and prev_item.get("mode") == mode
                    and prev_item.get("source_sha256")
                ):
                    prev_completed_by_sha[str(prev_item["source_sha256"])] = prev_item
        except Exception:
            prev_completed_by_sha = {}

    holder: dict[str, Any] = {}

    def _exec(ctx: Any) -> dict[str, Any]:
        nonlocal holder
        basalt_ctrl = BasaltSessionController(
            audit_root=eff_audit_root,
            basalt_url=basalt_url,
            auto_start=auto_start_basalt,
            recycle_ram_gb=recycle_ram_gb,
        )
        items_out: list[dict[str, Any]] = []
        seen_shas_this_batch: dict[str, str] = {}
        processed_new_count = 0
        paused_reason: str | None = None
        action_items: list[str] = []

        for rej in rejected_paths:
            items_out.append(
                {
                    "index": 0,
                    "file_name": Path(rej["path"]).name,
                    "path": rej["path"],
                    "source_sha256": "",
                    "duration_seconds": None,
                    "mode": mode,
                    "status": "failed",
                    "reason": rej["reason"],
                    "model_calls": 0,
                    "tokens": 0,
                }
            )
            action_items.append(f"路径未授权已拦截：{rej['path']}（{rej['reason']}）")

        def _save_state() -> None:
            state_file.write_text(
                json.dumps(
                    {
                        "schema_version": BATCH_SCHEMA_VERSION,
                        "batch_id": batch_id,
                        "mode": mode,
                        "updated_at": dt.datetime.now().isoformat(timespec="seconds"),
                        "paused_reason": paused_reason,
                        "items": items_out,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )

        try:
            for idx, m in enumerate(manifest):
                fpath = Path(m["path"])
                sha = m["source_sha256"]
                fname = m["file_name"]
                dur_s = m.get("duration_seconds")

                # Duplicate inside same batch by FULL original SHA-256
                if sha in seen_shas_this_batch:
                    items_out.append(
                        {
                            "index": m["index"],
                            "file_name": fname,
                            "path": str(fpath),
                            "source_type": m["source_type"],
                            "source_sha256": sha,
                            "duration_seconds": dur_s,
                            "mode": mode,
                            "status": "skipped_duplicate",
                            "reason": f"批内原件 SHA-256 与 `{seen_shas_this_batch[sha]}` 完全一致，跳过重复处理",
                            "ingest_recommendation": "skip_duplicate",
                            "model_calls": 0,
                            "tokens": 0,
                        }
                    )
                    _save_state()
                    continue

                # Resume reuse if unchanged
                if resume and sha in prev_completed_by_sha:
                    cached = dict(prev_completed_by_sha[sha])
                    cached["index"] = m["index"]
                    cached["status"] = "reused_completed"
                    cached["reason"] = "断点续跑复用上次已完成结果（原件 SHA-256 与读取深度未变）"
                    items_out.append(cached)
                    seen_shas_this_batch[sha] = fname
                    _save_state()
                    continue

                # User pause check before starting heavy item
                if pause_file is not None and Path(pause_file).exists():
                    paused_reason = f"检测到暂停信号文件 {pause_file}"
                elif max_items is not None and processed_new_count >= max_items:
                    paused_reason = f"达到单轮上限 max_items={max_items}"
                elif get_avail_ram_gb() < RAM_GUARD_GIB:
                    basalt_ctrl.stop_owned("batch_low_ram")
                    if get_avail_ram_gb() < RAM_GUARD_GIB:
                        paused_reason = f"ram_below_guard:{get_avail_ram_gb()}GiB"

                if paused_reason is not None:
                    for rem in manifest[idx:]:
                        items_out.append(
                            {
                                "index": rem["index"],
                                "file_name": rem["file_name"],
                                "path": rem["path"],
                                "source_type": rem["source_type"],
                                "source_sha256": rem["source_sha256"],
                                "duration_seconds": rem.get("duration_seconds"),
                                "mode": mode,
                                "status": "pending",
                                "reason": paused_reason,
                                "model_calls": 0,
                                "tokens": 0,
                            }
                        )
                    _save_state()
                    break

                processed_new_count += 1
                seen_shas_this_batch[sha] = fname
                item_work = eff_work / f"item_{m['index']:03d}_{sha[:8]}"
                item_work.mkdir(parents=True, exist_ok=True)
                t_item_0 = time.perf_counter()

                try:
                    if not m["supported"]:
                        items_out.append(
                            {
                                "index": m["index"],
                                "file_name": fname,
                                "path": str(fpath),
                                "source_type": m["source_type"],
                                "source_sha256": sha,
                                "duration_seconds": dur_s,
                                "mode": mode,
                                "status": "failed",
                                "reason": f"暂不支持格式: {m['source_type']}",
                                "model_calls": 0,
                                "tokens": 0,
                            }
                        )
                        _save_state()
                        continue

                    # Separate Basalt cleanly before Whisper ASR if media needs ASR
                    eff_m1_auto = bool(auto_start_basalt) if (llm_call is None and m["source_type"] in {"audio", "video"}) else False
                    if m["source_type"] in {"audio", "video"} and llm_call is None:
                        basalt_ctrl.stop_owned(f"before_item_{m['index']}_media")

                    m1 = run_m1_read(
                        fpath,
                        mode=mode,
                        allowed_roots=eff_roots,
                        audit_root=eff_audit_root,
                        work_dir=item_work / "m1",
                        resume=resume,
                        auto_start_basalt=eff_m1_auto,
                        basalt_url=basalt_url,
                        llm_call=llm_call,
                        user_focus=user_focus,
                        asr_runner=asr_runner,
                        visual_runner=visual_runner,
                        probe_runner=probe_runner,
                    )
                    # Note: for pure text/image items that only found Basalt offline (not 3 GiB memory guard), let controller start Basalt once:
                    if (
                        m["source_type"] not in {"audio", "video"}
                        and m1.get("read_status") == "degraded_deterministic"
                        and "image_memory_guard_triggered" not in (m1.get("caution_flags") or [])
                        and llm_call is None
                    ):
                        ok_b, _ = basalt_ctrl.ensure_ready(f"item_{m['index']}_m1_retry")
                        if ok_b:
                            m1 = run_m1_read(
                                fpath,
                                mode=mode,
                                allowed_roots=eff_roots,
                                audit_root=eff_audit_root,
                                work_dir=item_work / "m1",
                                auto_start_basalt=False,
                                basalt_url=basalt_url,
                            )

                    # Image memory-guard fallback: recycle owned Basalt and retry ONCE in quick mode
                    if (
                        m["source_type"] == "image"
                        and mode in {"standard", "deep"}
                        and llm_call is None
                        and (
                            "image_memory_guard_triggered" in (m1.get("caution_flags") or [])
                            or (m1.get("read_status") == "error" and "memory" in str(m1.get("error") or "").lower())
                        )
                    ):
                        basalt_ctrl.stop_owned(f"image_mem_guard_recycle_{m['index']}")
                        if get_avail_ram_gb() >= RAM_GUARD_GIB:
                            ok_q, _ = basalt_ctrl.ensure_ready(f"item_{m['index']}_img_quick")
                            if ok_q:
                                m1_q = run_m1_read(
                                    fpath,
                                    mode="quick",
                                    allowed_roots=eff_roots,
                                    audit_root=eff_audit_root,
                                    work_dir=item_work / "m1",
                                    auto_start_basalt=False,
                                    basalt_url=basalt_url,
                                )
                                m1_q["degraded_from_mode"] = mode
                                m1_q["degraded_to_mode"] = "quick"
                                m1_q.setdefault("caution_flags", [])
                                if "image_memory_guard_degraded_to_quick" not in m1_q["caution_flags"]:
                                    m1_q["caution_flags"].append("image_memory_guard_degraded_to_quick")
                                m1_q.setdefault("extraction_gaps", []).append(
                                    f"图片 {mode} 模式触发 3 GiB 内存保护，已重启服务并自动降级为 quick 整图读取（仅人工审阅）"
                                )
                                m1 = m1_q

                    (item_work / "m1.json").write_text(json.dumps(m1, ensure_ascii=False, indent=2), encoding="utf-8")

                    if m1.get("read_status") in {"error", "rejected_unauthorized_path", "quarantined_injection", "unsupported"}:
                        st = "review_required" if m1.get("read_status") == "quarantined_injection" else "failed"
                        items_out.append(
                            {
                                "index": m["index"],
                                "file_name": fname,
                                "path": str(fpath),
                                "source_type": m["source_type"],
                                "source_sha256": sha,
                                "duration_seconds": dur_s,
                                "mode": mode,
                                "status": st,
                                "reason": "; ".join(m1.get("extraction_gaps") or m1.get("caution_flags") or [str(m1.get("read_status"))]),
                                "topic_summary": str(m1.get("summary") or "")[:140],
                                "ingest_recommendation": "defer_review",
                                "m1_run_id": m1.get("run_id"),
                                "model_calls": int(m1.get("model_calls") or 0),
                                "tokens": int(((m1.get("token_usage") or {}).get("total_tokens")) or 0),
                                "elapsed_s": round(time.perf_counter() - t_item_0, 2),
                            }
                        )
                        if st == "review_required":
                            action_items.append(f"{fname} 触发安全隔离，请交 Astra 复核（run_id={m1.get('run_id')}）")
                        _save_state()
                        continue

                    # Separate/recycle Basalt cleanly before M2-DIGEST
                    eff_m2_llm = llm_call
                    if llm_call is None:
                        ok_b2, err_b2 = basalt_ctrl.ensure_ready(f"item_{m['index']}_m2", force_recycle=True)
                        if not ok_b2:
                            items_out.append(
                                {
                                    "index": m["index"],
                                    "file_name": fname,
                                    "path": str(fpath),
                                    "source_type": m["source_type"],
                                    "source_sha256": sha,
                                    "duration_seconds": dur_s,
                                    "mode": mode,
                                    "status": "failed",
                                    "reason": f"Basalt 在 M2 阶段不可用: {err_b2}",
                                    "model_calls": int(m1.get("model_calls") or 0),
                                    "tokens": int(((m1.get("token_usage") or {}).get("total_tokens")) or 0),
                                    "elapsed_s": round(time.perf_counter() - t_item_0, 2),
                                }
                            )
                            _save_state()
                            continue

                        def _m2_basalt(**kw: Any) -> dict[str, Any]:
                            # M2-DIGEST makes several separate model calls (Stage 2A, optional M4
                            # semantic fallback, Stage 2B). Check RAM at EVERY stage boundary so a
                            # long item cannot accumulate model memory until it hits the hard guard.
                            # ensure_ready() only ever stops the Basalt process this batch started.
                            ok_step, err_step = basalt_ctrl.ensure_ready(
                                f"item_{m['index']}_m2_{kw['schema_name']}"
                            )
                            if not ok_step:
                                # run_m2_digest turns MemoryError into a safe degraded result and
                                # keeps usage already accumulated from the stages that did run.
                                raise MemoryError(str(err_step or "ram_below_guard"))
                            return default_basalt_llm_call(
                                kw["prompt"],
                                schema_name=kw["schema_name"],
                                schema_obj=kw["schema_obj"],
                                max_tokens=kw["max_tokens"],
                                base_url=basalt_url,
                            )

                        eff_m2_llm = _m2_basalt

                    m1_qa = m1.get("quality_assessment") or {}
                    use_draft = bool(
                        allow_non_core_draft
                        and m1_qa.get("admission_tier") == "human_review_only"
                        and m1_qa.get("draft_review_eligible") is True
                    )
                    m2 = run_m2_digest(
                        pkb_root,
                        m1_result=m1,
                        audit_root=eff_audit_root,
                        profile_path=profile_path,
                        source_origin=source_origin,
                        allow_draft_review=use_draft,
                        auto_start_basalt=False,
                        basalt_url=basalt_url,
                        llm_client=eff_m2_llm,
                    )
                    (item_work / "m2.json").write_text(json.dumps(m2, ensure_ascii=False, indent=2), encoding="utf-8")

                    m3_plan: dict[str, Any] | None = None
                    if m2.get("ready_for_m3"):
                        m3_plan = run_m3_ingest(
                            pkb_root,
                            m2_result=m2,
                            m1_result=m1,
                            mode="plan",
                            source_origin=source_origin,
                            task_key=f"{batch_id}-{sha[:10]}",
                            audit_root=eff_audit_root,
                        )
                        (item_work / "m3_plan.json").write_text(json.dumps(m3_plan, ensure_ascii=False, indent=2), encoding="utf-8")

                    akus = m2.get("atomic_units") or []
                    dups = [u.get("topic_anchor") for u in akus if u.get("relation_to_existing") == "duplicate"]
                    news = [u.get("topic_anchor") for u in akus if u.get("relation_to_existing") in {"incremental", "no_match_found", "scope_shift"}]
                    new_vs_dup = f"新增/增量={len(news)}({','.join(str(x) for x in news[:3])})；重复={len(dups)}"

                    esc = (m2.get("escalation") or {}).get("escalation_required")
                    item_calls = int(m1.get("model_calls") or 0) + int(((m2.get("metrics") or {}).get("total_model_calls")) or 0)
                    item_tok = int(((m1.get("token_usage") or {}).get("total_tokens")) or 0) + int(
                        (((m2.get("metrics") or {}).get("token_usage") or {}).get("total_tokens")) or 0
                    )

                    if use_draft and m2.get("status") == "ok" and not esc and not m2.get("ready_for_m3"):
                        st_item = "draft_review"
                        rec_str = "已生成人工审阅草稿（存在非核心差异/内存降级，ready_for_m3=false，需人工核实后再决定是否入库）"
                        action_items.append(f"{fname} 已生成 M2 审阅草稿（待核实非核心差异，未进 M3）")
                    elif esc or m2.get("status") == "escalate_to_l3" or not m2.get("ready_for_m3"):
                        st_item = "review_required"
                        rec_str = f"暂停入库（原因: {m2.get('status')} / {((m2.get('m3_admission') or {}).get('blocking_reasons')) or []}）"
                        action_items.append(f"{fname} 需复核/Astra 裁决（{rec_str}）")
                    else:
                        st_item = "completed"
                        acts = [a.get("action_type") for a in ((m3_plan or {}).get("ingest_plan") or {}).get("actions") or []]
                        rec_str = f"M3 计划就绪: {', '.join(acts) or 'plan_ready'}"

                    items_out.append(
                        {
                            "index": m["index"],
                            "file_name": fname,
                            "path": str(fpath),
                            "source_type": m["source_type"],
                            "source_sha256": sha,
                            "duration_seconds": dur_s,
                            "mode": mode,
                            "status": st_item,
                            "topic_summary": str(m1.get("summary") or "")[:150],
                            "new_vs_duplicate": new_vs_dup,
                            "ingest_recommendation": rec_str,
                            "matched_goals": ((m2.get("value_assessment") or {}).get("user_goal_relevance") or {}).get("matched_goals") or [],
                            "m1_json": str(item_work / "m1.json"),
                            "m2_json": str(item_work / "m2.json"),
                            "m3_plan_json": str(item_work / "m3_plan.json") if m3_plan else None,
                            "m1_run_id": m1.get("run_id"),
                            "m2_run_id": m2.get("run_id"),
                            "m3_run_id": (m3_plan or {}).get("run_id"),
                            "model_calls": item_calls,
                            "tokens": item_tok,
                            "elapsed_s": round(time.perf_counter() - t_item_0, 2),
                        }
                    )
                except Exception as exc:
                    ctx.add_error("batch_item_failed", f"{fname}: {type(exc).__name__}:{exc}")
                    items_out.append(
                        {
                            "index": m["index"],
                            "file_name": fname,
                            "path": str(fpath),
                            "source_type": m["source_type"],
                            "source_sha256": sha,
                            "duration_seconds": dur_s,
                            "mode": mode,
                            "status": "failed",
                            "reason": f"{type(exc).__name__}:{exc}",
                            "model_calls": 0,
                            "tokens": 0,
                            "elapsed_s": round(time.perf_counter() - t_item_0, 2),
                        }
                    )
                    action_items.append(f"{fname} 处理异常已隔离：{type(exc).__name__}")
                _save_state()
        finally:
            basalt_ctrl.stop_owned("batch_complete")

        counts = {
            "total": len(manifest) + len(rejected_paths),
            "completed": sum(1 for x in items_out if x["status"] == "completed"),
            "draft_review": sum(1 for x in items_out if x["status"] == "draft_review"),
            "reused": sum(1 for x in items_out if x["status"] == "reused_completed"),
            "skipped_duplicate": sum(1 for x in items_out if x["status"] == "skipped_duplicate"),
            "review_required": sum(1 for x in items_out if x["status"] == "review_required"),
            "failed": sum(1 for x in items_out if x["status"] == "failed"),
            "pending": sum(1 for x in items_out if x["status"] == "pending"),
        }
        report = {
            "ok": True,
            "schema_version": BATCH_SCHEMA_VERSION,
            "batch_id": batch_id,
            "mode": mode,
            "source_origin": source_origin,
            "auto_committed": False,
            "paused_reason": paused_reason,
            "counts": counts,
            "total_media_duration_s": round(sum(float(m.get("duration_seconds") or 0.0) for m in manifest), 2),
            "total_elapsed_s": round(time.perf_counter() - t_batch_0, 2),
            "total_model_calls": sum(int(x.get("model_calls") or 0) for x in items_out),
            "total_tokens": sum(int(x.get("tokens") or 0) for x in items_out),
            "resource_telemetry": basalt_ctrl.telemetry(),
            "action_items": action_items,
            "items": items_out,
            "work_dir": str(eff_work),
        }
        summary_md = _format_batch_summary_md(report)
        report["human_summary_md"] = summary_md
        (eff_work / "batch_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        (eff_work / "batch_summary.md").write_text(summary_md, encoding="utf-8")
        ctx.set_changes(
            target_ids=[],
            applied=False,
            summary=f"batch_id={batch_id} total={counts['total']} ok={counts['completed']} reused={counts['reused']} dup={counts['skipped_duplicate']} rev={counts['review_required']} fail={counts['failed']}",
        )
        holder = report
        return report

    audit_res = run_audited_task(
        eff_audit_root,
        task_module="PKB-BATCH",
        task_summary=f"PKB-BATCH [{mode}]: {len(manifest)} files ({str(directory.name) if directory else 'explicit_list'})",
        actor="qwen4" if llm_call is None else "deterministic",
        model=None,  # Nested M1/M2/M4 runs log real model tokens & inference_calls individually (no double counting)
        skill_version="qwen4-pkb-manager-05a",
        input_ids=[f"BATCH:{m['source_sha256'][:12]}" for m in manifest[:20]],
        fn=_exec,
    )
    out = dict(holder)
    out["run_id"] = audit_res["run_id"]
    out["audit_status"] = audit_res["status"]
    out["audit_root"] = str(eff_audit_root)
    return out
