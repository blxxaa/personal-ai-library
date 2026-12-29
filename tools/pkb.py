"""CLI entry point for PKB deterministic tools (validate, build-index, search)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pkb_audit import create_escalation_request, generate_audit_digest, record_review, trace_run
from pkb_core import build_index, search_index, validate_pkb
from pkb_ops import check_impact, prepare_clear_review, prepare_impact_mark, prepare_rename
from pkb_write import (
    abandon_entry,
    apply_update,
    confirm_preview,
    migrate_registry,
    new_entry,
    prepare_update,
    recover_pkb,
)


def configure_stdio() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def parse_bool_arg(raw: str) -> bool:
    low = raw.strip().lower()
    if low in ("true", "1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    raise argparse.ArgumentTypeError(f"布尔参数须为 true/false，实际为: {raw!r}")


def print_validate_human(res: dict) -> None:
    print(f"[PKB validate] 根目录: {res['root']}")
    print(
        f"扫描正式笔记: {res['note_count']} | ERROR: {res['error_count']} | "
        f"WARNING: {res['warning_count']} | INFO: {res['info_count']}"
    )
    if res["issues"]:
        print("-" * 72)
        for iss in res["issues"]:
            print(f"[{iss['level']}] ({iss['code']}) {iss['file']}: {iss['message']}")
    else:
        print("校验通过：未发现任何异常。")


def print_build_human(res: dict) -> None:
    if not res["ok"]:
        print(f"[PKB build-index] 构建失败 ({res['elapsed_ms']} ms): {res['message']}")
        for iss in res.get("issues", []):
            if iss["level"] == "ERROR":
                print(f"  [ERROR] ({iss['code']}) {iss['file']}: {iss['message']}")
        return
    print(
        f"[PKB build-index] 构建成功 ({res['elapsed_ms']} ms) | 条目: {res['note_count']} | "
        f"大小: {res['index_size_bytes']} B | WARNING: {res['warning_count']}"
    )
    print(f"索引位置: {res['index_path']}")
    print(f"索引 SHA-256: {res['index_sha256']}")


def print_search_human(res: dict) -> None:
    if not res["ok"]:
        print(f"[PKB search] 拒绝检索 ({res['index_status']}): {res['message']}")
        return
    print(
        f"[PKB search] 索引状态: {res['index_status']} | 耗时: {res['elapsed_ms']} ms | "
        f"命中: {res['total_matched']} | 返回: {res['returned']}"
    )
    if not res["results"]:
        print("未找到匹配条目。")
        return
    print("-" * 72)
    for idx, r in enumerate(res["results"], 1):
        ev = r["evidence"] or "-"
        caution = f"  [注意: {', '.join(r['caution_flags'])}]" if r["caution_flags"] else ""
        deps = ", ".join(r["depends_on"]) if r["depends_on"] else "无"
        tags = ", ".join(r["tags"])
        if r.get("match_type") == "related":
            via_str = ", ".join(r.get("matched_via") or [])
            hit_tag = f"[关联命中 via: {via_str}]"
        else:
            hit_tag = "[直接命中]"
        print(f"{idx}. {r['id']} [{r['type']}] {r['title']}  {hit_tag}")
        print(f"   状态: {r['status']} | 证据: {ev} | 待复核: {r['review_required']} | 更新: {r['updated']}{caution}")
        print(f"   摘要: {r['summary']}")
        print(f"   标签: {tags} | 正式依赖: {deps}")
        print(f"   路径: {r['rel_path']}")


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    from pkb_runtime import DATABASE
    default_root = DATABASE

    parser = argparse.ArgumentParser(description="PKB 确定性校验、索引、检索与安全写入工具 (V0.5 + 03-B)")
    parser.add_argument("--root", type=Path, default=default_root, help="PKB 根目录（默认 PKB_ROOT 或用户目录下的 LocalPKB）")

    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="只读完整性校验")
    p_val.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_bld = sub.add_parser("build-index", help="校验并原子重建 INDEX.tsv")
    p_bld.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_sch = sub.add_parser("search", help="基于 INDEX.tsv 的轻量检索")
    p_sch.add_argument("--id", dest="entry_id", help="完整 ID 精确匹配")
    p_sch.add_argument("--query", help="综合关键词（匹配 ID/标题/摘要/标签）")
    p_sch.add_argument("--title", help="标题关键词")
    p_sch.add_argument("--summary", help="摘要关键词")
    p_sch.add_argument("--tag", action="append", help="标签筛选（可重复或逗号分隔）")
    p_sch.add_argument("--type", dest="note_type", choices=["source", "knowledge", "practice"], help="类型筛选")
    p_sch.add_argument("--status", choices=["unverified", "active", "disputed", "outdated", "superseded"], help="状态筛选")
    p_sch.add_argument("--review-required", type=parse_bool_arg, default=None, help="待复核筛选 true/false")
    p_sch.add_argument("--limit", type=int, default=5, help="最大返回条数（默认 5）")
    p_sch.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    p_new = sub.add_parser("new-entry", help="查重、自动发号并生成新条目预览（不直接写入正式库）")
    p_new.add_argument("--type", dest="note_type", required=True, choices=["source", "knowledge", "practice"])
    p_new.add_argument("--title", dest="short_title", required=True, help="中文短标题（不允许手工指定 ID）")
    p_new.add_argument("--summary", required=True, help="一句话摘要")
    p_new.add_argument("--tag", dest="tags", action="append", required=True, help="标签（可重复传入或逗号分隔）")
    p_new.add_argument("--subdir", default="", help="类型目录下的子路径（如 AI与知识管理）")
    p_new.add_argument("--task-key", default="", help="任务幂等标识，重复提交同一任务不重复发号")
    p_new.add_argument("--evidence", default=None)
    p_new.add_argument("--stage", default=None)
    p_new.add_argument("--status", default=None)
    p_new.add_argument("--retention", default="L1", choices=["L1", "L2", "L3"])
    p_new.add_argument("--source-kept", default="link_only", choices=["kept", "temp", "cleaned", "link_only", "external"])
    p_new.add_argument("--source", default="", help="原始 URL 或出处")
    p_new.add_argument("--raw-path", default="", help="相对 raw 根目录路径")
    p_new.add_argument("--raw-file", dest="raw_file_for_hash", type=Path, default=None, help="用于计算哈希查重与校验的本地文件")
    p_new.add_argument("--raw-hash-target", default="", help="相对 raw 根目录的实际校验对象")
    p_new.add_argument("--raw-hash-role", default="", choices=["", "original", "transcript", "derived"])
    p_new.add_argument("--env", default="", help="实践经验实测环境")
    p_new.add_argument("--tested-at", default="")
    p_new.add_argument("--verified-at", default="")
    p_new.add_argument("--result", default="pass", choices=["pass", "partial", "fail", "blocked"])
    p_new.add_argument("--scope", default="")
    p_new.add_argument("--limitations", default="")
    p_new.add_argument("--extraction-gaps", default="")
    p_new.add_argument("--priority", default="")
    p_new.add_argument("--body-file", type=Path, default=None, help="可选自定义正文 Markdown 文件")
    p_new.add_argument("--force-duplicate", action="store_true", help="显式强制忽略硬查重")
    p_new.add_argument("--json", action="store_true")

    p_abn = sub.add_parser("abandon-entry", help="作废未提交的预占编号（永不复用）")
    p_abn.add_argument("--id", dest="entry_id", required=True)
    p_abn.add_argument("--reason", default="user_abandoned")
    p_abn.add_argument("--json", action="store_true")

    p_prep = sub.add_parser("prepare-update", help="为已有条目生成更新预览并锁定 base_hash")
    p_prep.add_argument("--id", dest="entry_id", required=True)
    p_prep.add_argument("--content-file", type=Path, required=True, help="新内容 Markdown 文件路径")
    p_prep.add_argument("--json", action="store_true")

    p_cfm = sub.add_parser("confirm-preview", help="显式确认预览内容并记录确认哈希")
    p_cfm.add_argument("--preview", type=Path, required=True, help="preview.json 路径")
    p_cfm.add_argument("--json", action="store_true")

    p_app = sub.add_parser("apply-update", help="安全落盘已确认的预览并更新账本与索引")
    p_app.add_argument("--preview", type=Path, required=True, help="preview.json 路径")
    p_app.add_argument("--json", action="store_true")

    p_rec = sub.add_parser("recover", help="从异常中断、残余临时文件或 WAL 状态恢复一致性")
    p_rec.add_argument("--void-stale-reserved", action="store_true", help="将未落盘的预占编号标为 voided")
    p_rec.add_argument("--json", action="store_true")

    p_mig = sub.add_parser("migrate-registry", help="检查并升级人工账本的 raw_hash_role（默认只读预览）")
    p_mig.add_argument("--apply", action="store_true", help="执行迁移（先备份原账本）；不传此参数则只读预览")
    p_mig.add_argument("--json", action="store_true")

    p_imp = sub.add_parser("check-impact", help="关联影响分析（默认只读，支持 --prepare-mark 生成待确认预览）")
    p_imp.add_argument("--upstream", action="append", required=True, help="上游条目 ID（可重复传入或逗号分隔）")
    p_imp.add_argument("--depth", type=int, default=1, help="只读预览层数（默认 1，仅分析直接下游）")
    p_imp.add_argument("--reason", default="", help="自定义复核原因标签")
    p_imp.add_argument("--prepare-mark", action="store_true", help="生成直接下游待复核预览单（不直接写入）")
    p_imp.add_argument("--json", action="store_true")

    p_clr = sub.add_parser("clear-review", help="生成清除待复核标记的预览单")
    p_clr.add_argument("--id", dest="entry_id", required=True)
    p_clr.add_argument("--upstream", action="append", default=[], help="要清除原因的上游 ID")
    p_clr.add_argument("--all", dest="clear_all", action="store_true", help="清除全部复核原因")
    p_clr.add_argument("--json", action="store_true")

    p_ren = sub.add_parser("rename-entry", help="生成受控改名/同类型移子目录与链接同步预览单")
    p_ren.add_argument("--id", dest="entry_id", required=True)
    p_ren.add_argument("--new-title", default="", help="新中文短标题（保持永久 ID 前缀不变）")
    p_ren.add_argument("--new-subdir", default=None, help="同类型目录下的新子路径（空串表示移到类型根目录）")
    p_ren.add_argument("--json", action="store_true")

    p_atrace = sub.add_parser("audit-trace", help="按任务 run_id 查询完整执行记录与关联审查")
    p_atrace.add_argument("--run-id", required=True)
    p_atrace.add_argument("--json", action="store_true")

    p_adig = sub.add_parser("audit-digest", help="生成低 Token 定期审计摘要")
    p_adig.add_argument("--start-date", default=None, help="起始日期 YYYY-MM-DD")
    p_adig.add_argument("--end-date", default=None, help="结束日期 YYYY-MM-DD")
    p_adig.add_argument("--days", type=int, default=None, help="最近 N 天（默认 15）")
    p_adig.add_argument("--month", default=None, help="指定月份 YYYY-MM")
    p_adig.add_argument("--module", default=None, help="筛选模块（如 M1-READ）")
    p_adig.add_argument("--seed", type=int, default=20261220, help="分层抽样随机种子")
    p_adig.add_argument("--anomaly-limit", type=int, default=15, help="内联异常最大展示条数")
    p_adig.add_argument("--save", action="store_true", help="将摘要文件保存至 .pkb/audit/digests/")
    p_adig.add_argument("--json", action="store_true")

    p_arev = sub.add_parser("audit-review", help="追加审查或人工纠正回执（不改写历史运行记录）")
    p_arev.add_argument("--run-id", required=True)
    p_arev.add_argument("--reviewer", required=True)
    p_arev.add_argument("--verdict", required=True, choices=["pass", "minor_issue", "major_error", "rejected"])
    p_arev.add_argument("--mode", default="manual")
    p_arev.add_argument("--tag", dest="tags", action="append", default=[])
    p_arev.add_argument("--correction", default="")
    p_arev.add_argument("--unresolved", action="store_true")
    p_arev.add_argument("--notes", default="")
    p_arev.add_argument("--json", action="store_true")

    p_aesc = sub.add_parser("audit-escalate", help="生成本地上级 AI 结构化审查请求文件（不联网调外部模型）")
    p_aesc.add_argument("--goal", required=True)
    p_aesc.add_argument("--progress", required=True)
    p_aesc.add_argument("--id", dest="involved_ids", action="append", default=[])
    p_aesc.add_argument("--completed", action="append", default=[])
    p_aesc.add_argument("--reason", dest="reasons", action="append", required=True)
    p_aesc.add_argument("--evidence", action="append", default=[])
    p_aesc.add_argument("--suggestion", action="append", default=[])
    p_aesc.add_argument("--decision", dest="decisions", action="append", required=True)
    p_aesc.add_argument("--requires-user-auth", action="store_true")
    p_aesc.add_argument("--run-id", default=None)
    p_aesc.add_argument("--target-l3", default="astra_gpt_or_gemini")
    p_aesc.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "validate":
        res = validate_pkb(args.root)
        if args.json:
            out = {k: v for k, v in res.items() if k != "notes"}
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print_validate_human(res)
        return 0 if res["error_count"] == 0 else 1

    if args.command == "build-index":
        res = build_index(args.root)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print_build_human(res)
        return 0 if res["ok"] else 1

    if args.command == "search":
        res = search_index(
            args.root,
            entry_id=args.entry_id,
            query=args.query,
            title=args.title,
            summary=args.summary,
            tags=args.tag,
            note_type=args.note_type,
            status=args.status,
            review_required=args.review_required,
            limit=args.limit,
        )
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print_search_human(res)
        return 0 if res["ok"] else 1

    if args.command == "new-entry":
        tags = [t.strip() for item in args.tags for t in item.split(",") if t.strip()]
        body_text = args.body_file.read_text(encoding="utf-8-sig") if args.body_file else ""
        res = new_entry(
            args.root,
            note_type=args.note_type,
            short_title=args.short_title,
            summary=args.summary,
            tags=tags,
            subdir=args.subdir,
            task_key=args.task_key,
            evidence=args.evidence,
            stage=args.stage,
            status=args.status,
            retention=args.retention,
            source_kept=args.source_kept,
            source=args.source,
            raw_path=args.raw_path,
            raw_file_for_hash=args.raw_file_for_hash,
            raw_hash_target=args.raw_hash_target,
            raw_hash_role=args.raw_hash_role,
            env=args.env,
            tested_at=args.tested_at,
            verified_at=args.verified_at,
            result=args.result,
            scope=args.scope,
            limitations=args.limitations,
            extraction_gaps=args.extraction_gaps,
            priority=args.priority,
            body_content=body_text,
            force_duplicate=args.force_duplicate,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[new-entry] {res['message']} | ID={res.get('id', '-')}")
        return 0 if res["ok"] else 1

    if args.command == "abandon-entry":
        res = abandon_entry(args.root, args.entry_id, reason=args.reason)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[abandon-entry] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "prepare-update":
        content = args.content_file.read_text(encoding="utf-8-sig")
        res = prepare_update(args.root, entry_id=args.entry_id, new_content=content)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[prepare-update] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "confirm-preview":
        res = confirm_preview(args.root, args.preview)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[confirm-preview] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "apply-update":
        res = apply_update(args.root, args.preview)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[apply-update] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "recover":
        res = recover_pkb(args.root, void_stale_reserved=args.void_stale_reserved)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[recover] {res['message']} | actions={res.get('actions')}")
        return 0 if res["ok"] else 1

    if args.command == "migrate-registry":
        res = migrate_registry(args.root, apply=args.apply)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[migrate-registry] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "check-impact":
        ups = [u.strip() for item in args.upstream for u in item.split(",") if u.strip()]
        if args.prepare_mark:
            res = prepare_impact_mark(args.root, ups, custom_reason=args.reason)
        else:
            res = check_impact(args.root, ups, depth=args.depth, custom_reason=args.reason)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"[check-impact] {res['message']}")
            for d in res.get("direct_dependents", []):
                print(f"  - {d['id']} ({d['current_status']}) <- {d['triggered_by']} | 拟设原因: {d['proposed_review_reason']}")
        return 0 if res["ok"] else 1

    if args.command == "clear-review":
        ups = [u.strip() for item in args.upstream for u in item.split(",") if u.strip()]
        res = prepare_clear_review(args.root, args.entry_id, upstream_ids=ups, clear_all=args.clear_all)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[clear-review] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "rename-entry":
        res = prepare_rename(args.root, entry_id=args.entry_id, new_title=args.new_title, new_subdir=args.new_subdir)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[rename-entry] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "audit-trace":
        res = trace_run(args.root, args.run_id)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[audit-trace] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "audit-digest":
        res = generate_audit_digest(
            args.root,
            start_date=args.start_date,
            end_date=args.end_date,
            days=args.days,
            month=args.month,
            module=args.module,
            seed=args.seed,
            anomaly_inline_limit=args.anomaly_limit,
            save_files=args.save,
        )
        if args.json:
            out = {k: v for k, v in res.items() if k != "markdown"}
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(res["markdown"])
        return 0

    if args.command == "audit-review":
        res = record_review(
            args.root,
            target_run_id=args.run_id,
            reviewer=args.reviewer,
            verdict=args.verdict,
            audit_mode=args.mode,
            issue_tags=args.tags,
            correction_action=args.correction,
            unresolved_followup=args.unresolved,
            notes=args.notes,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[audit-review] {res['message']}")
        return 0 if res["ok"] else 1

    if args.command == "audit-escalate":
        res = create_escalation_request(
            args.root,
            task_goal=args.goal,
            current_progress=args.progress,
            involved_ids=args.involved_ids,
            completed_actions=args.completed,
            escalation_reasons=args.reasons,
            evidence_refs=args.evidence,
            qwen_suggestions=args.suggestion,
            decisions_required=args.decisions,
            requires_user_authorization=args.requires_user_auth,
            run_id=args.run_id,
            target_l3=args.target_l3,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[audit-escalate] {res['message']} -> {res['escalation_rel_path']}")
        return 0 if res["ok"] else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
