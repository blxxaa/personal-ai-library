# 中文使用指南

先完成 [README 的摄影练习](../README.md)。以下示例沿用同一 PowerShell 窗口。如果重新打开终端，先进入代码目录，再执行下面两行。

```powershell
$py = ".\.venv\Scripts\python.exe"
$env:PKB_ROOT = Join-Path $HOME "PhotoLibraryDemo"
```

## 笔记怎么分

| 类型 | 编号 | 建议记录 |
|---|---|---|
| 来源档案 source | SRC | 教程出处、作者主张、原文位置、没讲清的问题 |
| 主题知识 knowledge | KNW | 跨来源比较、适用条件、冲突和依据 |
| 实践经验 practice | EXP | 自己做了什么、测试环境、日期、结果和局限 |

例如，教程说白板能补光，可以先保留来源。在同一场景拍完对照照片之后，再写自己的实验记录。来源作者的结论不能代替实际测试。

## 数据放在哪里

- `vault` 存放可直接阅读的 Markdown 文件。文件开头的 YAML 保存编号、类型和标签等元数据。
- `inbox` 用于放待处理材料。`raw` 可存档原始材料。两者不会因为你新建一篇笔记就自动互相复制。
- `.pkb` 保存编号账本、索引状态和审计信息。注意备份隐藏目录。
- `work/preview` 保存预览正文与清单，`work/backups` 存放受控更新的备份。二者都不应提交给 GitHub。

## 查找与巡检

```powershell
& $py tools/pkb.py search --id SRC-000001 --json
& $py tools/pkb.py search --tag "摄影"
& $py tools/pkb_qwen_manager.py maintain --action health --json
```

普通搜索主要匹配编号、标题、摘要和标签。找不到时，先缩短关键词或换成标签，再打开原文核对。自然语言问答需要可选的模型支持。

## 修改已存在的笔记

先复制当前笔记到库外，保留 YAML 头、编号和类型。编辑副本后再创建更新预览。以下示例使用第一条练习笔记。

```powershell
$copy = Join-Path $HOME "lighting-revision.md"
Copy-Item -LiteralPath "$env:PKB_ROOT\vault\01-资料档案\SRC-000001-摄影布光练习.md" -Destination $copy -ErrorAction Stop -Confirm
notepad $copy
```

在编辑器中保存并关闭后执行。若目标副本已存在，另选新文件名以免覆盖。

```powershell
& $py tools/pkb.py prepare-update --id SRC-000001 --content-file $copy --json
```

审阅命令返回的预览 Markdown。满意后用本次返回的 JSON 路径执行 `confirm-preview`，再执行 `apply-update`。预览生成后如果原笔记又变了，请先比较新旧内容，保留他人编辑，再重新生成预览。不要直接修改账本。

放弃尚未提交的新编号时，先确认编号确实属于待放弃的预览，再使用 `abandon-entry --id 编号`。作废的编号不会重新分配。

## 故障处理

1. 索引过期时，先运行 `tools/pkb.py validate`，修正文档报告的错误，再执行 `tools/pkb.py build-index`。命令均由上面的 Python 解释器运行。
2. 写入中断时，先停止其他写入，复制完整资料库到独立备份位置。检查 `tools/pkb.py recover --help` 后再决定是否恢复。不要手动清除写入日志。
3. 恢复备份时先在独立目录校验，避免直接覆盖唯一副本。资料库之外的原片、截图和其他证据需要另外备份。
