# personal-ai-library · 个人智能资料库

把收藏的资料整理成能检索、能追溯、需要时能改回来的 Markdown 笔记。

比如，你从一篇摄影教程中学到用反光板补光。先保存教程出处，再把适用条件整理成主题笔记。等自己拍过对照照片后，把拍摄环境和结果写进实践记录。以后搜索“反光板”，就能分清哪些是作者的建议，哪些是你真正验证过的经验。

**核心功能可以离线运行，无需 GPU、模型或 API 密钥。** 本地模型可以辅助读取资料、提炼候选知识、比较旧笔记。正式写入前，使用者可以检查预览，并决定是否确认。

| 想做什么 | 从哪里开始 |
|---|---|
| 先看一篇资料怎么进入知识库 | [虚构摄影练习](examples/lighting.md) 和下方快速上手 |
| 用自己的资料，检查索引、更新笔记 | [中文使用指南](docs/guide.md) |
| 接入本地千问、转写或视频取证 | [可选模型与媒体支持](docs/local-model.md) |
| 看代码结构和公开版的测试边界 | [开发与测试](docs/development.md) |

## 快速上手

在 Windows PowerShell 中进入解压后的项目目录。使用 Python 3.11 或更新版本，当前公开候选版在 Windows、Python 3.14 上验证。下面的示例把私人数据放在用户目录下，和项目源码分开。

```powershell
python -m venv .venv
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -r requirements.txt
$env:PKB_ROOT = Join-Path $HOME "PhotoLibraryDemo"
& $py tools/init_library.py
```

如果目标目录已存在，初始化会停止。请换一个全新目录或直接使用已经初始化的库。新开 PowerShell 后要重新设置 `$py` 与 `$env:PKB_ROOT`。

### 1. 生成第一份预览

```powershell
& $py tools/pkb.py new-entry --type source --title "摄影布光练习" --summary "虚构示例：用反光板减少阴影。" --tag "摄影" --source "https://example.org/light" --body-file examples/lighting.md --json
Get-Content "$env:PKB_ROOT\work\preview\SRC-000001-摄影布光练习.preview.md" -Encoding UTF8
```

新库首条资料的编号为 `SRC-000001`。命令会预留编号并生成预览。若你使用已有库，请按返回的 `preview_md` 和 `preview_json` 路径操作。

### 2. 看过内容再确认

```powershell
$preview = Join-Path $env:PKB_ROOT "work\preview\SRC-000001.preview.json"
& $py tools/pkb.py confirm-preview --preview $preview
& $py tools/pkb.py apply-update --preview $preview
```

确认后如果预览内容有变化，写入将被阻止。每一步都应检查结果，失败时先排查原因。

### 3. 找回资料

```powershell
& $py tools/pkb.py search --query "摄影" --json
& $py tools/pkb.py validate
```

预期检索命中一篇来源档案，校验没有错误。也可以直接用 Markdown 编辑器打开资料库的 `vault` 目录。Obsidian 是可选项。

## 使用边界

- 项目按单人本地工作区设计。尽量让一个进程负责写入，同步工具和外部编辑器可能造成冲突。
- 预览确认用于防止误操作。拥有文件系统写权限的程序仍能直接修改文件。定期做独立备份。
- 基础依赖只包含 PyYAML。AI、PDF、图片、音视频等能力有独立的可选依赖。视频处理调用独立项目 [qwen4-video-evidence](https://github.com/blxxaa/qwen4-video-evidence)。
- 仓库只包含程序、文档、测试与虚构示例。用户笔记、审计记录、模型权重和个人配置均应留在仓库外。

## 许可证

本项目采用 [MIT + NO CLAUDE License（MITNC-1.0）](LICENSE)，标识符为 `LicenseRef-MITNC-1.0`。这是一份有使用限制的源码可见许可证，明确排除 Anthropic, PBC 及第 2 条定义的相关方。请在使用、再分发或提供给第三方服务前阅读完整条款。第三方依赖和独立视频工具遵循各自的许可证。

[许可证原文出处](https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE)
