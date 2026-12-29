# 可选模型与媒体支持

先用 [快速上手](../README.md) 验证基础库。仅做 Markdown 笔记、关键词搜索和校验时，无需模型。

## 不启动模型检查文本

在仓库根目录执行，沿用快速上手中的虚拟环境与新建库。命令只授权示例目录作为输入，读取结果和审计信息可能包含本机绝对路径。

```powershell
& $py tools/pkb_qwen_manager.py read --file examples/lighting.md --allowed-root examples --no-llm --json
```

检查返回的 `read_status` 和 `model_calls`。成功时分别为 `ok` 和 0。零模型读取只提供基础解析结果，不代表已完成知识提炼或准入。

## 本地推理

原型面向 Windows 上的 Qwen4 35B A3B 与 Basalt，默认服务地址为 `http://127.0.0.1:18080`。本项目没有包含引擎、模型、CUDA 组件或自动下载脚本。基础库测试不验证模型兼容性。首次尝试请只用虚构材料。

1. 在自己的环境中准备兼容服务，确认模型别名、端口和可用内存。默认别名为 `qwen4-35b-a3b-basalt`。服务已运行时不要再启动第二个实例。
2. 通过 `& $py tools/pkb_qwen_manager.py search --mode semantic --query "摄影练习中反光板有什么作用？" --json` 检查返回的来源和证据。模型可能误判、漏检或返回证据不足，请对照原文。
3. 依次查看 `read --help`、`digest --help`、`ingest --help`。读取结果可作为消化输入，消化结果可作为入库计划输入。先用 `ingest --mode plan` 检查阻断原因，只有检查通过且认可提案后才考虑 `preview`。不要手改结果中的准入标记。

### 环境变量

| 变量 | 用途 |
|---|---|
| PKB_ROOT | 私人资料库。默认位于用户目录下的 LocalPKB |
| PKB_INBOX | 允许读取的收件目录之一。默认在资料库的 inbox 下 |
| PKB_WORKSPACE | 可选推理工作区。默认在资料库的 runtime 下 |
| PKB_CUDA_DIR | 仅用于兼容原型的 Windows 自动启动方式，指向 CUDA 依赖目录 |

变量应在运行 Python 前设置。若通过 `--root` 临时切换库，请同时明确指定 `--allowed-root` 和所需的审计目录，避免把默认收件目录误当成新库的目录。

原型的 `--auto-start-basalt` 依赖特定目录结构。要使用该选项，需在 PKB_WORKSPACE 下自行准备 `raw/Qwen4-35B-A3B-NVFP4.basalt`、`output/Basalt/basalt-v0.8.0-windows-x64/bin/basalt.exe` 和同一发行目录的 `.venv/Scripts/python.exe`，并确保缓存及日志目录可写。推荐先手动验证已有服务。

## 可选输入

| 材料 | 额外依赖与边界 |
|---|---|
| PDF | pypdf 用于读取已有文本层。扫描件可能没有可直接读取的文字 |
| 图片 | Pillow 用于图像处理，内容识别还需兼容视觉模型 |
| 音频 | PyAV、faster-whisper、NumPy 和本地语音模型。首次准备模型可能需联网 |
| 视频 | 音频依赖和独立的 [qwen4-video-evidence](https://github.com/blxxaa/qwen4-video-evidence) 项目 |

视频接口会寻找 `PKB_WORKSPACE/output/qwen4-video-evidence-release/qwen4_video_cli.py`。请单独准备原项目并按其 README 验证。当前仓库保留资料库侧的媒体调度、证据引用与质量检查，不分发视频工具源码或模型。

处理私人材料前先检查模型服务的实际地址、文件读取范围和日志位置。准备公开故障样例时，用虚构资料复现，避免直接共享诊断日志。
