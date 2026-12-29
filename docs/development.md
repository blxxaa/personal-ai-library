# 开发与测试

## 模块入口

| 入口 | 职责 |
|---|---|
| tools/init_library.py、pkb_runtime.py | 新建空库，解析本机路径 |
| tools/pkb.py、pkb_core.py | 校验、建索引和关键词检索 |
| tools/pkb_write.py、pkb_lock.py、pkb_ops.py | 预览、确认、并发写保护、恢复和依赖检查 |
| tools/pkb_read.py、pkb_media.py | 读取材料、定位证据、校验数值 |
| tools/pkb_digest.py、pkb_ingest.py | 提炼知识、与旧笔记比较、制定入库计划 |
| tools/pkb_qwen_manager.py、pkb_batch.py | 可选模型调用与分批处理 |
| tools/pkb_maintain.py、pkb_audit.py、pkb_archive.py | 巡检、审计与已有归档清单核验 |

归档模块保留原型的目录约定，要求已有的绑定文件和配套证据。新建空库不包含这些文件。首次试用无需创建它们。不要把原片的转写内容或文件摘要当作原片备份。

## 运行测试

安装 requirements.txt 后，在仓库根目录执行以下命令。

```powershell
python -m unittest discover -s tests -v
```

每个测试在全新的临时目录中运行。测试只使用虚构摄影练习或内置字符串，不需要登录账号。基础测试覆盖空库初始化、重复初始化保护、预览和正式提交、未确认时拒绝写入、预览篡改保护与离线文本读取。

## 公开候选版的范围

- 使用 Python 3.11 以上版本，当前重点验证 Windows。其他操作系统与不同 GPU 的兼容性尚未系统测试。
- 早期内部测试依赖私有笔记和真实媒体。这里只发布可独立复跑的测试。模型输出质量、完整批处理、异常断电恢复和历史归档兼容性需要独立验证。
- CLI 和数据结构仍可能变化。升级前请备份原库，先用副本试跑。
- 提交改动前检查 Git 暂存清单。不要提交收件目录、索引、插件配置、审计日志、模型缓存或账号凭据。
