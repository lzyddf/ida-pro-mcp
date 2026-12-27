# 真实样本

[参考清单](corpus.json) 用 SHA-256 标识八个可重复比较的输入。测试也支持任意其他本地二进制，结果按文件内容和运行环境区分。程序不会下载或运行分析目标。

1. 创建本目录下的 `inputs`，或单独指定 `IDA_PRO_MCP_LARGE_SAMPLES`。
2. 从本地安装中复制 CMake、uv、FFmpeg 的 libavcodec 和 CPython 的 python312.dll。对应原文件名见清单的 `source_file`。使用普通副本，避免把符号链接或数据库目录传给测试。
3. Linux 样本取自 Debian 的 [Git](https://deb.debian.org/debian/pool/main/g/git/) 和 [SQLite](https://deb.debian.org/debian/pool/main/s/sqlite3/) 包。清单的 `package` 给出对应发行包链接。将包解压到临时目录，选择架构匹配的可执行文件或共享库，按 `name` 区分同名库。无需安装这些包。
4. 如需复现已有基准，在项目根目录执行 `python tests/fixtures/large/verify.py`。该检查只校验本地参考集，日常回归不会依赖清单中的名称或摘要。

运行方式和计时口径见[开发文档](../../../docs/development.md#真实大型二进制回归)。`inputs` 和 `results` 都已被 Git 忽略。
