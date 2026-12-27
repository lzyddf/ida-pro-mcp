# Mach-O 函数边界与异常处理

分析 Rust、C++ 等 Mach-O 文件时，IDA 可能把异常处理入口单独建成函数，也可能把相邻函数合并。工具并列展示 IDA 的原生函数、链接器入口和异常处理表。查询不会创建、删除或拆分 IDA 函数。原有的 `list_functions`、反编译和索引继续使用原来的数据库边界。

实测数据见[六份 Rust 与 C++ 样本的回归结果](macho-results.md)。

## 单库只读分析

使用原始 Mach-O 文件的绝对路径。默认启用异常处理分析（EH）。

```python
db = open_macho_analysis(path="/samples/program", startup_timeout=3600)
sid = db["session_id"]
try:
    report = get_macho_summary(session=sid)
    candidates = audit_function_boundaries(session=sid, kind="merged", count=10)
    for entry in candidates["data"]:
        detail = get_logical_function(session=sid, address=entry["address"])
finally:
    close_file(session=sid)
```

设置 `eh_enabled=False` 可以在新副本中关闭 EH。启动器先在临时空库读取该版本的分析设置，只切换 [AF2_DOEH](https://python.docs.hex-rays.com/ida_ida/index.html#ida_ida.AF2_DOEH)，再核对实际生效的值。关闭 EH 可能增加额外的函数切分，只建议用作对照。

如果已有关闭并打包的数据库，可传入 `database="/samples/program.i64"`。启动器复制二进制及指定的数据库，校验输入摘要、处理器、映射和 EH 模式。若保存的模式与请求不符，调用会失败。要换模式，请省略 `database` 重新分析。数据库含有未保存的修改时应先正常关闭 IDA。

普通 `open_file(path)` 仍使用原来的持久化工作流。显式传入 `open_file(path, eh_enabled=True)` 或 `False` 时会新建隔离的只读副本。需要保护原 IDB 时优先使用 `open_macho_analysis` 或 `open_macho_pair`。副本各有独立的会话 ID 和临时目录，即使服务器使用 `--unsafe` 启动，副本也不接受写入工具。最后一个租约释放、工作进程退出后会清理临时目录。

## 比较 EH 开关

```python
pair = open_macho_pair(path="/samples/program", startup_timeout=3600)
left = pair["enabled"]["session_id"]
right = pair["disabled"]["session_id"]
try:
    summary = pair["comparison"]
    changed = compare_macho_analyses(
        left_session=left, right_session=right, side="right", offset=0, count=20,
    )
finally:
    close_file(session=left)
    close_file(session=right)
```

可选参数 `enabled_database`、`disabled_database` 分别指定要复制的已保存 IDB。未提供的一侧将从原始文件新建。打开双库时两个工作进程并行启动，返回两个会话和前 10 条差异。任何一侧失败都会释放本次取得的租约。超时预算按工作进程分别应用，客户端也需允许足够的等待时间。

`compare_macho_analyses` 也可比较其他两个同一切片的活动会话，包括不同版本分析的数据库。按已验证切片的 SHA-256 检查身份，按 RVA 匹配原生入口，因此可比较不同加载基址。返回共有、左侧独有、右侧独有及分类计数。行中的两个地址表示同一 RVA 在两边的映射，`side` 指出哪一侧存在原生函数头。它比较边界，代码内容差异请用 `compare_binaries`。

## 查询与解释

| 工具 | 适用场景 |
|---|---|
| `get_macho_summary` | 查看切片身份、实际 EH 开关、解析覆盖、原生函数数和各类入口数量。 |
| `list_macho_function_starts` | 分页列出链接器记录的起点，包含 IDA 归属、上界、LSDA 和异常落点数。 |
| `get_logical_function(address)` | 用 IDA 地址查询对应的链接器区间，包含原生函数归属及边界证据。 |
| `audit_function_boundaries(kind="issues")` | 分页检查边界差异。`kind="all"` 包含匹配、跳板及区段外地址。 |
| `list_landing_pads(function=None, only_function_heads=False)` | 按逻辑函数的起始地址过滤异常落点。只看被单独建成函数的落点时设 `only_function_heads=True`。 |
| `get_landing_pad_sites(address)` | 查看进入指定落点的受保护区间和原始 action 索引。区间右开，索引 0 表示清理。 |

分页参数统一为 `offset` 和 `count`，0 条表示从当前位置取到末尾。多会话时传入对应的 `session`。最小工具集模式可加载 `proxy`、`macho` 和 `comparison` 分组。

| 分类 | 含义 |
|---|---|
| `matched` | IDA 函数头与链接器入口一致。 |
| `merged` | 链接器入口位于另一个 IDA 函数内部。可结合前一条调用、顺序流和不返回标记判断。 |
| `missing` | 链接器入口没有对应的 IDA 函数。 |
| `landing_pad` | IDA 额外建立的函数头恰好位于异常处理落点。 |
| `ida_only` | 有链接器表，但该代码段内的原生函数头没有匹配的入口或异常落点。 |
| `stub`、`outside` | 跳板和代码区段之外的原生函数头。 |
| `unverified` | 缺失链接器入口表，无法据此判断额外函数头。 |

逻辑视图采用 [LC_FUNCTION_STARTS](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/EXTERNAL_HEADERS/mach-o/loader.h) 和当前 IDB 基址。相邻起点或代码段末尾给出的 `end_bound` 可能包含对齐填充，不能当作精确指令范围。链接器记录与源码函数并非一一对应，分类用于复核。

异常处理入口来自 [紧凑展开索引](https://raw.githubusercontent.com/llvm/llvm-project/main/libunwind/include/mach-o/compact_unwind_encoding.h) 和 [LSDA 调用点表](https://raw.githubusercontent.com/llvm/llvm-project/main/libcxxabi/src/cxa_personality.cpp)。缺少紧凑索引描述符时尝试常见的 DWARF `__eh_frame` 格式。遇到未知编码、冲突范围或损坏数据，请检查 `unwind_status`、`decoded_descriptors` 和 `warnings`。没有可解析的描述符不能证明文件不存在异常处理。

支持薄 Mach-O 和可唯一选择 CPU 切片的通用文件。缺失可信输入摘要、架构不符、多个同类型切片无法区分或映射不一致时，拒绝关联文件元数据。分析不执行输入程序。
