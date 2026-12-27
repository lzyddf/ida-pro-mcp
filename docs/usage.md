# 使用代理

<a id="open-file"></a>

## 让大模型打开和关闭二进制文件（`open_file`）

代理会按需启动无界面的 `idat -A`，因此大模型能够端到端管理 IDA 生命周期：

- `open_file(path)` 启动 `idat -A`，确认自动分析队列清空后返回会话信息和 IDA 日志路径。启动日志出现严重警告时，`warnings` 会附上去重摘要，请结合原始日志判断结果是否可用。如果同一个二进制文件已有活动会话，则直接复用。代理通过 `IDA_PRO_HOME` 定位 `idat`。
- `open_file` 和 `reanalyse_file` 的默认启动等待为 600 秒。虚拟机或大文件可按次指定更长时间，例如 `open_file(path="/samples/app", startup_timeout=1800)`。MCP 客户端自身的等待时间需覆盖该调用。
- `close_file(session=None)` 释放当前客户端的租约。还有其他租约时返回 `released=true, closed=false`。最后一个租约释放后请求 IDA 正常退出，若需强制关闭则返回 `graceful=false`。
- `server_health()` 返回 IDA 版本、PID、数据库路径、处理器、自动分析和 Hex-Rays 状态。传入 `probe_function` 会实际执行反编译，大函数可能耗时数分钟。只检查存活时请省略该参数。可用 `probe_max_size=4096` 限制探测的函数大小，单位为 IDA 地址单元。超过限制时返回 `probe_skipped=true` 并保留上次探测状态。默认值 0 表示不限制。
- `save_database()` 显式保存当前 IDB 并返回路径，需要 `--unsafe`。
- `reanalyse_file(path)` 只接受原始二进制文件，需要 `--unsafe`。启动前检查 IDA 环境和数据库锁，暂存该输入的旧数据库。启动失败时恢复原件，成功保存新库后移除暂存的旧库。重分析成功会替换旧库中的人工修改。
- 异常退出后重新打开文件，遇到未锁定的 `.id0` 时先保留组件副本。已有打包数据库时用上次保存的版本打开，否则交给 IDA 恢复。`recovery_backup` 指向保留的文件目录，便于核查未保存的改动。

<a id="multiple-sessions"></a>

## 多 IDA 会话

代理可以同时驱动多个无界面 IDA。每次 `open_file` 都会在 `~/.ida-pro-mcp-headless/sessions/<id>.json` 中发布一个会话文件，记录 `session_id`、主机、端口、进程 ID、IDB 路径和原始输入文件。代理在每次请求时读取这些文件，因此无需额外配置多会话模式。

相关路由规则：

- `list_ida_sessions()` 返回所有活动 IDA，包括 `session_id`、`port`、`idb_path`、`input_file`、`pid` 和 `created_at`。
- 单库分析工具接受可选的 `session` 参数。仅有一个会话时可以省略；有多个会话时，应传入 `list_ida_sessions()` 返回的 `session_id`。若目标不明确，代理会返回清晰的“会话有歧义”错误。

`session_id` 根据**输入文件路径**生成，因此重复打开同一个二进制文件会稳定地复用同一个 ID。输入文件的大小、修改时间或文件身份发生变化时，代理会提示重新分析。不同会话的请求可以并行执行，同一会话的 IDA 操作按顺序执行。

同一客户端重复打开同一文件复用一个租约。独立的代理和 HTTP 客户端各自持有租约。MCP 连接正常结束时会释放该连接取得的租约。`serve --idle-timeout 900` 对该代理新启动的 Worker 开启 900 秒空闲回收，默认值 `0` 表示关闭自动回收。命令行 `session close` 是管理操作，会关闭指定会话及所有租约。

## 从命令行关闭会话

`close_file` 是 MCP 工具，只有大模型主动调用才会执行；分析结束后模型经常不调用它，导致无界面 IDA 继续占用内存、许可证和 IDB 锁。可以直接在 shell 中查看和关闭：

```sh
# 列出所有活动会话（JSON，字段与 list_ida_sessions() 一致）
ida-pro-mcp-headless session list

# 关闭全部活动会话
ida-pro-mcp-headless session close --all

# 按会话 id 关闭（id 来自上面的 list）
ida-pro-mcp-headless session close <session_id>

# 按二进制路径关闭，无需记 hash id；可重复指定多个
ida-pro-mcp-headless session close --path /samples/crackme.exe
ida-pro-mcp-headless session close --path a.exe --path b.exe

# 缩短优雅退出的等待时间（默认 30 秒，超时后强制终止）
ida-pro-mcp-headless session close --all --timeout 5

# 跳过优雅退出，直接强制终止（等价于 --timeout 0）
ida-pro-mcp-headless session close --all --force
```

`--path` 使用与 `open_file` **完全相同**的路径归一化（展开 `~`、转为绝对路径），所以相对路径和 `~/...` 都能正确匹配到对应会话。`--force` 用于 IDA 卡死、优雅通道无人应答的场景，避免白等一个超时周期；代价是跳过 bootstrap 的正常收尾，可能留下不完整的 IDB。

该命令复用代理本身的关闭协议（kill-switch 哨兵文件 + 会话文件轮询），因此**不要求代理正在运行**，也不与代理的状态冲突：代理下次解析会话时会发现该会话已消失并自动失效缓存。每个会话独立关闭，一个失败不会中断其余会话；只要有一个失败，命令就以退出码 2 结束，成功时把每个会话的结果以 JSON 输出到标准输出。`--all` 在没有活动会话时是无害的空操作（输出 `[]`，退出码 0）。

## 指定 `idat` 位置

代理只通过 `IDA_PRO_HOME` 环境变量定位 `idat`，不搜索 `PATH`，也不接受逐次调用覆盖。安装、校验规则和配置生成说明见[安装文档](installation.md#ida-home)。

<a id="available-tools"></a>

## 可用工具

默认工具集包含只读分析，以及容易撤销的注释和重命名。`--unsafe` 额外开放字节补丁、破坏性重新分析、结构修改和原型/类型设置。需要运行时调试或管理断点时，请在图形界面版 IDA 中操作。

以下工具针对大模型上下文开销做了优化：

- `decompile_function_text(function)`：按十六进制地址或名称反编译函数，并返回单个伪代码字符串。不需要逐行地址映射时，应优先于 `decompile_function`；后者经过 JSON 编码后的体积约大五倍。
- `disassemble_function_text(function)`：以 `<地址>  <指令>[  ; <注释>]` 形式返回单个反汇编字符串，用户标签单独成行。不需要逐行结构化数据时，应优先于 `disassemble_function`。
- `get_function(function)`：使用函数名或函数内部任意地址查询函数，返回的地址始终是规范化的函数起始地址。
- `get_global_variable_value(target)`：按名称或地址读取全局变量。优先使用类型确定读取大小，也支持按 IDA 已定义的带名称数据项大小读取。对于仅有标签的地址，已知大小时可使用 `read_value` 或 `read_bytes`。
- `read_value(address, kind)`：读取 byte、word、dword、qword 或 NUL 结尾字符串。`read_bytes(address, size, output_format="hex_compact")` 用于原始字节范围，并支持 `hex_spaced`、`hex_compact` 和 `base64`。
- `convert_number(text, size=None)`：在代理侧执行数字和字节转换，即使尚未打开 IDA 会话也能使用。
- 列表工具默认使用 `offset=0, count=100`；只有翻页时才需要显式传入分页参数。
- `list_segments()`：低开销查看节/段、权限、IDA 段类别和位数，适合在深入具体地址前快速了解二进制布局。

调用 `set_function_prototype` 后，可以直接使用当前变量名调用 `set_local_variable_type`。工具会重新获取反编译视图并只修改目标变量的类型。原型变化可能导致变量改名，此时可用 `decompile_function_text` 确认新名字。

全局变量和栈变量的 `int`、`long` 等类型按当前 IDA 数据库的编译器设置解析。需要固定位宽时可传 `uint32_t`、`int64_t` 等别名。

结构体位域返回 `bit_offset` 和 `bit_size`，分别表示起始字节内的位偏移和字段位宽。`size` 表示该字段实际覆盖的字节数。未指定长度的尾数组显示为 `<unknown size>`。

完整工具实现位于 `src/ida_pro_mcp/plugin/tools/`。MCP 客户端也会在运行时通过 `tools/list` 自动枚举当前实际开放的工具。

## 权限与工具发现

`serve`、`config` 和 `service install` 支持以下选项。各选项取交集，`--unsafe` 开放高风险工具。新建 IDA 进程采用启动时的权限上限，变更配置后需重新打开会话才能扩大权限。

| 选项 | 效果 |
| --- | --- |
| `--read-only` | 只查询已有会话，禁止编辑、打开、关闭和保存。 |
| `--groups read,lifecycle,patch` | 选择权限组。可用组为 `read`、`annotate`、`types`、`patch`、`lifecycle`、`destructive`。启用补丁还需 `--unsafe`。 |
| `--profile analysis` | 只读分析和文件打开、关闭。 |
| `--profile editing` | 包含允许的编辑工具，排除整库重分析。 |
| `--profile full` | 默认展示全部获准工具。 |
| `--profile minimal` | 先展示核心工具。用 `list_tool_groups()` 查询分类，`load_tool_group(group="functions")` 在当前客户端加载对应分类。 |

代理默认将超出 48,000 字符的结果分段。可用 `serve --output-limit 12000` 调整。收到 `truncated=true` 时，使用 `read_output(output_id, offset=next_offset)` 续读，在同一客户端按顺序拼接 `content`。格式 `json` 需要拼接完成后再解析。缓存有效期 10 分钟，最多保留 3,200 万字符，超出容量时优先淘汰最早的结果。

<a id="analysis-tools"></a>

## 综合分析与跨库比较

| 工具 | 用法 |
| --- | --- |
| `survey_binary(limit=20)` | 查看文件格式、处理器、位数、字节序、段、导入、入口与函数统计。 |
| `list_exports(offset=0, count=100, filter="")` | 枚举 IDA 入口，包含可用的导出序号和转发名称。 |
| `lookup_functions(queries)` | 批量解析名称和地址，按请求顺序分别返回函数或错误。 |
| `analyze_function(function, include=None)` | 可选 `prototype`、`pseudocode`、`callers`、`callees`、`strings`、`constants`、`basic_blocks`。反编译不可用时保留其他结果。 |
| `get_function_strings(function)`、`get_function_constants(function)` | 查询直接引用的字符串或指令中的立即数。 |
| `analyze_component(functions)` | 查看一组函数之间的调用边及共享全局变量。 |
| `get_call_graph(function, direction="callees", max_depth=2, max_nodes=100)` | 按 `callers`、`callees` 或 `both` 遍历，边从调用者指向被调用者。 |
| `decompile_function_text`、`decompile_function` | 接受行偏移 `offset` 和行数 `count`，默认从第一行返回到末尾。 |

每个 IDA 进程按需维护自己的内存 SQLite 索引。修改数据库内容后索引自动失效，单独保存 IDB 会保留缓存。关闭会话后索引随进程释放。

- `index_functions()` 建立地址、名称和大小索引。`get_index_status()` 的 `ready` 表示基础索引可用，`processed` 是已计算画像的函数数，`details_ready` 表示画像已全部计算。
- 地址、名称、大小排序和过滤只计算所请求页面的画像。引用条件、按调用或基本块数量排序、相似度和完整比对可能需要计算全库画像。
- 大库可重复调用 `index_functions(batch_size=512)`，直到 `details_ready` 为真。每批之间可处理其他请求，进度由同一 `generation` 下的 `processed` 和 `count` 表示。`full=True` 一次完成剩余工作。正数 `batch_size` 优先限制本次工作量。只在需要重新开始时传 `rebuild=True`。

```python
query_functions(name_contains="parse", min_size=100, has_strings=True,
                sort_by="size", descending=True, count=20)
query_functions(calls_all=["open", "close"], string_contains="config")
query_functions(global_name="counter", access="write")
compare_binaries(left_session="old", right_session="new")
compare_functions(left_session="old", left_function="main",
                  right_session="new", right_function="main")
find_similar_functions(source_session="old", function="main",
                       target_session="new", limit=10, threshold=0.5)
compare_types(left_session="old", right_session="new", name_contains="Header")
```

使用 `open_file` 返回的会话 ID 替换示例中的 `old` 和 `new`。`compare_binaries` 先配对同址且索引行完全相同的函数，再匹配唯一符号名和唯一指令字节摘要。缺失摘要或两侧仍有无法唯一配对的重复摘要时返回 `unknown`。编译布局或重定位变化也可能改变摘要。代理对最近一次比对保留有界缓存，翻页时校验双方会话和索引版本。

`get_function_profile` 展示评分所用的特征。相似度采用加权多重集交并比，指令形态、控制流度数、字符串、常量和被调符号的权重依次为 5、3、2、1、1。两边均缺失的特征不计分。分数用于候选排序，精确字节比对结果见 `identical_bytes`。

## 架构、入口与反编译状态

- Mach-O 文件可用 `open_macho_analysis(path)` 做默认开启 EH 的只读分析，或用 `open_macho_pair(path)` 同时比较两种设置。两者都在独立副本上工作。入口、异常落点和边界查询见 [Mach-O 只读分析](macho.md)。
- `get_metadata()` 中的 `address_bits` 和原有 `bitness` 都表示 IDA 地址空间位宽。`pointer_bits` 是目标默认数据指针存储位宽，`ida_pointer_bits` 是 IDA 编译器设置中的宽度。嵌入式 ELF 的数据模型可能与 IDA 默认值不同。结构体字段按声明的指针宽度和字节序读取。
- `code_byte_bits` 和 `data_byte_bits` 表示代码段及数据段每个地址单元的位数。`abi` 为 IDA 报告的 ABI 名，缺失时返回 `null`。函数 `size` 使用 IDA 地址单元，`get_function_profile` 的 `code_bytes` 统计实际参与摘要的八位字节数。缺失指令时 `digest_complete=false`，同名函数的字节比较可返回 `unknown`。
- PowerPC64 ELFv2 的 `local_entry` 标明本地入口。函数级查询以全局入口归并，`get_callees` 的 `alternate_targets` 和 `get_xrefs_to` 的 `target` 保留实际调用地址。缺失原始文件、文件摘要不一致或缺少符号表时，仍可使用 IDA 自身的函数信息。
- AVR ELF 直接调用缺少交叉引用时，按程序字地址和文件映射恢复目标。对加载器拆开的 AVR 入口及缺失的 PowerPC64 ELFv2 函数，工具在可验证范围内返回 `source="elf"`。这些范围仅用于只读分析，写入操作仍需真实的 IDA 函数。
- 共享尾块中的一次调用可能属于多个函数。`get_callers` 按所有父函数的逻辑入口去重。交叉引用仍保留单个 `function` 字段，共享归属时额外返回 `parents`。
- `hexrays_initialized` 表示插件初始化成功。`hexrays_ready` 只有在实际反编译成功后为真。`decompiler_status` 区分 `not_checked`、`unverified`、`ready`、`unavailable`、`license_unavailable`、`unsupported_architecture` 和 `failed`。`last_decompilation` 记录最近一次尝试的地址、状态及错误。

## 交叉引用、字节搜索和控制流

| 只读工具 | 用法 |
| --- | --- |
| `get_xrefs_from(address, include_flow=False)` | 查询从指令或数据项起始地址发出的代码与数据引用。开启 `include_flow` 可查看流向下一条指令的普通顺序引用。 |
| `find_bytes(pattern, start_address=None, end_address=None, segment=None, limit=100)` | 在 IDA 段中搜索十六进制字节。支持 `??` 或 `?` 匹配任意字节，支持 `A?` 或 `?F` 匹配半字节，以及重叠命中。可按段名和左闭右开的地址范围过滤。续查时使用 `next_address` 作为 `start_address`，并保留其余参数。 |
| `get_function_cfg(function)` | 按名称或函数内地址获取函数的基本块、地址范围及前驱和后继块 ID。每个基本块的结束地址为排他边界。 |

## IDB 补丁

补丁写入 IDB，原始输入文件保留原样。写入和撤销工具需要 `--unsafe`，默认工具集也提供只读的 `list_patches`。

| 工具 | 用法 |
| --- | --- |
| `patch_bytes(address, hex_bytes, expected_hex=None)` | 写入紧凑或以空格分隔的十六进制字节，返回 `before` 和 `after`。可先用 `read_bytes` 读取当前值并传为 `expected_hex`，只有当前值匹配才写入。 |
| `patch_address_assembles(address, instructions)` | 接受分号或换行分隔的指令。在全部指令汇编成功后写入，支持范围由 IDA 的处理器模块决定。已有机器码时可直接用 `patch_bytes`。 |
| `list_patches(start_address=None, end_address=None, offset=0, count=100)` | 分页查看补丁地址、原始值、当前值和文件偏移。结束地址不包含在范围内。无法映射到文件的字节以 `null` 表示文件偏移。 |
| `revert_patches(address, size)` | 撤销指定范围内的补丁，恢复到 IDA 首次记录的原字节，返回恢复的字节数。未打补丁的字节不受影响。 |
| `reanalyse_range(start_address, end_address, rebuild_code=False)` | 用 IDA 重新分析指定的左闭右开范围，需要 `--unsafe`。`rebuild_code=True` 会先取消原代码项的定义，再按当前字节重新建项。重建范围须与旧条目对齐且能容纳新指令，范围内的已定义项须是函数入口之外的指令。 |

写入范围须由已初始化的 8 位字节组成。写入和撤销后会刷新受影响的现有指令分析，并在下一次反编译时清除旧的伪代码缓存。汇编写入的长度由编码决定。若编码改变了指令长度，可用 `reanalyse_range(..., rebuild_code=True)` 重建。该模式需要 IDA 支持撤销点，完成后会核对每条指令的边界，失败时尝试撤销。
