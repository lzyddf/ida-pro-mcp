# Mach-O 双库回归

[参考清单](corpus.json)包括 3 个 Rust 程序和 3 个 C++ 程序或动态库。输入来自本机安装的工具链和 Homebrew。uv、CMake 可复用[大型样本目录](../large/README.md)中的文件。Rust 工具链请使用真实的 `clippy-driver` 文件，避开指向 rustup 的同名代理。第三方程序和 IDA 数据库只保留在本地。

在项目根目录创建 `tests/fixtures/macho/inputs`，按清单的 `name` 放入待测 Mach-O 文件。也可以指定其他仅含原始 Mach-O 文件的目录。回归不会执行输入。请按以下示例设置本机可用的 IDA 安装目录。

```sh
export IDA_PRO_HOME="/Applications/IDA Professional 9.0.app/Contents/MacOS"
export IDA_PRO_MCP_MACHO_SAMPLES="$PWD/tests/fixtures/macho/inputs"
export IDA_PRO_MCP_BENCH_DIR="$PWD/tests/fixtures/macho/results/mac90"
uv run pytest tests/integration/test_macho.py -ra
```

```powershell
$env:IDA_PRO_MCP_MACHO_SAMPLES = (Resolve-Path 'tests/fixtures/macho/inputs').Path
foreach ($version in '9.0', '9.5') {
    $env:IDA_PRO_HOME = "C:\Softwares\IDA Professional $version"
    $env:IDA_PRO_MCP_BENCH_DIR = Join-Path $PWD "tests/fixtures/macho/results/win-$version"
    uv run pytest tests/integration/test_macho.py -ra
    if ($LASTEXITCODE -ne 0) { throw "Mach-O integration failed on $version" }
}
```

默认对每个文件从头分析两次。也可设置 `IDA_PRO_MCP_MACHO_ON` 和 `IDA_PRO_MCP_MACHO_OFF`，分别指向已关闭的同版本 EH 开启和关闭的数据库目录。目录结构为 `<目录>/<样本名>/<样本名>.i64`。提供目录时必须有匹配的数据库。如果样本旁有 `heads.json`，测试还会核对原生 IDA 提取的全部函数头 RVA。回归会在测试前后核对源文件和数据库的 SHA-256、修改时间，并检查工作进程是否拒绝保存操作。

参考集使用 SHA-256 匹配独立的预期结果。校验函数起点、落点及其逻辑归属、全部受保护区间与 action。为其他文件运行测试时仍会检查原生头集合、分页、归属关系、双库差异和隔离性。生产代码不读取参考清单。

在 macOS 上使用 Xcode 的 LLVM 工具重新生成参考值。生成器独立于生产解析器，适用于本组薄 Mach-O 文件的省略 LPStart、ULEB128 调用点格式。其他编码会明确报错。

```sh
uv run python tests/fixtures/macho/reference.py tests/fixtures/macho/inputs/*
```
