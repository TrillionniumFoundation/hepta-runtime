# 六目标本地提案验证

仅在可信、完整的 Linux x86-64 私有目录使用。需要 libseccomp.so.2。令 Z 指向带有 z3-solver 4.15.4 的可信 Python 解释器。没有可用的求解器时保留普通对象。调用过程不安装或运行产生的对象。

~~~bash
set -euo pipefail
sha256sum -c --strict --quiet SHA256SUMS
"$Z" -IBS client.py describe
for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-linux-android arm64-apple-macos13 arm64-apple-ios16.0 x86_64-pc-windows-msvc; do
    "$Z" -IBS -c 'import json,sys; d=json.load(open("example.json")); d["target"]=sys.argv[1]; print(json.dumps(d))' "$target" |
        "$Z" -IBS client.py verify
done
~~~

通过 stdio 使用 `"$Z" -IBS server.py`。初始化后读取工具列表。先调用 `hia_cross_describe`，再用 `hia_cross_verify_proposal` 和 `example.json` 中的五个参数。已选对象和指令可由 `hia_cross_read` 按页回读，或使用 `client.py verify --area artifact` 与 `--area text`。每次新请求使前一个对象的读票失效。

显式的 `baseline` 目标总是保留原件。`text_bytes` 只有在语义验证成立、节省字节数达到 `minimum_saving` 时才选择候选。只接受纯 u32 函数和 1 至 6 个 u32 参数。原有离线计划接口仍限于三个已登记目标。ARM64 的三个额外目标通过本地 HIA 程序 mobile-reg 发码。核验完整对象、平台、导出名、机器码及有限的返回值语义。未证明实时性、内存安全或跨设备执行行为，不能据此推断速度提升。
