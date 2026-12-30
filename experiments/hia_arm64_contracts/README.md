# 让 Agent 区分 ARM64 发码、字节核验和调用约定

本目录把 [FP64 自举版本](https://github.com/TrillionniumFoundation/Hepta/tree/57653bc622d1f0403c6ef791d4fef94a273ffa5b/experiments/hia_arm64_fp_words)接到[已有的八个 stdio 工具](../hia_arm64_live)。在 Linux x86-64 上用 QEMU 运行固定 HIA 汇编器，未运行返回的对象。服务无网络监听，未修改常驻服务。Agent 读取 `hia_cross_describe` 的 `arm64.contracts` 获取实际输入上限、ABI、保留的操作、可直接组装的浮点示例和适用的验证工具。

- `hia_arm64_object` 以原文和 `aarch64-unknown-linux-gnu` 为输入，返回 ELF 信息、回读凭据与 `contract`。私有符号保留局部绑定。只有源码及对象都精确匹配固定 Runtime 清单才标记 `recorded_bytes`。校验失败时拒绝交付。清单用于核对已生成的对象，新源仍可汇编。
- `cumulative_arena_bytes` 仅对四个已核对的固定对象给出 4,194,288 字节。空值不表示无分配。调用者仍要验证入口、栈帧、指针、别名、额度和异常约定。`fp_sequence_match` 只绑定那份实际匹配 Lean 指令序列的研究原件，其他程序没有借用该项证据。
- `hia_arm64_verify_calls` 仍限于原有无环纯 u32 子集。Agent 自行提出计划，验证器逐个比较原件、实际指令和候选返回值，目标为指定文本缩减量。核验结果不授权部署。
- `hia_cross_read` 读取当前请求的 artifact 或 text。测试先用清单外的示例验证新输入，再提交错误舍入方式，验证旧票据失效。

## 固定回执

| 批次 | 通过 | 函数 | 导出 | 对象字节 | 读取页数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Runtime](runtime.json) | 794 | 28,170 | 12 | 134,705,688 | 66,293（含清单外示例） |
| [Hepta](hepta.json) | 570 | 14,209 | 79 | 75,143,320 | 37,143 |

上表是逐件组装与回读结果。Runtime 的另外两个输入 237、241 作为前缀被拒绝。清单里有同内容的多条路径，未按唯一程序计数。[提案](proposals.json)包括 16 组实际缩减、16 组反例、主动保留原件和缩减不足的分支。再次运行六目标原测试，除工具数调整外延续原来的断言。这里没有测量目标程序速度。

## 离线复验

在私有 Linux x86-64 目录中先完成上述两项构建。H 与 R 分别是对应的 Hepta 和含本目录的 hepta-runtime 根目录。S 为上一版八工具包，Z 为可导入 z3-solver 4.15.4 的 Python 3.14 绝对路径。B 与 X 为 FP64 复验中的 Runtime 首批 791 个路径及后补五个文件所在根目录，F 是该步骤的工作目录。依赖 /usr/bin/qemu-aarch64 与原有受限工具的 libseccomp。

~~~bash
set -euo pipefail
umask 077
export Z
W=$(mktemp -d)
K="$W/kit"
D="$R/experiments/hia_arm64_contracts"
P="$R/experiments/hia_arm64_live"
"$Z" -IBS "$D/install.py" "$S" "$F/as/g3" "$F/final.jsonl" "$K"
(cd "$K" && sha256sum -c --strict --quiet SHA256SUMS)
"$Z" -IBS "$D/replay.py" "$K" "$F/final.jsonl" "$B" "$X" | cmp - "$D/runtime.json"
"$Z" -IBS "$P/corpus.py" "$H" "$H/experiments/hia_arm64_source_single" \
  "$H/experiments/hia_arm64_regions" "$K" | cmp - "$D/hepta.json"
"$Z" -IBS "$P/proposals.py" "$K" | cmp - "$D/proposals.json"
bash "$P/regression.sh" "$H" "$R" "$K" "$W/old"
~~~

脚本生成的 SHA256SUMS 自身摘要为 `39dbd2089844f9c27dd697ffe5ab1143e0a616af67d902e2817c70878bed4e9c`。在 MCP 客户端以 Z 为命令、`-IBS` 和 K 内的 server.py 为参数使用。保留旧安装可以直接切回。服务及验证过程信任宿主、工具包的固定字节和已声明的模型。
