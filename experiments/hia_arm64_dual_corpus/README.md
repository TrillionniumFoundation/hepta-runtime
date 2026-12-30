# 用自举汇编器给两仓 HIA 原文选择 ARM64 目标

本实验把 [Hepta 十一模块自举版本](https://github.com/TrillionniumFoundation/Hepta/tree/9139e0f481c47e492944fabf503eb4f0bb866c3c/experiments/hia_arm64_platform_boot)安装到[十工具包](../hia_arm64_entry_mcp)的新副本中。保留 Linux 入口绑定、对象读回、显式提案与基线回退。stdio 服务版本为 1.6.0，未修改已有服务。

## Agent 操作

1. 初始化并调用 `tools/list` 和 `hia_cross_describe`。从 `arm64_platforms` 读出示例、五个三元组、每个目标的原文上限和后端摘要。
2. 将 `source` 和单个 `target` 提交给 `hia_arm64_target_object`。用 `hia_cross_read` 读回该代的 `artifact` 和 `text`，先保存数据再提交下一次请求。服务只允许选择对象输出。三元组、LF 与原文共用 1 MiB 预算。
3. 检查汇编器、源码和目标文件摘要，核对实际格式、公开符号与调用约定。`ledgers` 返回登记过该原文的来源及对应清单摘要。两仓共用的源码须五种输出都一致才会登记。合法但未登记的输入返回空映射和 `recorded_bytes=false`。登记不代表证明、许可或性能测量。
4. 优化需另外提交显式计划，按该接口支持的类型和效果独立验证，超出证明范围就保留原对象。入口绑定只适用于[已登记的 Linux 接口](../hia_arm64_entry_mcp)。本工具不安装、链接或执行应用。

## 构建和重放

H 为上面的 Hepta 树，S 是按上一版说明构建的 1.5.0 包。COLD 指向 Hepta 的 hia_arm64_toolkit 产物，G3 指向十一模块的第三代。K 必须是新路径。R 与 X 用 Hepta 中的原 791 份和新增五份 Runtime 源文件，F 为 hia_arm64_fp_words 的 final.jsonl。Linux x86-64 测试使用带 z3-solver 4.15.4 的 Python 3.14、libseccomp.so.2 和 /usr/bin/qemu-aarch64。Z 指向 Python，D 指向本目录。

~~~bash
set -euo pipefail
umask 077
"$Z" -IBS "$D/install.py" "$S" "$H/experiments/hia_arm64_runtime_targets" "$COLD" "$G3" "$K"
(cd "$K" && sha256sum --strict -c SHA256SUMS && "$Z" -IBS client.py describe)
platform=(linux android macos ios windows)
for i in 0 1 2 3 4; do
    "$Z" -IBS "$D/replay.py" "$K" "$H" "$R" "$X" "$F" "$i" | cmp - "$D/${platform[i]}.json"
done
~~~

安装清单 SHA-256 为 `7d6f07d29c769db143606f29314ebbce37aaa6696658bbfc892c62d799b09e08`。完整重放经 stdio 读回 6,820 份对象，合计 1,053,339,117 字节。正文和对象共 518,785 页。五份 JSON 各自保留按清单顺序计算的摘要。

| ARM64 目标 | Hepta 570 份对象的字节数 | Runtime 794 份对象的字节数 |
| --- | ---: | ---: |
| [Linux](linux.json) | 75,143,320 | 134,705,688 |
| [Android](android.json) | 75,144,824 | 134,707,568 |
| [macOS](macos.json) | 74,977,064 | 134,415,392 |
| [iOS](ios.json) | 74,977,064 | 134,415,392 |
| [Windows](windows.json) | 76,799,306 | 138,053,499 |

去重后有 1,145 份原文。每个平台还测试一份未登记的正确原文和六次应拒绝请求，包括两个不完整片段、失效读取、未知目标、超出容量和不完整语法。正文只与该对象中的相应区间比对，整件输出与 Hepta 逐条摘要比对。所有登记项与前一组合工具的结果一致。语法支持范围和设备执行条件仍由各后端及目标系统决定。
