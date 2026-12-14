# 完整 HCSNQ001 checkpoint 的 HIA 参数传输与恢复

本实验使用最新审计主线 `b49ecb2b7b88c95a855572b815bc514ac8413ca2` 所引用的两个真实训练导出，完成全模型文件的原生参数重构与 inverse。它扩展了此前单 tensor 的传输证据，但不新增质量实验。

来源目录：[hepta-neuron HCSN QVI fixtures](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn_qvi)。两个对象是 `trained_raw.hcsnq` 和 `trained_anchored_folded.hcsnq`，不是 live Laya 或历史 fit53。

## 已实际执行

| 项目 | 结果 |
|---|---:|
| 完整导出长度 | 1,526 bytes |
| 完全相同、宿主保留的 header | 198 bytes |
| 参数 payload | 166 个 little-endian binary64 words，1,328 bytes |
| 实际改变的参数 words | 166 |
| HIA apply 重构完整目标文件 | 全部 1,526 bytes 相同 |
| 同一 HIA primitive 的 inverse | 全部 1,526 bytes 恢复原文件 |
| 实际原生调用 | 2 次成功 |
| 原始源文件 | 未改变 |

参数 payload 的文件起点 198 不是八字节对齐。宿主先把 payload 抽入独立 buffer，再交给已资格化的 HIA binary64 patch 内核；HIA 执行所有记录、finite、精确旧值、索引及写入验证。宿主将原 198-byte header 与原生输出组合，随后检查完整文件字节，而不只检查局部参数摘要。

原始 complete SHA-256：

`143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299`

目标 complete SHA-256 与原生重构结果：

`0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26`

inverse 完整文件摘要恢复为前者。七个参数块的 offset、数量及变化数见 [冻结协议](PROTOCOL_FROZEN.json) 和 [结果](RESULTS.json)。公共目录没有复制完整模型或参数位数组。

## 因果边界：这是两次训练产物之间的传输

raw 与 anchored 的上游分别为 `qvi_271_selected.npz` 和 `qvi_anchored_271_selected.npz`，并非对同一 raw checkpoint 只改 readout/offset。前级 76 个参数也全部不同。anchored 模型自己的标准化读出可以按

\[
W_{\rm eff}=W'/scale,\qquad
b_{\rm eff}=b'-\phi_{\rm anchor}W_{\rm eff}
\]

代数折叠，但不能把 raw→anchored 全部 166 个参数变化或两者的质量差归因于这一步无梯度折叠。

本轮没有重新训练这两个模型，没有声称自主发现该既有变换，也没有将目标模型的已有质量记成本次原生写入带来的提升。完整文件相等只证明安装与恢复的字节等价。QVI 的原 fixture 重放、原训练/评价契约和其 numerical backend 限制由单独的 checkpoint inventory 报告承担。

header 解释、完整来源身份、文件持久化仍由宿主负责。这里没有 HIA 完整 QVI forward，没有修改生产指针，也没有生产 crash recovery 测试。

## 重放入口

先准备来源固定且 SHA 相符的两份小型导出，以及 [wsp18](../wsp18_native_word_patch/README.md) 的已资格化 native image，然后使用仓库外的新目录保留完整输出：

```sh
python run_transport.py \
  --fixture-dir /absolute/path/to/hcsn_qvi \
  --private-out /absolute/path/to/new_qvi_transport \
  --report /absolute/path/to/new_qvi_transport_report.json
```

source、目标、header、参数范围和 native image 均按冻结身份检查。任一完整文件不符即失败；不根据分类分数选择参数或放宽验证。
