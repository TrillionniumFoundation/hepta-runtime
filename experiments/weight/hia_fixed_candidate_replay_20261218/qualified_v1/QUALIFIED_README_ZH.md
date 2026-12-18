# 两个固定候选的完整保存策略一致性：已完成

冻结源提交 `1643eba20585b713e4186c4e8a120cbb8d6632d2`，协议 SHA `4587e6e1bad8b81e1d65a1ff0b389e6699b4de3e63f3af030b0f8be180e58679`。唯一原始作业 `1a288fdeb9a-774e-52b6` 正常结束，exit 0。

| 固定候选 | 复用稳定行 | 实际 native 行 | head/argmax 批对 | 完整保存 Actor 策略差异 |
| --- | ---: | ---: | ---: | ---: |
| 直接编辑 D | 71,110 | 323 | 1 | 0 / 71,433 |
| 2048-step 训练 T | 65,463 | 5,970 | 3 | 0 / 71,433 |

实际执行为四次已经资格验证的 HIA sequential-F64 head 和四次 HIA first-legal-argmax。每个 head 的原始输出 SHA 等于后继 argmax 的输入 SHA；八次调用的输入、canary、MXCSR 检查全部通过。未决行散回原世界全局索引后，两份完整策略 SHA 分别等于之前保存的原 Actor 策略 SHA。

worker CPU 为 2.472931245 秒，worker 墙钟 3.134481729 秒，完整 supervisor 墙钟 3.454204016 秒，峰值 RSS 35,288 KiB。没有新增 Actor、优化器、backward、价值 DP、点积整数 oracle、世界、随机采样、编译、链接或参数写入。

完整策略由已有精确稳定证书和 6,293 行真正 native 执行共同得到，不能写为全部 71,433 行重新 native 执行。D 的原规划门仍为 false。该结果没有模型质量准入、整个 Actor 的逐 bit 等价或新的泛化保证，也没有改变生产模型。

`output/RESULT.json` 原件 SHA `9afea4e1ba0a659aa93ca99699937957089febd58c277f16e05b820f528a1366`；`SUPERVISOR_RESULT.json` 原件 SHA `4656c682bc465214267d458cb4ed81b9273812b462368693b5ab6e6e2104b08a`。文件中的完整输入manifest、调用与两臂回执保留来源绑定和原始计数。所有 `.bin.base64` / `.so.base64` 解码后须核对原 manifest；Git 不含私有 H、分数数组或 checkpoint。

完整公共原件包已经进入 Library；完整私有原件包在原主机以固定 SHA 创建并完成逐成员回读，后续 Library 传输状态将作为独立保存回执追加，不把原主机归档误称为 Library 已保存。
