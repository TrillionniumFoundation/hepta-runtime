# risk53 精确动作接纳门补全

独立旁路验证得到 396/396 个原 teacher 动作；原 31 项包含 18 个 WAIT/READ tie、2 个 WAIT/REPAIR tie、11 个正差值，最小差值为 2^-57。原 Q32 输入、输出及失败证据保持原样。

- 输入契约：778 字节，头部为 `R1,tick,mask`，随后六个 `sign:u8 + abs(numerator):64LE + denominator:64LE` 记录；分母必须非零，零分子禁止负号，STOP 必须为零。合法形状严格沿用 tick<6 的 51/55/59 和 tick=6 的 49；实际源 mask 由冻结 bundle 绑定。输出 258 字节，首两字节为动作和最大值 tie mask，其余是乘积暂存区。
- HIA 算术：512 位分子/分母直接交叉乘为 1024 位整数，基数 256 的逐位累加最多 65535，以 checked u32 完成。STOP=0 保证负分数不可能胜出；其余严格大于才替换当前动作，相等只并入 tie mask。所有记录先验证，再写输出；任何原生拒绝保持整个输出及 canary 不变。
- 来源绑定：`FrozenActions` 锁定原压缩 bundle、canonical bundle 和原 `risk_contract.py` 的 SHA256，检查完整顺序、既有 continuation 约定以及调用前的表完整性。396 行最大分数成分为 338 位；超出 512 位直接拒绝，绝不截断。哈希绑定已有证据，不提供外部授权。
- 测试结果：516 组差分、2043 个原子拒绝、非约分等值分数、396 行历史旁路均通过。最后一轮调用精确内核 2959 次、既有参数补丁 5 次；原 SnapshotOwner 接纳、拒绝后完整 196-word 回滚、完成操作重放及回滚故障保留 quality_pending/unknown 均通过。权重事务使用合成 Q147 编辑，SQLite 为内存实例，未测试进程重启恢复。
- 限制：新源码是 v8 HIA，旧参数补丁仍为既有 v9 HIA。Python 仍承担原精确分数重建、输入封装、哈希、测试 oracle 和 owner；动作排序及 tie 证明在 HIA。分数正确性依赖已冻结来源，动作证明不等于模型质量、统计覆盖或生产采用。
- 集成位置：`experiments/weight/hia_ndu_owner_20261225_7b12/exact_actions_e16e_v1/`，作为独立精确 fallback，保留 risk53_native_v1 原证据。公开汇总为 `QUALIFICATION_SUMMARY.json`；运行验证器会生成本地 `RESULT.json`，包含源码、编译器及 ELF 身份和链接器 argv/exit。生产服务没有部署此内核。

```bash
python -B qualify.py --runtime "$WSP_RUNTIME" --compiler "$WSP_COMPILER" --bundle "$WSP_PRIVATE_RISK53_BUNDLE" --old-output "$WSP_PRIVATE_Q32_OUTPUT"
python -B qualify_admission.py --runtime "$WSP_RUNTIME" --compiler "$WSP_COMPILER" --output "$WSP_NEW_OUTPUT"
```

`WSP_RUNTIME` 指向现有 `experiments/weight/hia_ndu_owner_20261225_7b12` 或原完整实验快照，`WSP_COMPILER` 指向通过 `COMPILER_62649_OWNER_IDENTITY.json` 全部 513 项核验的 Hepta 源目录。私有 bundle 与原 Q32 输出须由数据所有者提供，原 SHA 在封装器和验证脚本中绑定。输出必须为新的专属目录。

## 正式 worker 与 lease 路径

新增 `qualify_admission.py` 实际使用冻结的原 `Worker`、工具合同和 `HIAAgentService`。最终源码运行完成 16 次正式 worker 调用，六个用例经历 Core 验证、直接生成机器码、编码检查、完整 workload 比较、隔离 slot 接纳、实际 lease 调用和释放。六例包括精确 tie、2^-57 差值、全负分数、512 位边界和两类原子拒绝。调用后的动作与 tie mask 由独立 Python 有理数 oracle 核对；已经释放的 lease 被拒绝。最终 ELF SHA256 为 `1d841afef6a29569029b528e92bf30db458fe00874c2d82ab25dbadb0ab02c7c`。

这次接纳发生在本任务隔离的原正式 worker 中；当前在线 MCP 发现结果仍只公布 `workload.v1` 与 scalar entries，未把此处的 borrowed-buffer 路径安装到在线服务。工程测试没有采用生产模型，也没有对真实行情作决策。

为适配已发布目录增加了 `--compiler` 和 owner 路径解析。第一次便携性测试误选历史旧 owner，因缺少 `bind_identity` 失败；随后改为优先原 revision2，并在导入前校验完整依赖 SHA，最终全量验证通过。初始测试、该失败与三次正式 worker 资格运行均保留在私有执行谱系，未删除失败成本。公开文件只含汇总、源码和身份，不含 396 行私有动作或输入。
