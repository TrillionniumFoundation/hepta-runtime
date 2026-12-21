# HIA 原生 F32 允许区间聚合：真实 147 族、319 状态

## 本轮完成内容

新增一个实际编译和执行的 HIA 整数核 `hia_f32_allowed_intersections_v1`。输入是逆解及 F32 投影已经产生的有限数值秩区间。核保留全部 147 个独立坐标族，分别对 inner/outer 允许集做交集；52 个原空族仍保留为空。它不计算逆投影，也不把独立单坐标结果当作可同时采用的联合编辑。

真实输入来自本轮新执行的 18,117 次原生逆加法及宿主精确投影，文件 `NATIVE_DERIVED_INTERVALS_319x147.json` 的 SHA-256 为 `cc4a36c5b6ac02faa16f4b899b02f1a11b026888887ae3393ada879f362419a1`。全部 319 状态都被保留；最终 147 个结果与独立整数参考及原保留聚合结果逐字一致。

| 验证 | 实际结果 |
| --- | --- |
| 功能矩阵 | 24 次：5 个合法例、19 个拒绝例，全部通过 |
| 真实数据 | 192 状态和 127 状态各一次，再用原生核合并两次真实返回，共 3 次 |
| 完整输出页、输入及 canary | 27/27 相同；拒绝时输出保持原字不变 |
| MXCSR | 默认与非默认初态下均保持调用者值 |
| 生成 HIA | SHA `d191e55870e81fe0a2be42123af6eb80a1ab2c046a2b64da67b867707c2ee11a` |
| 原生 ELF | 26,024 字节，SHA `2a37de5f7709e3d719cf79ab9d33d98e283f7cbe4a72790ba978abe3ea903d6d` |
| 真实最终输出 | SHA `919a1f9154c4c6d477be57df2abac8eb44f35bb13c7a907f8dafa4ffe846d710` |

编译墙钟 0.296 秒；完整资格执行墙钟 0.952 秒、CPU 0.867 秒。三次真实原生调用墙钟分别约 1.507、2.798、0.035 毫秒。这些是本次共享主机测量，不能外推成端到端训练加速。

第一版计划一次输入 319 状态，触及既有 borrowed-buffer ABI 的 1 MiB 单缓冲区上限，编译器在任何原生调用之前拒绝。第二版改用 192 状态批次；既有编译器、边界规则和 live profile 都没有修改。失败记录、初版生成 HIA 与第二版完整原始页保留在私有证据中。

## 算法与边界

每个区间使用两个 u64，值域是有限 F32 的数值秩 `[0, 2*0x7f7fffff]`，两个浮点零共用一个数值秩；空区间固定为 `(1,0)`。原始域、每个状态的 inner/outer 范围及包含关系全部在第一次输出写入之前验证。非法版本、范围、长度、身份绑定、末记录或包含关系会直接返回错误。

header 与独立可信输入逐字比较；这只是显式绑定字段比较，核没有重新计算整个 payload 的内容摘要，也没有实现生产 owner 认证。实际输入的完整来源由上游私有归档和桥接执行记录绑定。调用者必须提供有效且互不重叠的内存；既有 borrowed-byte wrapper 仍检查长度、地址与别名边界。

交集满足结合律。真实运行先产生两个批次的完整输出，再把这两份实际返回作为第三次原生调用的输入。重组后的输入还必须与执行前固定的独立参考输入逐字相同，因此没有用参考输出冒充原生返回。

功能矩阵包括有限秩端点、零秩、原空族、交集变空、最大批次、确定种子的不同区间，以及晚出现的非法记录。生产模型权重没有被这个核修改。模型价值验证、全 177 世界约束、联合参数搜索和线上采用各有独立验收条件。

## 复现

使用同仓库保留的 Q147 行构造源码、其原 52 件研究编译器和行构造执行驱动：

```bash
python qualify_intersections.py \
  --source /absolute/hepta-runtime/experiments/weight/hia_fixed_q147_rows_20261221_v1 \
  --compiler /absolute/recovered-compiler/compiler \
  --row-qualification /absolute/hepta-runtime/experiments/weight/hia_fixed_q147_rows_actual_20261221_bbec \
  --actual-json /absolute/private/NATIVE_DERIVED_INTERVALS_319x147.json \
  --output /absolute/new-intersection-run
```

不提供 `--actual-json` 时只运行 24 项功能矩阵。输出目录必须是新的。完整私有包包括输入、全部调用前后映射页、期望字节、原生二进制、HIA/Core、构建记录和已保留失败；公开目录提供源码、HIA 文本和聚合验证结果。
