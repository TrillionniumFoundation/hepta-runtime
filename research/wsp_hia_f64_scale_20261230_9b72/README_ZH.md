# HIA 原生 binary64 权重编辑

2026-12-30 的实际实现与验证。这个组件补齐直接 HIA 机器码后端的一项数值原语：用整数指令实现有限 binary64 权重乘以 `[0,1]` 缩放量，按 nearest、ties-to-even 返回完整 IEEE-754 存储字。

## 已执行的接口

| 导出 | 输入与输出 |
|---|---|
| `weight_f64_scale_admit(w, k)` | 两个 u64 存储字。w 有限、k 为非负且不超过 1 时返回 1，否则返回 2。接受有符号零。 |
| `weight_f64_scale_rne(w, k)` | 合法输入返回 `RN-even(k*w)` 的 u64 存储字；非法域输入返回固定 quiet NaN `0x7ff8000000000000`。 |

控制器还必须拒绝非整数、布尔、负整数和超过 u64 的传输输入。ABI 中没有 Python、Torch、BLAS 或外部浮点运算回调。HIA 内核以整数实现正规化、53×53 位乘积、舍入和编码，覆盖 subnormal、signed zero、下溢及舍入进位。

## 实际证据

- HIA 源码由 Hepta direct-linux-x86_64 后端生成 object 和 ELF，随后实际动态装载调用。
- 固定 4,704 对输入：2,560 边界组合、2,048 固定整数序列、32 个命名特殊情形、64 个非法域输入。
- 两个导出合计 9,408 次真实 ABI 调用，全部与独立大整数参考相同。
- 14 项传输拒绝由 runner 执行并计数；原日志没有逐项传输拒绝事件，不能把它描述为逐条完整回执。
- 独立复核重读 18,816 个 dispatch/return 事件，并以相邻可表示数的精确有理中点区间验证 4,640 个合法乘积，另外检查 64 个非法域哨兵。复核没有再次执行 ABI。
- 原始 ELF SHA256：`8290f9c003941a1c11684c3de078f6ce43948bed8e9f902d6abed5ac49db8e8b`。
- 原始源码 SHA256：`82edaccd1905daa0d8c17b32405377af2b01a5315b327e5efae7730622a411e6`。

原始机器资格报告、源码与独立审查保留在本目录。实验比较是固定输入集的实际证据；全输入机器证明、完整点积、非线性模型、生产 active-pointer 事务仍须分别验收。正式 MCP 接线结果见下文。

## 复现

需要 Hepta 源码版本 `62649f3b05e84ef1309837de52958ca6df8fb923` 对应的后端。runner 检查 `hepta/hia_program_native.py` 的 SHA256 为 `6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c`，以及真实构建回执。Linux x86_64，Python 标准库及系统 linker `ld`。

```bash
python3 -B qualify.py --compiler /absolute/path/to/Hepta --output /absolute/new/output-directory
```

输出目录必须不存在。输出包含 Core、object、ELF、构建回执、压缩逐调用日志和结果。编译器固定、生成代码限制和外部资源限制均保留在 runner 中。

## 接入真实 checkpoint 的边界

完整工件桥已经实际完成：四个真实 CURRENT、每个三个候选，共 3,194,880 次原生缩放及 12 次 admission。每候选的 `decoder.2.weight` 与 `decoder.2.bias` 共 266,240 个存储字均由 HIA 返回，12 个完整文件全部与实际 Torch 参数编辑结果逐字节相同。墙钟 6.9184 秒，CPU 4.8407 秒，内存峰值 298,606,592 字节。详情和原始块日志见 `bridge/`。

桥由宿主 Python 管理文件和调用，数值缩放由 HIA 执行。完整 Predictor 和 NDU 评价依然使用固定原模型执行环境。

这是离线完整候选工件，不通过拆分来绕过正式 MCP 的 1,024 元素补丁边界。候选经实际数据验证、字节回滚和来源绑定后，才具备进一步接入正式事务的依据。


## 后续已完成：MCP、有限域论证与批量入口

- [正式MCP路径](mcp_integration/README_ZH.md)：384次native和384次VM调用全部与独立整数oracle相同。两组为同一ELF，outcome=unchanged、adopted=false；Core admission/encoding通过，lowering refinement对循环/helper返回unsupported，原结果保留。
- [有限域算法推导](FINITE_DOMAIN_ALGORITHM_PROOF_ZH.md)：覆盖规范化、精确乘积、舍入、subnormal和条件终止界。这是手工源码论证，不是机器全输入证明。
- [bulk入口](bulk/README_ZH.md)：一次最多65536词；67次固定公共调用、628203输出词逐字一致；38次拒绝全owned字节未变。

完整模型质量见科学仓库[Stage D](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/0b83b0fecd4ae4ccbb74af26e4e17f374f82fc48/research/wsp_weight_edit_20261230_9b72/speech_stage_d)：12组候选均未超过zero。原生正确执行与模型质量分别判定。


## 新增：任意有限参数替换与真实批量桥

- [稀疏替换实际资格](native_patch/QUALIFICATION_RESULTS_ZH.md)：78次实际调用、14次成功、64次预期拒绝；成功的131174词逐字一致，所有拒绝保持全部owner字节不变。每块最多65536词和1024条sorted-unique替换，先完成全部验证再写入独立目标。保留首次SSA构建拒绝和实际v2源/Core/object/ELF。
- [完整源码/ABI评审](literature/HIA_SPARSE_REPLACE_REVIEW_ZH.md)：expected-oldword、有限性、别名与版本约束；正常拒绝无写入，不把异步终止解释为完整事务回滚。
- [真实checkpoint批量桥](bulk_bridge/README_ZH.md)：4CURRENT、60次buffer FFI、3194880词、12份完整文件，全部与C/scalar两条路径逐字相同。没有额外标量FFI、forward、梯度或原件写入；bulk内部仍逐词执行原RNE算法。wall2.445785s是单次执行测量，不是受控加速比。

公开范围与压缩文件说明见[本次发布说明](PUBLICATION_SCOPE.v4_ZH.md)。生产模型generation提交、真实质量改进与全输入lowering证明仍按各自独立结果判定。


## 固定 NDU 的原生充分判据

[ndu_y128_order实际资格](native_ndu/QUALIFICATION_RESULTS_ZH.md)已完成348次真实机器调用。
固定128项均匀终值、epsilon=1、beta=binary64(0.1)、Y在[-9/4,-1/4]内时，
逐坐标不降且至少一项提高推出固定NDU严格提高。该核只读两个1024字节向量，比较负FP64原字顺序，无浮点或平方根。
130个严格改善例、4个相同例、132个不能由此判据决定方向的例，以及80个Core域/长度拒绝与2个ABI拒绝，全部符合参考；348次完整owner字节保持不变。

状态2表示存在坐标下降，完整NDU可能提高、降低或不变；保留完整评价路径。
派发前日志修订的v1源码/协议保留，v1调用为0，实际只有一次v2矩阵。
本组件没有模型调用、训练、快照激活或生产采用。

[实际终值桥](native_ndu/actual_shadow/ACTUAL_SHADOW_RESULTS_ZH.md)另完成固定120次原生调用：
4个真实checkpoint×5组数据×6候选全部与各自原模型比较，102次满足逐坐标占优，18次需完整NDU评价。
120次输入owner全部保持不变；实际G的2080个Predictor batch、24次修改与完整恢复、140组终值身份均绑定。
完整NDU相对原模型全部改善，但输出头直接编辑/GD512在16个非TRAIN组合上均差于零输出和常数输出。
这说明相对原模型的单一非退化条件不足以支持采用。此桥没有重跑模型或改变候选，也没有把只读判据当作采用权限。

[现有事务边界](literature/RUNTIME_TRANSACTION_BOUNDARY_ZH.md)确认源码已有generation/epoch CAS、
完整工件隔离发布与持久guard日志。需要连接的是代码槽、完整模型快照、状态与evaluator结果的同一事务。
当前安装服务F64合同与公开源码的差异仍未确认。

本次范围与原始日志身份见[第五次发布说明](PUBLICATION_SCOPE.v5_ZH.md)。
