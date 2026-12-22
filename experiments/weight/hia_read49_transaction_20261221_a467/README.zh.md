# 实际 READ49 的 HIA 参数补丁、拒绝与逆向回滚

日期：2026-12-21（America/New_York）。功能资格通过；模型质量拒绝；未生产采用。

## 本次新增的实际结果

输入来自已经完成的 Hepta Neuron `direct_joint196` 头部和新的
`minimum_norm_qp49` 候选。完整头部为 4×49 个 F64 数，前 48 列是每个
输出的权重，最后一列是 bias。候选只改变 READ 行的 49 个原始 F64 字。

HIA 函数实际生成了与科学评估候选逐字相同的参数。外层协调器读取已冻结的
305-world 双 law 评估，因 learned-law 平均效用未改善、production NDU
未通过，自动调用同一 HIA 函数执行逆向补丁。新代际完整恢复了原来的 196
个字；147 个非 READ 字在整个过程中不变。没有把研究槽位切换到交易系统。

| 项目 | 观测 |
| --- | --- |
| 固定功能用例 | 24 / 24 通过，其中 19 个拒绝 |
| 实际事务调用 | 2 次 native：stage、inverse |
| 实际修改数 | 49 个 F64 字，未转 F32 |
| 回滚 | 196 个 F64 字完整恢复，代际 0→1→2 |
| ELF | 21,920 B |
| ELF SHA-256 | `a7304ec0a2795dba0f7fec25412c0137d780cb789624a301cbcbddafdb8aa4ef` |
| 编译器 commit | `10ffde1cc407f6779fb42a575ddc14edc8a14b95` |
| 全部 26 次 native 调用时间 | 407,154 ns，含 ctypes 调用；只作功能成本记录 |
| 驱动总墙钟 / CPU | 2.0926 / 1.8582 秒 |
| 新模型前向 / BP 步数 | 0 / 0，复用已完成的候选质量评估 |

这是针对已知候选的功能资格，不是新的盲测或模型质量提升实验。构建由
Python 前端、HIA 直接机器码后端与 GNU ld 完成；文件系统、证据解析、质量
判定和单写者槽位仍由 Python 协调。没有宣称整个 REA 工作台或 Runtime
已经由 HIA 自举，也没有通过 live MCP 部署此研究导出。

## 有界 ABI 与事务范围

`wsp_f64_words_stage_v1(readbuf, mutbuf) -> u32` 的输入是 8 个 u64
头字段、当前参数快照、预期参数快照以及升序补丁记录。每条补丁是
`(index, old_word, new_word)`。最多 8,192 个参数和 1,024 条补丁，输入
最多 155,712 B，输出最多 65,536 B。仅支持 little-endian 原始 F64 字。

函数先比较**整个当前与预期参数向量**，检查所有原值和新值有限、补丁
索引严格升序且唯一、旧值匹配，再进行第一次输出写入。因此非编辑坐标
发生变化也会拒绝；末条补丁非法时不会留下部分输出。±0 与有限次正规数
按原始位保留，NaN 与 ±Inf 拒绝。非法输入返回固定错误码，输出保持原样。

| 返回码 | 原因 |
| --- | --- |
| 0 | 成功生成 staged 参数 |
| 1 | 输入或输出字节长度错误 |
| 2 | magic、version、dtype 或保留头字段错误 |
| 3 | 参数或补丁数量不在支持域 |
| 4 | 完整参数快照不一致 |
| 5 | 索引越界、重复或未升序 |
| 6 | 补丁旧字不匹配 |
| 7 | 原始或新 F64 字为非有限值 |

资格驱动使输入内存只读、核对输入完全不变、检查输出前后 canary、验证
外部 buffer 不重叠，并读取完整 u64 返回值检查 ABI 高字。固定用例涵盖
实际 forward/inverse、非编辑坐标失配、末条补丁失配或非有限值、边界
维度、重复索引、错误 dtype、短长输入和 signed-zero/subnormal。

HIA 比较的是这个参数向量。原始完整归档、质量文件和候选参数身份由外层
完整 SHA-256 绑定。研究槽位是本次新建的独立目录，以 advisory lock
限制单写者，保存不可变代际文件并原子替换 HEAD；它不是服务端多客户端
事务协议。失败候选只在此研究槽位 staging，回滚目标是其直接父候选
`direct_joint196`，不意味着该父候选优于 E6，也不代表生产采用。

## 复现

先运行 `python generate.py`。随后对固定源归档、input manifest、候选
`THETA.f64le` 与完整 evaluation 目录运行：

```bash
python qualify.py \
  --archive /path/to/Hepta_OwnC_Head196_Complete_Comparison_20261221_0b80.private.zip \
  --manifest /path/to/margin_repair/INPUT_MANIFEST.json \
  --candidate /path/to/minimum_norm_qp49/THETA.f64le \
  --evaluation /path/to/read49_evaluation_v1 \
  --compiler /path/to/Hepta \
  --output /path/to/new-empty-result
```

驱动校验原始归档、父参数、固定候选、evaluation 协议中的候选身份和
评估输出 manifest，随后在第一次原生调用前写入协议、全部用例与期望。
实际参数与二进制输入保留于私有证据包；此目录公开源程序、身份摘要、
固定用例说明和结果，不公开私有模型参数。

ROG 上此前发布记录所指的旧运行目录和 release binary 本次只读查询已
不存在，因此本次使用当前可核验的本地 HIA 编译器进行独立功能资格。
没有修改已配置 Runtime 的权限或 read roots，没有替换其运行时。
