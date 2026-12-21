# 原 18,117 次 inverse-add 依赖接口：独立静态审阅

本审阅仅读取源码并核 SHA。未 import 目标、解析 STATE、构造请求、运行参考、加载 ELF、编译或执行 native；未修改目标源码。

## 已完整阅读的原件

共同根：/workspace/scratch/601614ff46a5/hia_v57_recovery。

| 原件 | 字节数 | SHA-256 |
| --- | ---: | --- |
| inverse18117_source_v1/source/saved_inverse_adapter.py | 12074 | aad8e28cd7a0ccdf77b87932d5a7954d25aab12d8aa67a6f1b6ef61e2fc01849 |
| inverse18117_source_v1/source/native_chain_contract.py | 3723 | 42a2b2c8abbf210cddcbb632e2346b890c12615dccd5c76ae059d00675ba2468 |
| inverse18117_source_v1/METHOD_FOR_REVIEW_ZH.md | 8388 | 98c8bb4c205cf81f93afacd46683c1af81771378ec89a7c4478bf80d2218282f |
| source_original/reference_source/shared147_inverse.py | 15457 | fcf41149a2abd946816a1e94f6cb3283c12ea2d77b5081538bbe0fb559c89ed4 |
| source_original/reference_source/state_trace_codec.py | 13477 | 2e075497d053dc8168aa096b6cf0533e746b035bd48332404704455a5d6ed5eb |

## 调用顺序与索引

原 producer 的 thresholds 长49，编码器保存 thresholds[1:]，故 suffix[k]=thresholds[k+1]。

| 阶段 | 输入 t、c | 保存期望/实际链槽 |
| --- | --- | --- |
| 有 suffix 的 row 起点 | row threshold、原父 bias | suffix[47] / (state,row,47) |
| j 从47到1 | suffix[j]、products[j] | suffix[j-1] / (state,row,j-1) |
| 非 bias 活跃 feature k | suffix[k]、prefixes[k] | family product_threshold |

prefixes[k] 是 feature k 之前的保存前缀，未错用 k+1。最后一行等于原 _product_winning 消费 thresholds[k+1]。feature48 的 variable_bias_direct 保留直接 cut，不混入 inverse-add。zero_hidden 也按原控制流先做 prefix inverse；不能因为实际样本计数为零而删除此分支。

每个有 suffix 的 row 是1次 bias inverse 加47次 product inverse。冻结合同为192 rows、9216 suffix、8901 prefix，共18117；同时保留319 states和30305 family records。这里未运行核实这些实际计数。

## 位字与在线依赖

三个 bias 在完整147词父头原 SHA 门后按49r+48取出。F32 normal 指数加896、尾数左移29；subnormal 最高位 k 对应 F64指数 k+874，保留±0，均为正确的纯整数展开。未将 e6 当前头替代563a父头。

shared row偏移496+1176r；threshold/products/prefixes/suffix的+8/+16/+400/+792，与原codec一致。family在4096+256index；原 signed magnitude、padding、合法mask、kind和区间关系受检查。输入 t/c 按字位检查有限及严格绝对值小于2^508；inverse期望拒绝−0而保留canonical +0。

ChainProgress 非起始 threshold 来自此前实际返回 q 的 actual_suffixes，而不是仅取保存 t。前序 ordinal 必须更小；实际 q 与保存 t 交叉相等后，完整8词 wire 再与冻结请求逐字相等。suffix 返回必须先通过 u64返回0、64B output、magic/version/DONE及保存期望，才写入唯一槽。struct.pack的8Q与8个字段一致。

pending未清除不能产生下一意图。返回失败或阈值不同在游标更新前抛出，pending保留，不会自动继续或重试。每个suffix槽禁止覆盖，complete要求18117返回、9216唯一suffix槽、8901prefix一致。

## 范围和执行层前提

未发现这两份接口需要修改数学或索引的阻塞。以下仍是最终调用者职责：

- accept_saved_return 的“完整原页先保全”是调用者前置条件；纯接口本身不能证明sink已经写入、同步或父层回收。
- output中的predecessor/flags/bits/quotient及832B workspace是原字保全范围。这里只有q使用独立保存的数值期望，没有生成18117份workspace参考；不能把原页回读升级为独立全workspace算术证明。
- 最终worker仍须绑定producer原件/外部终态、qualified ELF、真实加载路径、资源/fenv、before/after guard、完整输出及失败UNKNOWN前缀。本次未全文审retained_dataset、最终worker、封套或compact codec，不给这些部分新增通过结论。
- 保存products/prefixes是输入条件，本门不重证乘法与前缀加法，不自动闭合147 planner、F32投影在线组合、Actor、DP或NDU质量。

结论：已读调用轴恢复和实际返回依赖链与原producer/codec静态一致。此为源审，不是新的实际执行资格；新增科学调用为0。

