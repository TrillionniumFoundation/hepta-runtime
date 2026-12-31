# 原生缩放核的正式 MCP 路径验证

本次通过 x230 已安装的 HeptaRuntime MCP 完成 source/workload/objective/cost-policy 保留、context 建立、Core 导入、Core 验证、direct native emit、native 验证和 evaluate。没有更改运行时 profile、安装、服务或已有模型。baseline与candidate是完全相同的冻结ELF；用途是验证真实接线路径。

## 实际执行

冻结workload包含32组合法位模式和64组非法位模式，每组分别调用admission与RNE，共192个case。baseline与candidate各执行192次原生调用及192次参考VM调用；总计384次原生调用、384次VM调用，0模型forward/梯度。所有返回值与独立全整数oracle逐字相同。复核采用Python整数，保留大于2^53的u64值。

| 项目 | baseline | candidate |
|---|---:|---:|
| 原生调用数 | 192 | 192 |
| 原生调用累计时间，含FFI | 402500 ns | 336107 ns |
| 原生子进程wall | 267453581 ns | 236720597 ns |
| 参考VM子进程wall | 4282640131 ns | 4611610094 ns |
| ELF字节数 | 18000 | 18000 |

这是一次同工件对照，时间差不用于声称加速。正式返回outcome=`unchanged`、report/workload complete、termination confirmed、adopted=false。任务`1a2c7b1cfbe-49c7-246aa`终态exit0。measurements为744124字节，SHA256 `d6bfe7cfd1cb7feb1aba73b066aea6b3e45f3b995c157e59995888366e7076d1`；evaluation receipt为2233字节，SHA256 `f92f55a8e30ed565e32eb565c10eb913dd7146c9ef16dcaf6f5546484d330d2c`。

## 验证范围

原安装报告`core_admission=proved`和`encoding_check=proved`：Core被接受，当前安装重新生成的native/object与保留工件一致。实际ELF SHA为`8290f9c003941a1c11684c3de078f6ce43948bed8e9f902d6abed5ac49db8e8b`，与标量资格和真实checkpoint桥的ELF相同。

`lowering_refinement=unsupported`原样保留。当前Agent验证入口只接受单个无环unsigned scalar函数，本内核有循环和内部函数。有限实测及上级目录的手工算法论证不替代所有机器输入上的编译正确性证明。qualification objective只要求core admission与encoding check，并允许unchanged；没有转换为生产采用授权。

## 成本和原始记录

cost policy预声明external_costs_complete=false，发现、模型token和模型wall未完整归因，因此不宣称净优化收益。完整全局账本由运行时保留，SHA256为`4009419ce9be9ef7f57f117cae1114fd1ff3f63b30d82bc52cb6c21b671b5bb6`。它含有其他历史请求；本地只取回前21页，既不标为完整，也不公开其他请求。详见`COST_SCOPE.public.json`。上表时间由完整measurements独立核验。

`measurements.artifact.json.gz`无损保留原始字节。evaluation receipt、各阶段worker receipt、workload/objective/cost policy和`MCP_RESULT_REVIEW.public.json`一并保留。`audit_saved_result.py`可读原JSON或gzip，仅审查保存结果，不重新编译或调用native/model。

正式MCP标量接线、离线bulk资格和真实checkpoint生成分别有自己的协议。本目录没有将bulk性能或模型质量记入MCP标量任务。
