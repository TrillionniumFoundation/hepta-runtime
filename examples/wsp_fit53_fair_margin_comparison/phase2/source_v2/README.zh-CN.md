# 同目标 LP/PG 的最小 Phase2

状态：源码准备完成，**本目录未执行、未导入数值模块、未读取或解码真实参数/数组**。这里只在设计和绑定时读取过既有 metadata/身份；实际 retained readout 与 value passes 必须由 root 审核本 seal 和具体 request 后单独运行。

## 可完成的比较

三臂固定为原 A、原 PG 的唯一 candidate、原失败 LP 的独立 endpoint continuation 首次生成的 candidate。LP 原 worker exit1/TypeError、不存在原 RESULT/COMPLETE 的事实保持。原 pair 的失败记录不改。新 recovery 的 source、protocol、request、旧 output seal 和原 pair 身份必须全部一致，additional LP/PG 为0。两种来源在输出中分列。

每个世界的固定 H、terminal score、mask 和四份 normalized point law 均来自同一 WSP30 archive。三臂用同一种最后层运算；不会因为某臂失败或 margin 较低就更换候选、baseline、步数、seed、指标或 cohort。不会访问 new32。

本次完整比较覆盖原 459+545=1004 个状态。这里的“完整”仅指这个保留状态列表全部被重放，**不表示完整原网络 forward**。报告包括：

- 三臂实际 binary64 策略与 exact-real 策略的 first-tie、差异计数和完整向量摘要。
- 本次实际输出的 exact posterior readout error，不冒充已证明的 BLAS/IEEE a priori 界。
- 两 world ×两 fixed law ×三 policy 的 normalized exact V；总12次 pass。
- 全部状态的 LP−A、PG−A、LP−PG；四个 root delta、等权均值及 point-law 根最坏值。
- LP 原失败成本、原 pair/PG 成本、新 recovery 成本与本次 Phase2 成本；共享工作分列，未测的 queue/安装/历史训练成本不填0。

all-state non-drop 和四根 strict improvement 是限定有限图的观察门。original 85-input full-forward、独立 H audit、完整原 numeric profile、general NDU、CVaR 和生产采用一直未通过。

## 源码与依赖

- binding.py：旧 prepare/pair 与新 recovery 的三种 owner 链；同 A、两个唯一 candidate、outside-Q/Belief 身份。
- retained_worlds.py：16个固定数组和原图的有界只读加载；raw words 重建 normalized graph 并核 identity。
- readout.py：6次 retained Q matrix product、6次 bias addition；exact readout/首tie/事后误差诊断。
- measure.py：仅12次 normalized value passes；all-state、四根汇总和固定-law风险摘要。
- run_phase2.py：single process、计数/资源/失败保全，无新运输框架。
- finite_value.py：只读复制原14270字节源，未修改；仅调用已在合同列出的五个函数，不调用原四臂总 runner。
- common/exact/candidate/environment/input_snapshot/packet 与 PHASE1_SOURCE_PROTOCOL：原 v3 的固定依赖副本。candidate.create、input_snapshot.prepare、packet.load 都不会由本 Phase2 调用；不会形成隐藏的候选写入或输入重新构造。

代码使用同一小 optimizer fingerprint，包括显式 tagged runtime identity。root-observed-runtime-manifest 不等于完整 image attestation；版本相同也不证明原 WSP30 full-forward profile 相同。

## 有界输入和运算

11个 owner metadata 文件、1个原 ZIP/19个成员、16个 NPZ arrays、2个 graph JSON；3个 checkpoint JSON（原A/LP/PG）、588个head词、294个实际 Q 词差。source/request 的 metadata hash读取另计，不把它们伪装为 array work。

最多6 matrix products、6 bias additions、3012逐态策略检查、9036 exact Q dots；12 normalized DP passes、6024 state updates。0优化、0完整forward、0H生成、0native、0参数写。每个失败计数保留 started/completed 区别，完整计数只能在所有对应工作完成时出现。

1 CPU，1GiB，CPU180秒、wall240秒，输出64MiB上界，单次 fresh out，不自动重试。部分 pass 若中断，保留 started 计数和已有证据，不把未完成的算术记为0。无新的 provider/SSH/守护进程实现，沿现有 HeptaCompute/local 通道。

## 绑定和运行

BINDING_TEMPLATE.json 的 null 不能执行。由 root 填入原实际 prepare/pair、recovery results/manifest/complete、三个checkpoint身份、原ZIP/父本路径和确切environment。两个来源必须匹配固定 source/protocol，并由实际 receipt 提供SHA，不是把若干 metric 手填为PASS。

入口是 run_phase2.py --binding <binding> --binding-sha256 <SHA> --source-seal-sha256 <seal> --out <fresh-out>。source seal 与 binding/protocol 必须交叉匹配；out不得位于 source、原prepared或pair内部。输入保持只读。

所有完整权重、score/error、action/value向量放private；公开目录只有aggregate、身份、运行计数与完整来源报告。旧 LP failure、恢复的首次 candidate 和原 PG candidate 在证据中明确分开。

数学范围和保持证明见 MATH_AND_SCOPE.zh-CN.md。没有为本目录运行新 toy 或重复此前17/5资格；旧源码资格不能充当这个新 wiring 已通过。
