# 原32行 NOOP / 单一循环置序：资源恢复后的独立 V2 事件准备

本次准备沿用原已审阅的64次完整前向方案，尚未启动。上一事件 `wsp4e1f-price-fixed32-noop-cycle64-20261221-v1`、原 job `1a296fc9f28-d253-25a1` 在原资源准入的第一次检查被 `HOST_FULL_MEMORY_PSI_PRESSURE` 拒绝，worker dispatch、模型加载与前向均为0。其失败、原协议、许可、成本和实际准入文件保留在 `history_v1/`；本准备不能更改该事件的结果。

## 新事件成立的实际变化

新只读观察发生在2026-12-21 05:30:57.255943–.271027 America/New_York（10:30:57 UTC）。MemAvailable为12,208,996,352字节，full PSI avg10=0、avg60=0，无manual hold；本次实际重读的完整9988字节adapter仍为SHA256 `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。这是资源自然变化，没有终止其他进程或修改阈值。

这次非原子快照只证明当时8GiB/PSI/hold条件满足，不能替代新owner开始时的完整检查。原owner仍须重新核对全部源、运行时与模型身份，按原value-priority/queue检查取得原heavy lease，再按原准入检查。输出磁盘、当前GPU剩余内存、原ROCm数值镜像及全部32行NOOP门仍在实际新事件中验证。若任何原门失败，保留失败并停止，不调整门或自动重试。

## 唯一变更及身份

新key为 `wsp4e1f-price-fixed32-noop-cycle64-20261221-v2`。新输出根 `/home/alex/wsp_laya_option_cycle64_4e1f_v2`、新stage根 `/home/alex/wsp_laya_option_cycle64_stage_4e1f_v2`、新unit `wsp-laya-option-cycle64-4e1f-v2.service` 均独立于旧事件。

8份科学源码中7份逐字不变，`capture_support.py`仅改STAGE、OUT和UNIT三个字符串，完整最小差异在 `diffs/R2_TO_R3_capture_support.py.diff`。原PROFILE字符串中的V1保留，用来标识同一格式和数值合同，并不标识本次attempt。424个输入、2,435,448字节、CYCLE_BINDING、所有旧训练行及token字、参考输出、原标签、32eps阈值和实际slot-first并列规则完全不变。原人工布局/tie资格仅引用保存结果，本轮不重新运行。

完整原方法逐字保留于 `history_v1/METHOD_ZH.md`。本补充与原方法共同定义此次事件；以下列出与解释有关的边界，不能替代原门。

## 固定科学范围

先完成全部32个NOOP，再进入32个唯一循环 `[1,2,3,4,5,6,0]`。沿用原完整Laya前向、最大1次encoder加载、batch size1、最多64次完整模型前向。NOOP的七组浮点保存输出须逐值满足 `32*2^-23*max(1,abs(reference))`，原PRICE argmax分歧须0，首个不满足即停止，不得换容差继续CYCLE。

实际预测先按原slot次序取first-index argmax，再映射回canonical类别；仅概率/CE/Brier用canonical重排。原tie人工例的名称不是实际tie集合，应以保存的数组为准。instruction和state token保持逐字，七选项文字块只作预定一次循环，没有重新tokenization、改动数值状态或挑选顺序。变化可反映选项文字、位置和编码的共同作用，不能单独归因为某一种机制。

只消费已暴露原训练32行。old ACT40、额外480行和未来数据不打开，旧ACT正确性标签不能移用。ACT路径输出仅作同一模型内部响应描述，不报告ACT准确率、成本或执行准入。0训练、梯度、权重编辑、校准拟合、生产晋升、订单或行情接口调用。此诊断不是Weight-Space Editing质量改善或新holdout证据。

## 原资源限制完全保留

原venv及ROCm required；不换CUDA。整体user unit 6GiB/CPUQuota150%/TasksMax96/RuntimeMax240s/TimeoutStop15s，worker CPU180/181s、wall180s、单文件32MiB，输出总192MiB、GPU cache128MiB、日志1MiB。外层wait265s、h285s；不加GPU虚拟地址空间上限。原host可用内存至少8GiB、full PSI avg10≤1且avg60≤0.1、GPU剩余至少3GiB、输出磁盘至少256MiB。准入在lease前后，运行中pump只核输出/时间和整体cgroup，不误称持续复查同一host准入。

完整最终request、根审release、新source发布全文读回、Library最终prelaunch以及create-only远端stage全435成员逐SHA通过后，才允许该新唯一owner。当前没有新release，0远端stage、0owner/worker/model调用。行情仍47天旧、mature0和NO_FORWARD_TRIAL保持为独立问题，本次历史输入诊断不能解决或绕过这些生产保护。
