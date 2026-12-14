# WSP35 v2 独立静态审阅

结论：**静态审阅通过，仍待唯一科学执行产生容量结果。** 本审阅绑定协议 `b6bb07fa609e5317d9b03e98b0725b7182dd25a190fb99ca00f23b25998fd119`，读取了 v1 全部源码与 v2 全部实际文件，14 项源码及设计文件的 SHA 均与协议一致；没有重跑资格、读取实际 snapshot 数组或调用模型、LP、native。

## 关闭的 v1 缺陷

v1 在 GO 后遇到非超时异常时，外层 FAILURE 的求解调用上界可能仍为 0；同时把启动尝试提前记为已启动进程。v2 共享同一 progress：Popen 前增加 attempt，返回后增加 started，在任何 GO I/O 前把 solver_call_upper_bound 置为 1。即使 RESULT 错误、管道提前关闭或 supervisor 回执写入失败，外层 FAILURE 仍持有保守的调用上界。v1 全部文件与未执行状态保留。

已读 v2 的 6 项资格回执，其中 4 项是完全 mock 的控制故障；实际 worker 进程、数组、模型及 LP 均为 0。v1 的 15 项资格保留而未重跑，累计 21 项。10 份数学、装载、worker 与 launcher Python 核心逐字未变；修改限于 3 份控制及资格源，设计说明同步记录修订。

## 数学与执行边界

原 B 的两 law 精确 margin 使用固定 checkpoint 的 49 个 affine 系数与 WSP30 当前保存的 H。learned 仅报告原方向，0 次 LP；independent 最多 1 次 LP，joint 为 0。正证书对实际存储 binary64 候选逐项转 Fraction 检查严格正 margin；负证书需要非负且和为 1 的乘子和每一坐标严格为零的 Gᵀλ。一般数值不可行状态、接近零的驻点或正的对偶上界都不能冒充精确负证书。

数值 worker 先构建 G 并 READY，再由 parent 在 GO 前开启 30 秒 monotonic 窗口；完整 RESULT 与 worker 成功退出都必须落在窗口内。超时或迟到结果不得进入候选验收，不重试；kill/reap 超出窗口的实际时间另记。初始化另限 30 秒。精确重构最多对原支持进行一次；其 30 秒检查是软算术边界，不是每个 Fraction 操作的抢占式截止；整体 child 180 秒、operator 240 秒限制继续生效。

## 结论允许到哪里

此阶段仅通过源码、封存和已有纯资格的独立检查。未来若得到负证书，范围是固定 H 与固定终端标签的 affine B 非可分性；若得到正证书，范围是精确存储词上的符号可分性。两者都不自动成为完整浮点 forward、Belief 全模块修复、全网络不可达、共享 NDU 最优性或收益提升结论。没有新 holdout、参数安装、模型执行或生产采用。

精确文件身份和逐项核查见同名 JSON。
