# 固定三偏置梯度对照：开发集执行闭合

## 当前状态与研究问题

这是已暴露的原32世界/64 law-root上的**新训练实验源码**，当前未执行纯资格、训练、Actor、DP或新留出。B4是已冻结的直接编辑臂，不能因本包或后续轴扫描结果改选。入口不含世界生成器、熵请求、truth NPZ读取或生产写入。

本包回答同一A母本、同一开发数据、同一3个Q偏置与实际F64 L∞≤1/16盒、同一十二个硬查询位置预算和同一五项真实验收门下，一个预注册传统梯度配方会给出怎样的结果。直接臂是单轴池，梯度臂可联合三坐标；二者候选集合不同。梯度还多用64次soft目标/梯度查询，必须完整计账，不能宣称CPU公平或最佳训练基线。旧PG147不代替这个对照。

## 三个独立阶段

1. QUALIFY只运行三个小型人为DAG、固定步长2^-18和绝对容差2^-20的12个有限差分比较，并做字序/first-index/掩码/固定Adam调度资格。29次toy value-gradient调用、99次状态递推、64次零梯度mock更新均单列。容差只用于代码资格，不进入任何真实质量门。失败不换toy/精度/步长。
2. A按原197角色逐字读取已保存H49/INPUTS/FORWARD/VALUES等。先验证所有原A精确参考标签。随后运行温度1/16和1/4、各32步的固定Adam，保存每次64根梯度输入/输出摘要、完整更新和六个检查点。转换误差和概率行和残差只是proposal信息。十二个位置先向母本内侧编码F64，再以原exact Fraction参考和first-index定义做硬策略DP。没有额外筛选或补位。选最多两个正增益点。
3. B要求A的完整成功owner、同一seal、完整训练检查点。全部预选点各做一次原Actor全15066状态forward，附原A一次完整词门；最多45198次predict。原mass后bank摘要顺序、全部六score、B/logit和A动作门不变。三偏置候选还必须保持mass/bank、STOP/terminal/B各词不变。每候选两law全图价值与原Bernoulli风险，最多128+128pass。实际动作可与参考不同；保留差异，按真实动作评价，不以参考结果冒充实机。

## 验收和失败语义

五门沿用已冻结直接臂：完整证据与编辑支持；严格equal64根均值增益；四个split×law均值不降；各组16根完整收益分布先混合再求lower5%CVaR不降；对应ES0不增。没有全状态或逐根不降门。原风险是posterior Bernoulli ±1减terminal累计charges；其与primary的fee_eta/roundoff关系逐项验证，不能替换为单点均值分布。

A完整且没有正点时，PG3明确别名A，B无需运行。B完整而所有点拒绝时同样保留A。超时、源/输入不一致、资格失败、数值非有限或证据缺失只记失败/未决，不能把它改写成训练效果差的完整比较。所有阶段禁止科学重试、追加步数、第三候选或依据结果改门。

## 资源与额外工作

QUALIFY：1CPU/512MiB，CPU10秒、science12秒、alarm15秒、owner20秒。
A：1CPU/1GiB，CPU180秒、science210秒、alarm225秒、owner240秒。
B：1CPU/2GiB，CPU300秒、science330秒、alarm345秒、owner360秒。
唯一direct-child owner按固定时限kill并wait，只操作自己的子进程；一CPU affinity，所有BLAS线程变量为1。原输入不写，独立run_root必须不存在，产物create-only。每phase磁盘准入384MiB，单文件48MiB、总256MiB。

A新增4096个soft value-gradient pass/1,928,448状态递推/2,079,104边访问，2048共享策略计算/964,224策略行/5,785,344 exp operands。浮点转换固定336,160个；独立硬查询最多768个价值pass/361,584状态递推。没有新A价值DP，没有重新捕获H。

## 请求与现有身份

materialize_request.py只创建一次完整元数据请求，不派发。EXISTING_RUNTIME_METADATA保留既有ROG Python/NumPy/BLAS/原B成功profile身份，但不把旧记录称为当前ready。完整原角色绝对路径、threadpoolctl隔离目录和875B原profile正文仍须按已有receipt补齐，不能猜字段。模板为空时拒绝，不以试跑代替准入。source_v1目录只能有SOURCE_SEAL列明文件；根审/准备回执应放目录外。

当前只有AST检查允许执行；资格、A和B分别待根审具体请求。新holdout不在闭合中：必须先冻结A/B4/PG3最终canonical身份与完整历史曝光签名集合，再依据另一个冻结协议一次抽种子生成。现有32世界已暴露，不称新留出。

## 理论边界

soft递推的梯度是对既定浮点softmax策略的解析反向DAG导数。它是传统梯度训练，不是神经网络主干BP，也不是硬argmax目标的全局导数或原BLAS证书。保存的本地H只支持本次参考仿射模型；原Actor的实际质量独立验收。全覆盖DP只覆盖两种固定evaluator law和既有32世界，不声称未知law、在线生产或未曝光场景保证。
