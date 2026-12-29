# 云端失败诊断的最小修复

正式 Kaggle quota 回执有 HTTP401 UNAUTHENTICATED；router 的 Launcher.call 丢掉 details，Router.probe 再只留 code，导致 evaluate 仅报 HTTP_ERROR。补丁只保留严格白名单的公共错误元数据，不修复或替换凭据。

基线：hepta-runtime ffc085a6bd719bad530e5b6ff3f2c7d221597a01，tools/cloud-compute/router/hepta_compute.py，Git blob1a24cf0895ec7a6efec9d68618af33ca0f9d88b2。before 完整字节已按Git blob公式核对；after SHA25695f3305b17b422cbc9305950b0986ec069fa8e62391666c49372b375a43ec4d9。ROG当前部署源码因管理连接失败未重新读到，本补丁未部署。

仅允许 HTTP_ERROR 下固定 rpc_action=refresh、100–599整数 api_error_code/http_status、固定状态枚举和 remote_effect_unknown布尔值。任意错误文本、头、URL、令牌和嵌套对象不通过。原blocker、ready、授权、选择、调用次数、不重试以及LOG_REPLACED cursor规则不变；畸形非mapping error改为显式PROVIDER_RESPONSE_INVALID，仍拒绝。remote_effect_unknown只供观察，不授权任何重放。

新optional字段的全部外部closed-schema消费者兼容性没有证明。仓库内对evaluation schema的有界检索只返回router自身，不能据此证明外部调用者都兼容。

## 回归

REGRESSION_PROTOCOL在首次本地回归前封存；这是软件功能回归，不是模型科学实验，没有冒称运行前Git预注册。qualifier从before/after AST抽取原Launcher/RouterError/probe节点，注入fake subprocess和空上下文锁；不导入完整router、不实例化Store、不启动外部进程。

12组覆盖原401损失负控、两层传递且调用一次、私人字段丢弃、严格类型、无效mapping、原log cursor、结构化成功非零退出、Colab keyring gate、Colab操作错误、transport失败、非法JSON和畸形error。首次exit0；CPU0.081513647秒、wall0.081591373秒、RSS19604KiB。限制CPU8/9秒、wall15秒、AS256MiB、FSIZE1MiB、单核、nice19。0实际provider/网络/凭据/Store/模型/Actor/native。完整RESULT与工具终态保留，独立静审没有重跑。

独立复核入口为 python -B qualify_router_error_metadata.py；须在新的隔离副本中运行，脚本拒绝覆盖已有regression_q1并核验前后source pins。本轮没有第二次运行。正式源码目标和研究复核目录均列于HEPTA_RUNTIME_PUBLISH_MAP.json，Git集成后仍不等于生产部署。
