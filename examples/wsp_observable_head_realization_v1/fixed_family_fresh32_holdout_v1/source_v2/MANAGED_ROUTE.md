# 已有受管理入口与本次待绑定项

这是一份源级接口核对。没有为本次任务运行 plan/execute/inspect/collect，没有查询账户、建立租约、上传私有输入或触发 provider。

原实际安装入口：

/home/qian-qi/.local/bin/hepta-compute-wsp-private-folded-5177-v2

316 bytes，SHA256 da13ea0ebbc68a40dab4ab1f8fe17567b92ff9821689363252d11f216be6c2b6。它进入原 SDK 的 Python -I -B 和隔离 bootstrap_fixed.py；完整安装规范见 Runtime Git blob bf74bd5af9d89245147151ebab7ad6d08c58b83a。新增 release-map 项不改 default/current、账户或历史控制路径。

直接读取并核对的原请求：
- plan：blob 08975980fd6eff1effe0b2c5a23c996fdfe5e0c6；
- execute：blob b6621c8f5a5b822b6e2d566d6cb9aa1a9793ba4a。

正式 plan 是 CLI 参数，不是 plan --request：
plan --provider colab --account qiqian --accelerator cpu --timeout TIMEOUT --request-id NEW_ID --source TRANSPORT_SCRIPT --private-input-manifest MANIFEST --colab-job-release wsp-private-inputs-folded-20261215-5177-v2，随后每个输出各传 --artifact NAME。

execute/inspect/collect 用 --request-id NEW_ID。不能复用旧66任务ID。保留系统产物名称不能再声明成用户 artifact，既有 guard 负责产生私有执行信封。provider/account 及新 request ID 的实际选择由根节点固定。

本任务既有 runner 以 owner.py 的 --request/--bytes/--sha256 启动，可接受管理入口的原私有 mount。无需上传已曝光的26MB图/H；输入仅5个原模型、3份既有结果、3376签名目录和小型原源码/表。预定私有输入 bundle 未压缩≤8MiB。新32图/结果的私有回收预计较大，其具体容量和 artifact 分组须在正式 plan 前验证。当前尚无这个新 bundle 的实际上传成功证明。

旧约31.7MBTAR曾因 PUT ConnectionError 未能开始科学，后续旧owner取消、submit0与endpoint absent有保留证据；这不能推出新较小包必定成功，也不能冒充 unassign 成功。本方案不自行重放旧上传或绕开受管理调度。

REQUEST_CONTEXT_TEMPLATE.json 中路径/执行器/profile均为空，是明确 NOT_READY 的模板。materialize_request.py 只在具体字段齐备、解释器字节可验证、source完整后产生 create-only 请求，不派发。actual cloud transport wrapper 应调用这份已封存 owner，不改变阶段/seed/候选/门或超时，仍需根节点审核其实际绑定。没有声称这里已经实现一个新的 provider SDK。

EVALUATE 的科学验收为480秒，CPU软499秒/硬500秒，alarm510秒；原owner以540秒等待截止和5秒reap预算管理唯一子进程，545秒为其完成验收窗口，不证明全部最终fsync物理完成时间有545秒硬界。现有Colab Router拒绝大于600秒的任务，本资源v2固定管理层timeout600秒；最后回收仍需原managed owner的实际终态和完整原件。单证据文件代码上限改为32MiB，继承的更低FSIZE只能拒绝而不能提升。后端部署/注册、权限、账户和旧route不因本任务修改。原v1和原18项资格保留为历史；本v2 source seal不同，必须另有同seal资格完成链才能FREEZE，不能将旧QUALIFY结果改写或换路径冒充新资格。
