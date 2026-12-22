# V75 私有输入异常观测与精确恢复 ABI

## 实际完成的内容

正常版本化部署已经完成。新 job / control / router 分别包含 18 / 23 / 23 个源码文件，共 64 件；原 11 个 job descriptor 保持原值。发布过程核对了 183 个旧 registered job、旧当前 control/router 来源文件，并完整读回新源码与两入口。四个实际控制器均成功且 exit 0，完整 stdout/stderr 私有原件保留。云调用、科学执行、业务账本写入和凭据写入均为零。

实际发布身份见 `deployment/ACTUAL_DEPLOYMENT_PUBLIC.json`。它是完整私有回执的明确投影，保留来源 SHA；原 controller IDs 不在公开投影中。`SOURCE_CANDIDATE.json` 是生成候选时的历史快照，其当时的 source-only 状态没有改写；7 项实际离线资格及本次实际部署证据分别保存。

## 改动与证据

上传错误观察只在原 PUT 抛错后保存有限异常类型、errno、真实 HTTP 状态和来源绑定。异常文本、URL、headers、body 和 traceback 不进入该诊断。原请求次数、chunk 大小、10/30 秒 connect/read 参数不变，原异常继续抛出。

恢复验证现在识别旧 phase/chunks、当前 public-ML 私有路径及新诊断版本三组完整源码 ABI。adapter、runner、phase sink、private protocol 必须属于同一组，禁止混配。新版本没有放松旧 first-PUT 完整历史、原 worker 结束、原 payload/kernel/session、source 或独立 intent/completion 检查。

7 项有限元数据/AST 资格全部通过，0 failures/errors，输入和源码前后不变。CPU 0.810753572 秒、wall 1.812998723 秒。独立静审结论限定于固定 adapter binding/payload、自有私有 journal 和固定源码；不提供任意恶意对象、同 UID 对抗或 fsync 总 wall 保证。原 phase-v1 格式和 private protocol 字节未变。

## 尚未宣称的结果

三块正常输入任务的源码与协议已冻结：外层 2,515,870 字节，分块 1,048,576 / 1,048,576 / 418,718 字节，内容是非秘密可重建模式。child 只验证官方进程/输入回执与完整字节身份，沿用 wall 60 秒、CPU 45/46 秒和 1 GiB AS 的原 profile。它尚未 plan 或 execute，计算账号当前优先供真实模型比较使用。部署成功不等于正常输入传输资格已通过。

运行时存活但 archive 不完整的即时 cleanup 仍未实现。第 2/3 块或其它阶段失败也没有被纳入旧 first-PUT 的证明语言。此类状态必须保留原身份、证据与 unknown，不重试科学派发，不用新 key 越过预留。正常成功将只证明该次链路，不能声称旧 ConnectionError 根因或全部错误恢复分支已解决。

## 公开文件范围

公开包含 56 个运行时源码文件、完整安全差异、实际资格结果、独立静审绑定、合成检查源及协议。8 个固定私人账号/registered-target 绑定文件只公开 SHA；真实 operator 请求、controller 原始回执和完整旧业务输入保持私有。源码本体逐字保存，公开元数据投影另有声明。

因此这份公开树不是一个可独立直接安装的完整私有部署包。完整来源闭包与私有证据另行保存；Git 发布由主线程统一进行，本文不替代其提交与逐 blob 读回回执。
