# real587 冻结前静态问题记录

本记录是作者与有限同行静读的源码修正记录，不是新执行结果或独立执行许可。

1. 实际部署模块名为 pocket_factor_owner.py；冻结六个原 owner 模块，不能用审阅副本文件名代替。
2. 原 norm582 已追加两个 released lease；新当前基线绑定 1,085,440 B 的 d4397955…SQL，不能回用最早的两 lease SQL。
3. 三库全部 baseline 在任一 SDK 构造之前取得；旧逻辑行逐项保留，只允许原合同产生的新行。
4. 单一有限 guard 复用原相对 fd 认证，只增加明确第二 service root 和原 owner SQL 路径。没有对任意相对文件或任务目录放行。
5. 原 capture 必须先恢复私有 receiver 并注册六图像，再构造范数 service；两个 profiler 互斥。
6. HIA 同行指出 Boundary 初始化中断的句柄登记窗口。本稿 worker 先持 __new__ 对象，首部初始化所有句柄/计数；部分初始化失败仍写可用的失败快照、关闭已登记资源。未返回完整 SDK 构造对象的内部状态不凭 finally 推定闭合。
7. 参数 stage/restore/postcommit 入口剩余量分别 90/35/15 秒；范数内部截止为总成功截止前 60 秒。仅收紧进入门，不扩期。
8. 静读固定 329f AgentStore.put：已有 content_key 走 get；同内容文件不同 metadata 时写新的临时文件并 link，若目标已存在只稳定读比较，不覆盖旧 frozen artifact。没有为此放松写保护。
9. 新 metadata 只复制原成功 stage 中保存的 768 个目标 triples，并核 LF 与无 LF 两种 digest，生成新 key/current-head IR；它不计算新字，不解码 adapter，不调用原 FixedPlan/lowerer 或 stage。实际科学阶段仍由原 FixedPlan/lowerer 重验完整字节。

以上修订未改变原 owner、stage/CAS、AlwaysRestore、exact page/merge、原 norm 或已保存候选。SDK/H/native/SQL/数组执行在制作期均为零。后续当前 metadata、完整独立源审、Root 新 admission 尚待完成。
