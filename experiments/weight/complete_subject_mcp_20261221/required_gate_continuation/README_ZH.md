# 完整 Rust 验证与 owner 路由分类接续

## 本次源码改动

仅更新 `src/mcp/runtime/effect_owner_fence_tests.rs`。旧分类测试未纳入后来加入的 saved-H trial、Q147 KKT verify 和 gzip F64 的 patch、validate、restore 五个写接口，也仍假定 cohort 只有两条持有路径。实际实现已经通过原 `owner_guards` 与 `retained_transaction` 持有准入，不能把旧断言失败解释为这些入口没有 owner 保护。

更新将 71 个唯一写工具全部纳入，其中 12 个属于已持有操作的继续或释放，59 个需要新效果准入。四条 cohort 入口以及 saved-H、Q147、三条 gzip 的跨模块实际路径逐一检查；持有对象仍移动到持续运行的任务，并覆盖 `operation.await`。生产代码、原 owner 哈希输入、历史 profile、请求或失败恢复机制均不变。

独立审查先发现初稿 `validate(` 会命中同名安装校验方法，执行前拒绝该草稿；修订为完整参数签名后，15 个被审查函数均唯一命中预期声明。最终测试 SHA256 为 `aabb5181ab932f8e7a2770d94206a61101e617d63f5f0e1ba410af1eef16210a`。审查记录原字保留在本目录。源代码映射断言仍只是回归检查，不替代运行时取消和事务测试。

## 首次真实矩阵

基于生产源 `36bc4b35d24ecd324e8cb9392bed89af12832e8f`，1078 个固定源码文件，Rust 1.95.0、cargo-nextest 0.9.137，离线 locked、单测试进程串行、零 retries。原源、额外338文件归档与隔离 target 均有身份。

| 项目 | 原始结果 |
|---|---|
| all-features/all-targets check | exit 0；180.344 秒 wall，306.710 秒 child CPU |
| all-features/all-targets Clippy，`-D warnings` | exit 101；五项既有 lint 问题 |
| all-features nextest | 2936 项中运行1316；1314通过，1个旧分类断言失败，1个SIGTERM，1620未运行；另47跳过 |
| no-default-features 三门与 release | 首次任务取消前尚未执行 |

远端持久任务 `1a29739839b-d253-284f` 终态为 cancelled，exit -15，非超时。保存的取消请求有准确 job/nonce/时间但没有发起者，本报告不推断取消来源。日志和未完成状态不覆盖为成功。完整私日志归档 SHA256 为 `49bb783bbf22750814f553b4b340fdcdb9f743d146d3d4955be0067d132b57ce`。

Clippy 五项为保存 head 的余数式、两个大型 enum、复杂 tuple 返回类型、一个 test-only 未使用方法。部分文件属于明确保留原源码哈希的历史 owner 身份。本改动不通过修改这些预期哈希或增加宽泛豁免来消除失败。

## 独立续验

`run_required_gates_continuation.py` 固定原1078源与唯一测试覆盖文件，在新的 source 和 target 中执行。target 从首次编译结果复制并允许 CoW 复用；没有原件共享可写 inode。持续执行前后均核对原源和本次源。外部 cgroup 为200% CPU、10 GiB、nice15；无新模型研究、训练、交易、部署或 incumbent 变更。

唯一新执行键为 `wsp4f65-complete-subject-required-gates-test-mapping-continuation-20261221-v1`，任务 `1a297524602-d253-29a1`。本次 driver SHA256 为 `9ab1ea24d7ec44b6757bf8212be9742b208808afd9fab967f9300b80da50172e`。启动及 format check 已通过，完整终态尚在运行；后续实际结果以单独记录追加，当前不声称完整矩阵通过。

完整矩阵按仓库 AGENTS.md 顺序覆盖 format，两种 feature 的 check/Clippy/nextest，以及 all-features release bins/examples。Clippy 已知失败继续如实记录；它不会阻止收集其他必要门的实际结果。该续验是识别并修正测试合同后的新源码资格，不是重放旧科学试验或把工作时长换成空转。
