# HeptaRuntime 公共 ML 工作文件契约：V72 实现与验证

## 结果与作用

本次实现把公共 Colab 作业的工作文件上限与输出 artifact 上限分别约束。新建任务显式选择 `public-ml-600s-work1g-art32m-v1` 后，单个工作文件允许至 1 GiB，单个输出 artifact 仍限 32 MiB，stdout、stderr 的原有 8 MiB 监控及最终成功门槛保留，作业最长 600 秒。旧任务没有新字段，原 intent、Profile 序列化及 fingerprint 保持原字节。

这是对 ICL 作者稀疏补丁复现的运行支持修复。已收集的 V1 在安装 pyarrow 时出现 EFBIG，尚未加载模型或执行模型 forward。冻结的 Qwen2.5-0.5B 权重文件为 988,097,824 字节，小于新工作文件上限 1,073,741,824 字节。新契约未改变任务输出配额，也没有给调用者提供任意数值上限参数。

正式发布已完成：独立 control closure 合并后，stage 和 activate 均实际退出 0；55 个新文件完成读回，121 个旧发布文件保持原哈希。两个入口按 release map、普通 CLI 的顺序更新成功。两次更新分别原子替换，合起来不是原子事务。新的公开模型复现尚未执行。接口测试和安装成功不是模型质量改善或云端复现成功。

## 契约传递

新的 router 选项为 `--colab-resource-profile public-ml-600s-work1g-art32m-v1`。只有显式 `provider=colab` 的公共输入任务接受此选项。私有输入协议与此契约不能组合；未知名称、缺字段、数值或 hash 不一致、wall_seconds 超界均拒绝。

完整路径是：router plan 保存 profile 名与完整规范化契约；allocate 使用原 manager 的 resource-profile 参数；manager create/bind 将同一契约写入任务记录和 profile；adapter 将其绑定到 payload；remote runner 在 claim 与 child 创建前逐项验证；claim、status、artifact manifest 带回同一契约；router 校验 allocate、bind、submit、run、observe、lookup 的回执。身份不匹配仍进入 RECONCILIATION_REQUIRED，不会再次创建运行资源。

规范化契约 SHA256 为 `ae67f2071ef73784efbfd9ffdff3e5a8c36cdbcda4095247412ae3c14525d1cc`。新工作文件限制不是磁盘总配额；stdout/stderr 使用原轮询加最终状态检查，没有独立的瞬时 8 MiB 操作系统文件描述符限额。

## 改动逐项说明

| 文件 | 实际改动 |
| --- | --- |
| colab/resource_profiles.py | 新的封闭 v2 契约、Profile/payload/receipt 转换、router 参数与回执校验。旧两个 v1 contract 保留原 canonical bytes。 |
| colab/hepta_colab.py | 可选 resource_contract；record() 对旧 None 值省略字段；fingerprint、ledger profile 序列化继续调用相同 canonical 函数；新公共契约拒绝 private inputs。 |
| colab/manage_colab.py | bind 使用 profile_values(record) 构建 profile，使用 profile.record() 写出，其他旧路径验证保持。 |
| colab/remote_runner.py | 在创建 claim 前验证封闭公共契约，公共工作文件 RLIMIT_FSIZE 改为明确的 1 GiB，旧任务仍使用原 artifact 上限；回执增加契约绑定。 |
| colab/stage_registered_runner.py | 新增新 adapter 与新 resource 模块的精确源码配对；三个原 adapter 与原 resource 模块的配对完整保留。 |
| router/hepta_compute_base.py | 选择项进入 intent 和 digest；完整 effect/observe/lookup 验证；收集前与保留物验证仍执行 32 MiB 单 artifact 上限。 |
| router/hepta_compute_adoption.py | 相同选择项与契约经正式 adoption plan 传递。 |
| router/bootstrap_fixed.py、runtime-files.json | 新的 v15 固定发布路径及新增 resource 模块 hash。 |
| hepta-compute | 普通入口指向固定 v15；已有 diagnose-inputs 专门路径保留。 |

release_dispatcher.py 完全不变。identity、canonical、sha256、read_only_ledger、Ledger.decoded、OfficialSDKProvider 的 AST 与原 adapter 一致。其余原始模块完整复制，不改 SDK、凭据、账号配置或正在执行的 ledger。

## 实际验证：20 个不同用例

V1 一次运行 20 项，18 项通过，2 项 fixture 错误。V2 只重跑这两项，collect 用例通过，manager 用例仍缺少冻结 Colab 命名空间的延迟 import。V3 只重跑 manager 用例并通过。生产源码在三次检查前后 SHA256 完全一致。三轮原始失败和成功结果全部保留。

| 用例 | 首次完成通过的记录 |
| --- | --- |
| 旧 v1 contract canonical bytes | V1 |
| 旧 Profile record 与 fingerprint | V1 |
| 新 profile 无效名称/字段拒绝 | V1 |
| router 闭合输入契约 | V1 |
| 默认旧 plan digest 不变 | V1 |
| 新 plan digest 与同 key 不同契约冲突 | V1 |
| adoption 正式 plan 保留契约 | V1 |
| manager create/bind/profile/幂等性 | V3 |
| adapter payload 与 private-input 拒绝 | V1 |
| 完整 router effect 链（显式 provider fixture） | V1 |
| mismatch 留在 unknown，重复 execute 不重复 effect | V1 |
| 保留物逐文件与总量门槛 | V1 |
| 超大 artifact 在 fetch/release 前拒绝 | V2 |
| 原 10 项 release 保留及源码精确配对 | V1 |
| remote runner 在 claim 前验证 | V1 |
| 旧 32 MiB 实际稀疏文件边界 | V1 |
| 新 1 GiB 实际稀疏文件边界 | V1 |
| 允许大工作文件但拒绝同尺寸 artifact | V1 |
| 短时超过 8 MiB 的日志仍由最终门槛拒绝 | V1 |
| terminal identity 绑定新资源契约 | V1 |

V1 在 0.7916 秒 wall、0.1438 秒主进程 CPU 内运行；四个实际本地 fixture child 的 user/system CPU 合计 0.056702 秒。V2 主进程 CPU 0.1182 秒、wall 0.1431 秒；V3 主进程 CPU 0.1013 秒、wall 0.1211 秒。V2/V3 没有子进程。所有轮次的网络尝试、云分配、模型/科学调用、已安装文件修改均为零。

V1 的两个错误不是通过降低验证要求来处理。第一个测试 fixture 原目录上级 .local/share 为组可写，触发未修改的 auth 路径守卫；改用新建的私有自有测试目录。第二类错误来自 fixture 的临时 module finder 已退出，致使实际代码的延迟 import 无法解析；在被测调用期间保留正确冻结命名空间。所有实际路径守卫及生产代码保持。

## 发布与旧任务的关系

科学代码的新发布目录是 `/home/qian-qi/.hepta-colab-releases/public-ml-workfiles-v1`；router 新目录是 `/home/qian-qi/.hepta-kaggle-adoption-releases/v15-public-ml-workfiles-v1`。独立 control closure 为 `.hepta-colab-releases/public-ml-complete-stage-control-v1`，与 staging 恢复接口统一冻结，三目录均已正常创建并完成读回。

新的 release map 只能在原 map SHA256 精确匹配后通过正常 operator 版本化发布。原 10 个 job-release descriptor 必须全部逐字保留；dispatcher 继续按旧作业 ledger 的 runner hash 选择原 adapter/runner，不能让新代码接管旧作业执行或改写旧回执。需要恢复的旧私有任务只能由其单独审阅的 control 接口继续检查原身份和阶段。

只读发布预检观察到原 map 为 `f21a77fe04f205897b59ae18de266b5b238c51f8d33f80b89990f7673801dce2`、原 hepta-compute 入口为 `0bef35e8979494b225d2524eb262d3768e8377b33eea10d20bce80c996eedefe`，目标新目录尚不存在。发布过程创建新目录、完整 readback 后才切换 map/入口；旧发布不删除。若需回退默认 current，仍须保留新 release 项，以免已创建的新作业失去路由。

## 原件索引

qualification_v1/RESULT.json：12,538 字节，`197613d9bf3a08efd92dd50b6612e4a004e0e46b7ace9a98952bca97d9e608bd`。

qualification_v2/RESULT.json：887 字节，`6c5c1ef635e46cd059a396747e1fb3486f354c65eac8d93c79efdfe3cf0d9f99`。

qualification_v3/RESULT.json：1,626 字节，`13d56168f142a004f4456efb304622c1ac51ff0599b02997fe38dcdda7b1fd92`。

review/SOURCE_COMPLETE_METADATA.private.json：35,051 字节，`1dac15c6a330fe4ba19b1b8c47d03d3f279cf943fbf63b387c1f8da30b84a331`，绑定 73 个 original/proposed 文件、合计 1,485,358 字节。该索引仅描述冻结的 ML 科学发布与 router；后续 control 恢复增量另有完整来源索引。

## 已完成发布的原件

联合 manifest SHA256：`9633518eae7af18c4b4b22aecbf930c2ad521d88dede61423c6cbc88303157be`。实际 publisher SHA256：`73a18f79a942ff81d2e9f5010e1942c2a6a94112f4446c042467a690d6ec3546`。最终 release map SHA256：`b645a8ae36fd5349c44b6a5e8d890436077849b0b55a5e5d4b928b52c7fe98dd`。最终普通 CLI SHA256：`e3c3ceb43a2f290f4056911120b6e2ace0356c7eac3aea4580d512269fd4c9fd`。

`deployment/STAGE_ORIGINAL_STDOUT.txt` 与 `ACTIVATE_ORIGINAL_STDOUT.txt` 是原输出字节；公开 status 仅省略本地执行 ID 与 launch nonce，其他原字段完整保留。完整私有原始工具输出已单独保存。发布本身的云调用、凭据写入和作业 ledger 写入均为零，没有科学派发。

控制恢复的 16 项有限离线资格全部通过。完整结果、原协议和测试源码位于 `qualification/continuation/`。验证包括原来源绑定、完整 archive/claim、旧 worker 身份及一次首次 wrapper 派发限制；离线 fixture 不能当作实际云端恢复结果。

公开审计选择包含 47 个部署源码文件及普通 CLI；8 个含固定旧账户绑定或真实目标身份的文件只公布摘要。原账户配置、凭据、SQLite、旧私有任务原件和完整 operator release map 不在本包。安装闭包为 55 个源码文件；本公开包是精确审计选择，无法独立重新安装。资格源码重放需要原来授权的私有 frozen baseline/metadata，原件未被替换。

ICL V2 保持作者补丁、模型、数据划分、上限、31 个输出 artifact 和恢复校验协议冻结，仅 task key 改为 V2 并显式选择新资源 profile。此次发布没有启动它；端到端收益必须等待实际模型运行结果。
