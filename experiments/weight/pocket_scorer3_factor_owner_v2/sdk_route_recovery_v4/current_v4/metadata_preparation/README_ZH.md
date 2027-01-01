# Pocket 768 SDK v4：源码物化与真实 metadata 请求

## 版本目的

Root 已批准把 v3 的 profile 热点以最小源改动移到新的隔离 v4。旧 metadata 成功、资格 SIGXCPU 失败、running evaluate SQL 与只读诊断全部保留。新版本不复用旧 service/store/request/lease，也不退役它们。原 45 秒 qualification CPU / 60 秒成功墙时，以及4 compile /4 VM /4 native 上限均不变。

新 frozen source tree354c760ce9ccea4c3a5e843d51c3bf2ee2f6e6ed，14 文件；freeze 6547 B / a777f02994d0a91cb1111225b6e1d42355cac0d64be606baa4d03419e12297a7。独立增量review 10063 B / 97d646713c4142d504ab272228dd533fd800ec4397933e843c95872a67435e53，revision4，source-only metadata PASS、scientific_execution_admitted=false。

可执行差异仅为 revision门与 profile 先按co_name拒绝不相关函数再做原Path比较。两原目标分支、三个phase、worker、supervisor、fd guard、数值合同和资源supplement都保持原字。10完整文件逐字相同的作者差分检查另列 SOURCE_DIFF_VERIFICATION.json，不冒充独审或运行测试。

## 两个独立请求

首先 Root 审读 `SOURCE_STAGE_PROCESS_REQUEST.json` 后，可唯一派发新的 source-staging-v4。它在固定 Python 3.12.3 下核完整环境版本、绑定14原件与3个metadata文书、13条freeze闭包、7个Python源AST（不import/执行它们）。原492编译器输入前后逐SHA，198资源逐项归属原清单。原426B pyproject marker必须已经存在且字节相同；本次无创建/覆盖marker的代码分支。原源码和source freeze不修改。

create-only新根：
`/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-sdk-route-bd719729-v4`。

成功新建17个绑定文件，加intent/receipt共19个任务文件。除了新根，只读原编译器与输入环境。阶段内SDK/import/constructor/compile/VM/native/model/训练全部0。20秒H外层，内部绝对20秒、CPU15/16、AS256MiB，完整fsync/readback在门内。失败保留部分原件，不自动重试。

Root取得真实stage exit0和完整SOURCE_MATERIALIZATION.json后，才可另发 `SERVICE_METADATA_PROCESS_REQUEST.json`：H35秒，原supervisor metadata成功30秒、额外同绝对截止清理4秒，CPU20、cgroup MemoryMax1GiB。它新建自己的metadata_service，检查profile/implementation/linker与完整输入；构造器内部的HIA discovery parse/verify可能发生，不能称全部HIA解析0。该阶段不emit、VM、target native、lease、模型或训练。

## 原身份及私密边界

原v3 qualification请求1a2d0c410c2-5600-2dd仍failed、内部evaluate仍running。其VM/native历史完成数未知，源码允许范围各[0,2]，没有把NULL owner与used0改写成精确0。当前进程不存在也只作为观察时点事实。新的v4资格要等真实v4 metadata成功后另签；本包不能触发资格或10事务。

v3实际metadata全文、SQL/journal、artifact/lease URI留私有原件。本包只有源码、预备请求和身份摘要，不含它们的能力值。config/admission尚是供Root审查的具体文书，只在Root实际派发该精确请求时生效。Git只保存不可变对象，未更新任何分支ref；本分支未调用H或执行上述源。
