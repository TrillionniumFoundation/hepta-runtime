# 587 v2 精确传递输入修复

v1 是完整终态 exit 1 的导入闭包失败，原件和旧独审均保留；新版本不重写旧结果。原 owner_metadata_v2.py 依赖 word_patch.py，原固定 b5c471 输入中已经有这 2111 字节文件，v1 的六模块精确集合及 metadata required 列表漏选了它。

v2 只把同一个原文件加入精确七模块 map、当前 metadata 的逐文件 required 列表与执行 boundary 的七元素集合。整个原 owner/FixedPlan/leased backend/source guard/五次参数调用/582数值路径保持原字。新增 review_sources 是来源证据，不加入 sys.path，也不替代原执行文件。全部原 runtime/编译器/profile/SQL/预算及现存租约规则不变。

新增 CGROUP_OBSERVATION.private.json 在原 check_cgroup 成功返回后立即 create-only、fsync，早于 RetainedBaselines、controller 导入和任何 SDK 构造。它保留当时实际 cpu.max、memory.max、nice、路径和 PID，并在成功/失败 JSON 中记录其 descriptor。该观察不声称整个运行期间连续采样。v1 没有保存此文件，不能补造它的实际资源值。

源码与metadata/science输出根、scope_key、stage_key、decision_key、provider idempotency 均为新的 v2 身份；原失败身份从不重入。schema v1 是兼容格式标签，SOURCE_FREEZE.revision=2 与精确 SHA 区分本版。所有实际许可模板保持 false，Root 必须重新执行 metadata 并绑定其真实结果。

本次本地 executor 已离线。修订在纯 V8 中按唯一字面替换与逐字 SHA 校核完成，未声称新 Python AST 已执行。Root 的 create-only source stage 必须在任何目录写入前验证全 payload 字节、严格相对路径和每个 Python 文件 ast.parse；任何失败保留，不放宽守卫。不存在为重跑而增加的科学预算或模型/VM/native 预检。

## 封存前二次身份修复

前一未执行草稿 b392a3a1 / payload 0b487ef0 保留。新增只读证据副本与原模块同名；旧 activate_import_paths 按 frozen 全表的 basename 遍历会误将 review_sources 纳入 sys.path。Root确认未派发该草稿。

最终版仅从原 b5c471 copied_outputs 唯一匹配的七个实际路径建立 original_owner_paths，并逐个核定 expected_path 为原 source_bundle/source/pocket_factor_owner.py 或原 source_bundle/upstream_runtime/<name>。activate_import_paths 只遍历此表；controller 的每个 loaded.__file__ 必须等于表中原路径，兼核冻结字节。review_sources 无法成为执行目录。该修订只收紧模块身份，原 owner、数值、事务、guard及预算不变。新controller仅此身份判断变化，其余字节保持。源码协议revision2、patch_revision2；新AST仍由Root远端stage执行。
