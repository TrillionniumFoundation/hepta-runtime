# 实际 NOT_READY 的一次 metadata activation 请求

本包只有准备，0 dispatch、0 activation、0 native、0新实验。root 已在 dc1314bbe6e9edb1f2612c991030da7ee4b786b0 发布 ROOT_SEMANTIC_REVIEW，1513 B / 26d635742a0ecb255a060c509765e4ac713e98ba09ad7e0b3adb7f8667373a7b；它明确科学受信边界、typed tokenizer NA、生产 false 和 activation 尚未执行。此真实原文被固定到仅2413 B的 stdin 包；不重新恢复旧归档或传完整私有数据。

## 请求如何物化

H_ACTIVATION_TEMPLATE.json 只有两个待替换量：把 args[2] 的 __EXACT_MAC_ACTIVATE_SOURCE__ 替换为完整 mac_activate.py 原字节 UTF-8 字符串，把最后参数替换为 root 审核/发布本包并授予 metadata activation GO 的完整 commit。固定 gateway SHA、stdin2413 B、key、主机、路径、所有参数不变。不能使用更早 semantic-review commit 冒充尚未给出的执行 GO。

入口为固定 Mac /usr/bin/python3 → /usr/bin/ssh rog-ts → 已 pin 的 ROG Python。它先核 published root review、实际 NOT_READY/REVIEW_REQUIRED/PROPOSAL_RECEIPT、15件冻结 adapter/protocol 和原应用门禁；独占建立 activation_v1，只 create-only 写固定批准 review 与执行意图，然后同 PID exec **原 prepare_profile.py activate**。新源不实现另一个 activation 算法。

ROG 1 CPU、CPU30秒、AS256MiB，main 开始安装独立60秒timer，跨 exec 保留。解释器/stdlib进入 main 前的初始化不在该 timer 内；Mac SSH80秒+最多3秒reap和H100秒另行限制运输。不创建科学子进程，不 import 模型、科学计算程序或原生接口，不重跑资格。原 activate 仍正常 import registry/pipeline 等冻结 metadata 模块；这些导入和 proof 文件读取是本次 metadata 成本。

## 精确允许差异与预测输出

源 PROFILE_NOT_READY：8997 B /96b51510058891bced01a3aaa0fbacb5d9f834dad037ff49084341294305b225。

原 REVIEW_REQUIRED 只允许这三项：claims_reviewed false→true、reviewed_components []→固定九项、typed_na_claims []→["tokenizer"]。建议批准字节为604 B /e3e031d5dd097632e27f8ba17c868b09ee3d7c30bafc2e5929e9db3400a80224，与 root 已发布的语义审阅一致；只有后续GO才会写入ROG OPERATOR_REVIEW_APPROVED.json。

原 profile 只改 status、unresolved、files.review。其余26个证明角色、session、scope/generation、所有路径、training=inference_only、production=false保持。原 activate 在最终 READY 前以 registry.load_profile 重新核全部27个proof、pipeline/源/派生身份。预测完整 READY 为8922 B /3c99069ab896c393a5069621b7cbffdfdd3b1e39889eb1da8ced6446a82cd5d6。EXPECTED_PROFILE_READY_NOT_EXECUTED.json 是本地确定性预测，不是已激活文件或实际收据。

精确原 activate / CLI 与 effect_admission 函数提取在两个 .txt 中，派生自固定原blob4e250c…/40ab1d…；没有修改原函数。SOURCE_CONTRACT.json 给完整 CLI、原 source SHA/父blob与差异合同。metadata activation 不生成 native effect admission。若任一 proof 缺失、哈希不符、已有输出或原任务不确定，停在原独占claim/部分文件，绝不删除覆盖或自动再启。

## 后续 13-call 只作拟议物化

按预测 READY 和真实原 registry，已确定原始 envelope 1236 B /c36ffdcd862a9329854223d79e4cbcae0a7a24a8570566e41a9a71a58ea57137；拟议 admission 436 B /d345b93849f0f42b01c6f47f1a9a392e6fa3e5a3eb4a943dba036ce09bc3c1ab。它们只保存在本源包，**不在 activation 的 stdin、不写入ROG、不由这次 metadata GO 授权**。

必须先取回本次实际 activation 原任务终态/原stdout、整 READY、批准 review、activation intent。实际 READY 整字节必须匹配预测；root核完后才能将实际请求/收据填入已发布 precomplete binding，冻结 envelope/admission并另给唯一11-controller+2-patch GO。原 metadata UNKNOWN /应用 fence 的条件范围不变；READY只是兼容和受信语义准入，不是生产权限、MCP上线或全局最优权重证明。
