# Fresh32 originals64：显式正式路由容量扩展

这份代码关闭的是“1.5 GiB 科学原件无法保证通过32件×32 MiB正式collect完整收回”的容量缺口。它不更改科学函数、候选、seed、账户认证或默认route限制。

当前状态是v2源码提案，Python执行/AST/控制fixture/provider/模型/DP/native均为0。本轮没有注册或修改任何实际入口。此前科学resource-v2资格实际18 PASS保留为原科学历史，不用它宣称本包已通过。

## 首先可执行的小资格

按根节点审阅后的固定请求：
1. UNEXECUTED_QUALIFICATION_STAGE_REQUEST.json：一次H源码stdin写入全16件（15active+seal），create-only，校验已确认AI395的Python3.14.4、7477160 B解释器整SHA、/home/qq和CPU0、全源逐字SHA和完整readback。只写新的任务目录；不运行测试，不读凭据或模型。
2. 只有原stage权威成功及完整STAGE_RESULT核对后，执行UNEXECUTED_QUALIFICATION_REQUEST.json一次。一个测试child，55个纯控制check，AS512 MiB/CPU20–21秒、owner30秒wait+2秒kill/reap、H40秒。原source31仅作文本读入，从不导入。
3. 保留所有stdout/stderr、RESULT.json、OWNER_RESULT.json、stage receipt和原请求；任何FAILED/UNKNOWN只观察原key，不新建第二次资格尝试。

固定纯控制目录：/home/qq/wsp_fresh32_large_output_qualification_ai395_20261215_5177_v2，配置host精确为ai395。ROG实际ENOSPC，本次仅把未执行的控制资格移到根节点已观测的AI395；没有新增环境探针。
源码包和H请求均已具体化，无需认证恢复即可由root执行资格；本agent未派发。

## 最小变更

| 文件 | 变化 | 保持 |
|---|---|---|
| hepta_compute_base.py | 8处窄hunk；仅选定profile可64件/2 GiB；全原件和原科学MANIFEST完成链验证插在release前 | 原source/envelope、request/account锁、所有provider效果guard |
| hepta_colab.py | 4处窄hunk；仅新profile允许64件；不在status刷新抢先下载全部正文 | 原job/profile/terminal manifest/SHA/cache/每件fetch |
| remote_runner.py | 仅第一行身份注释，使正常注册所要求的runner SHA唯一 | 第一行后的全部运行代码、32 MiB FSIZE、原600秒门 |
| bootstrap_fixed.py | 仅新固定release路径及加入3个完整SHA文件 | 原隔离Python、权限、owner、全闭包校验 |
| fresh32_output_contract.py | 固定唯一request/account/release/资源/64名称 | 默认32件/1 GiB，不能把本profile泛化 |
| fresh32_raw_custody.py | 无压缩原字节USTAR流，61卷，完整成员与卷SHA | 无解码模型/图，不生成大拼接文件 |
| fresh32_collect_gate.py | 原inputs/owner/child/COMPLETE/RESULTS/原件全身份验证 | 无release或provider调用；失败custody不等于科学通过 |
| fresh32_eval_custody.py | EVAL结束的完整原件封装，调用原materializer/owner至多一次 | 原31科学源和绝对旧phase链，不生成seed |

PATCH_SPEC.json包含15个精确文字替换（8+4+1+2），以及正向/逆向机械文本相等检查。这些检查是源字节比较，不是执行测试。

## 输出和生命周期

64固定artifact：61×31 MiB原卷，加完整manifest、custody receipt、原输入attestation。CAPACITY_PROOF.zh-CN.md给出1880 MiB原件、USTAR最坏开销、控制/失败/日志/原输入各自上界与4096成员门。逻辑TAR严格≤1,975,524,351 B；61卷容量1,982,857,216 B。无需假设gzip压缩率。

原件包含失败和partial；原科学owner必须明确无child或实际child已reaped。新gate核完全部64件、所有原始字节、原输入staging attestation和完整owner链之后，原Router才能走已有release。若硬崩溃或缺失使完整custody未证，只能保留未确认状态和现存partial，不能改写为完成、重seed或再跑科学。

ROG collect依旧逐文件正式fetch；不把2 GiB正文塞进JSON/日志/内存。每次最多一件31 MiB HTTP/base64对象。原wire上限和FSIZE均保持。实际1 GiB进程上限仍需部署请求执行；不把源码有界对象分析说成精确RSS证明。

## 正式安装边界

ISOLATED_INSTALL_PLAN.json列出了新的34regular files、21件compute闭包和10件job闭包。原SDK、dispatcher、old release、current/control/default/历史ledger/auth不改。需使用已有create-only安装器的同一正常流程，读到新鲜schema2 map/version后只追加一个注册项并条件写入。不能拿历史map版本覆盖当前map；也不能先用未注册的手工SDK调用替代正式route。

本包是供root审、资格、安装的具体源码与清单，并未执行安装。实际安装器最终manifest、fresh map原字节和条件write请求应在资格结果通过后绑定。既有AUTH_KEYRING_LOCKED是独立外部准入阻塞；本包没有解锁、旧session旁路或账户轮换。

## 科学调用前仍需实际绑定

FREEZE实际尚未执行。最终EVAL payload只能在旧qualification/FREEZE/ENTROPY原件已固定后形成。取seed前必须确认完整输入8 MiB、提取8 MiB、旧原件8 MiB、完整输出容量与正式部署均可行；final payload必须将所有setup日志导入同两条共享流，保留小download receipts，原source31始终逐字相同。后续EVAL在当前租约真实核其原numerical contract和资源，不继承上一租约的“已观测”假象。

资格source中的SCIENTIFIC_SOURCE_CORPUS.json只是既有公开31文本的逐字副本；不要把它导入或当成一次新科学资格。完整质量结论只属于未来原科学owner及其保留原件。

## v2 修订与历史

v1 manifest 0cb213447f8944c355c1cd900025155cde619080 完整保留，0执行/0安装。v2增加原科学COMPLETE.manifest、MANIFEST.files及成功态精确科学成员集合校验；失败态只要存在可解析声明，也必须核其全部关系，不能用重新自一致的外层分卷掩盖缺件。不可解析的失败partial JSON逐字保留，不把它解释为完成声明。Volumes.close现在逐流记录flush/close错误并继续尝试所有后续FD关闭。

55项是原未执行44项加11项新边界，绝不宣称此前44已通过。两项自一致漏/错科学原件和失败态漏声明件同时执行真实Router.collect的release-pending路径（仅Store/账户观测为显式mock），断言零provider/reconcile调用；它不证明真实账户认证或原租约。

最终EVAL payload必须在导入任何控制/科学模块前设置sys.dont_write_bytecode=True，避免原source31精确目录被__pycache改变；资格owner与stage本来使用-I -B。最终payload源仍需另行绑定，这不是对尚未创建的payload已通过的声明。

源码复核同时识别了失败日志边界：8 MiB是SDK轮询终止阈值，不是FSIZE硬上限。新profile的原正式collect日志分页由1024扩为2048×16 KiB，覆盖每流32 MiB；旧default仍1024页，不改变8 MiB轮询阈值或32 MiB FSIZE。全部容量证明按两流各32 MiB保守记账，仍低于2 GiB。

## AI395 纯控制环境修订

资格解释器为/usr/bin/python3.14，实际预绑定版本3.14.4、7477160 B、SHA52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41，stage和owner均现场逐字校验并记录。只有qualify_owner.py、stage_qualification.py和它们的请求/派生封存件改变；14件其它active源逐字不变。正式qiqian Colab路径、未来科学Python3.13.18/NumPy2.3.5 contract和31科学源保持原样。AI395 55项通过也只证明此控制实现的固定fixture，不等于Colab源码部署或EVALUATE执行。完整窄diff与原未执行ROG-v2身份保留于AI395_PROFILE_AMENDMENT.json。
