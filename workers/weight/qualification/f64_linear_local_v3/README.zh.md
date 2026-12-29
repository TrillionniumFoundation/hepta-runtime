# 原生 F64 本地 v3：补全真实 source layout

实际 Core/native 数值资格仍未执行。父节点审阅、Git 发布和逐字回读后，只能按 `ACTUAL_REQUEST.json` 的唯一 local-v3 请求执行一次。原 local-v1、local-v2 与未派发的 ROG q2 均不重放。累计上限保持190 Core +190 native，0 warmup/owned/Actor/fit。

## 保留原失败

local-v2 明确 failed/exit1，完整结果 `evaluation_started=false`、0 Core/native。系统 Python/ld 身份门和资源门已通过。失败在官方 `HIAAgentService.__init__` 读取 catalog 时、`AgentStore` 构造之前：原离线副本仅310包文件+203支持文件，缺少 `pyproject.toml`，因此官方 resolver 正确选择安装包 `hepta/_data`，与实际 source/docs 布局不符。原 CPU 0.991969507秒、wall 1.025460452秒保留。

独立 `LOCAL_V2_AUDIT_ZERO_EFFECT.json` 绑定原终态、源码、四个输出和空 service/evaluation/tool-journal 位置，确认0数据库实例/工具请求/native。原失败没有重写。

前两次本地尝试全部协议、源码、控制、失败和17个新增 cp312 依赖已保存 Library：`Hepta_HIA_F64_Linear_Local_Attempts_20261226.private.zip`，860381字节，SHA256 `a93d2f13b972e32e2086b58513b9a23fd1581987e52873b2cddd27e7bbde1a48`，158成员全hash/CRC通过；精确ID见 `LOCAL_ATTEMPTS_LIBRARY.json`。原634文件基础闭包按其已存Library身份引用。

## 有来源的514文件布局

新增426字节是从 `TrillionniumFoundation/Hepta` 固定提交 `efc25976cddc127aca6ec763aea404a723adc7e1` 回读的原 `pyproject.toml`，Git blob `ca913dcef0c60ef1b3d27447e25f732e4dcd517f`，SHA256 `97b48ef4d10f96bab48f1149d8f4093e4080c4bfb9cb361a9e4951bbbf54eb0e`。没有造空标记，也没有修改 resolver/fallback。

`PREPARE_LAYOUT.py` 已将原513文件逐字复制到新tmpfs私有source目录，加入该文件，总514文件、31027969字节。原两次source/payload/output不变；131个本地依赖复用旧固定路径。`native_environment.py` 新增原layout文件身份及整个source根恰好514个登记文件的检查，普通owner门不变。仅两项原输入变化见 `LAYOUT_FIX.diff`。

静读完整 `source_resource_path → catalog → installation_manifest → AgentStore → _profiles` 链，确认201项实际资源均在203项支持文件中；另外两项为原资格工具。

## 一次host-only预检及只读对账

冻结 `HOST_LAYOUT_PROTOCOL.json` 后只执行一次资源解析和服务构造。它走通201路径、安装清单、真实服务构造；禁止工具dispatch、compile/emit/native runner、子进程和外部网络，0 Core/native/owned/Actor。

原预检结果是 **failed**：脚本错误要求 catalog 总计一次；官方构造实际两次，第二次为 `_profiles → language_registry → mcp_schema_projection → catalog`。保留原源码、协议和失败结果，没有改断言重跑服务。

独立 `AUDIT_HOST_LAYOUT.py` 只读原SQLite，核8个profile+33个discovery共41完整产物及content key；requests/contexts/costs/execution_budgets/leases/slots/versions等执行表全空，完整DB字节摘要前后一致。结合原失败点和两条源码调用链，确认服务完整构造并已关闭。`HOST_LAYOUT_AUDIT.json` 的限定对账通过不改写原预检failed。没有再导入HIA、重建服务或运行算术；原 `getrusage(CHILDREN)` 是进程lifetime读值，未误称新增编译/native子进程的测量增量。

## 唯一后续执行

新协议SHA256 `e414c0049824e6e611ba967b9fa138e5136f301eda7b65ed3a0c1e770f7f0c9c`，key `wsp-20261226-e044-f64-linear-native-local-v3`。

`PREPARE_PAYLOAD.py` 将在已绑定source旁创建新66文件payload，核原local-v2失败及host-only对账身份。原driver、launcher、整数算术、Fraction oracle、95个固定输入和判据均不变。单CPU/nice19、每进程CPU60/65秒/AS1GiB、主270秒/supervisor300秒/native worker20秒的上限不变。完整输出先存 `/tmp` 后保存Library，workspace只小控制镜像。任何UNKNOWN只追原control/PID/request，不换key/host/owner。

只有四个Core/native角色逐项符合独立Fraction状态和完整buffer字节、六个extent确实进入kernel，才可称有限算术接口通过。服务/source布局对账不代替数值资格，更不是完整F64 Actor、模型质量或任意checkpoint的资格。
