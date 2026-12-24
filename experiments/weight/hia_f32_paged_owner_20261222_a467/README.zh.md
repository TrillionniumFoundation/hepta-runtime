# F32 多页参数所有者 v4

**完整多页原生事务已经实测通过；v4 增加 nested-factor 数值合同门和故障边界资格。**本目录包含宿主 owner、真实 v8 scalar 基线和 v9 borrowed-buffer 核。默认线上 v9 路由、完整 checkpoint 容器与实际质量验证器仍未接入。

## 已验证的容量与实际成本

| 原始张量与写入集合 | 路径 | 正反 native 调用 | 正反受限子进程 | 累计子进程 wall |
|---|---|---:|---:|---:|
| 768×768 合成矩阵；旧 3070 字撤销 + 新支持 3072 字，再完整恢复 | scalar | 12,284 | 12 | 0.884566 s |
| 相同完整父 SHA、候选 SHA 和写集 | buffer | 12 | 12 | 0.978369 s |
| 实际 Pocket 原 Torch parent anchor；旧 3070 字撤销与整父恢复 | scalar | 6,140 | 6 | 0.454396 s |
| 相同实际字节与完整 SHA | buffer | 6 | 6 | 0.468206 s |

这是 v3 的固定主资格，保留于 commit `7067153772ab996c9fcc003b92f98baa27c6e3f9`。调用数量下降没有带来本轮 wall 改善，不能宣传成 1024 倍速度提升。scalar 页内批进程仍逐字调用 native 函数；buffer 每页仅调用一次。进程创建、序列化、快照和完整哈希成本仍需计入。

主资格：34 次固定 worker 请求、77 个 owner 原生子进程、24,619 次 owner 内 native 调用；另外 16 个 scalar 与 13 个 buffer 准入用例各做 baseline/candidate native 和 VM 对照。主流程 wall 20.434026 s，CPU 为父 2.714352 s + 子 user 14.428482 s + 子 system 2.314029 s。v4 追加 26 次真实 native 调用/26 个子进程，wall 2.797892 s，CPU 为父 1.026961 s + 子 1.412385 s。所有这些机制资格均为零模型 forward、零 BP、零生产模型应用。

## v4 的新增行为

`paged_owner.py` 的 SHA256 是 `a1b9365e8e17bc9af6145a043555275b0fc7d843986015c567f78dee691a4c88`。

nested_factor 初始化必须明确：

- `parent_effective_anchor_sha256`：必须等于输入父 anchor 的完整 SHA，不能用 constructor base 替代。
- `numeric_contract_id` 和 `numeric_contract_sha256`：一起已知或一起为 null；不允许缺字段或半个身份。
- `inference_representation` 和 `inference_equivalence_attested=false`：原始字节 owner 不把 BA 字节一致当作 B(Ax) 前向等价。

若数值合同未知，机械 stage 和完整回滚仍可以验证，但质量采用返回 `E_WSP_NUMERIC_CONTRACT`。合同已知时，可信质量验证器还必须返回相同合同 ID/SHA、相同 parent anchor，以及严格为 true 的 `numeric_contract_verified` 和 `nested_forward_qualified`。这些字段不能由 Agent 的自述替代；可信验证器有责任实际读取合同、检查冻结的父/候选和执行证据。**本目录没有替 Pocket 编造或封存生产数值合同。**

v4 实测新增：

| 检查 | 结果 |
|---|---|
| scalar / buffer 跨页前修改调用者原字典、lease、最后一个 replacement | 已冻结请求保持不变，完整父字节恢复 |
| 完成 key 改写请求 | `E_WSP_REQUEST_CONFLICT`，零额外 native |
| 逆向两页后注入结果丢失 | 活动父对象不变，pending candidate 与 reservation 保留 |
| 上述 inverse unknown 同 key / 新 key | `E_WSP_UNKNOWN` / `E_WSP_BUSY`，没有重放 |
| 实际 Pocket 的 numeric contract 为 null 时尝试采用 | 拒绝且零额外 native；随后 3 页完整逆向恢复 |
| 将 base SHA 误作原 parent anchor | `E_WSP_NUMERIC_ANCHOR` |
| 合同 ID / SHA / anchor / verified / forward 五种错配 | 全部拒绝，零额外 native |
| 明确标注的合成合同正分支 | 整个合成候选一次发布；没有实际 Pocket 采用 |

## 原子性和所有权

一个 owner 最多 1,048,576 个 F32 字（4 MiB），完整写集最多 8192 个唯一升序坐标，每页最多 1024 字。完整 head 使用 canonical typed JSON 比较，保留 false/0/0.0 区别。原元数据实现 `owner_metadata_v2.py` 逐字保留，SHA256 `a3e2b78fdcef090039de60c96b6a7e4b0005f871be2adb7b1f7b66139f0f0962`。

持久化 intent 与完整父 CAS 先于任何页调用。每页输出进入隔离候选内存；active artifact 在处理各页以及 quality pending 时始终为父对象。所有页通过且整候选 SHA 匹配后才记录候选；可信质量通过后，一次 SQLite 事务发布整个候选。拒绝时用相同 retained code lease 执行逆向字替换，并比较完整父字节。不用浮点相减恢复，不发布成功页面的前缀。

任何不确定执行保留原 reservation。完成请求在外部工件或质量服务不可用时也可以直接 replay 已存回执。完整原生资格同时覆盖末页 NaN、重复/越界坐标、错误候选 SHA、typed head、错误父 SHA、并发唯一 winner/loser 零 native、cold unknown、slot 回滚后旧 code lease 和 release 后拒绝。

## 原生与宿主职责

| 部件 | 实际位置 |
|---|---|
| finite 位检查、old-word CAS、返回 replacement | HIA v8 scalar native |
| 整页快照比较、所有检查后写入、F32 位替换 | HIA v9 borrowed-buffer native，一页一次调用 |
| u32 小端访存 | 同一核内四个既有 checked byte 操作；固定 v9 没有 u32 load/store opcode，未改标 ABI |
| 全写集规划、分页、候选拼接和全 SHA | Python 宿主 |
| 参数 namespace、SQLite CAS、intent、replay、未知结果保留 | Python 宿主 |
| 数值合同解释、实际模型/NDU 质量判断、发布决策 | 必须是可信宿主验证器；本资格只使用标明的机制夹具 |
| 默认服务 | 现有 v8 scalar 入口未替换；本次 v9 是固定编译器的隔离资格 |

固定编译器为 `329f2fa161091262ae6f24bff91256a66047e4f5`。Buffer 源 SHA `566da7a3cd5362001e1e1d0bf5518a28bdade4b35489c97b6d9204a4a2caf49d`，Core SHA `29b2560e08b0f5470ef232e02244748e826f03a9eb43a6e301830ee62c70b5e6`，native ELF SHA `f301cf5b182efa262f63e8a30513d2118cf68337eef6307b0ffe301c1e7d9e01`。单页输入/输出上限为 24,640 / 4096 B。

## 实际 Pocket 和剩余边界

真实父对象是原 Torch effective norm anchor，768×768、2,359,296 B，SHA `741ead2a4b64e46c5d08511aee1a7b4ba8e476a97d95b25e8f4352bfdb5ad26b`。用原 base 四行替换后完整 base SHA 为 `0929ef55457361195de8e3575f05164d8107321fcee97bc0b9d4b8319010b545`。原模型为 GELU、nested B(Ax)，该 anchor 不是任意因子前向的等价证明。

实际新 support 科学候选不存在；3072 字新支持只在合成容量夹具中出现。本原始张量 owner 尚未绑定 checkpoint 容器 header、整父文件原子发布、模型载入、真实数值合同执行器或独立 NDU 质量协议。全 HIA 自举和默认线上 v9 均未完成。v4 的价值是把未知合同、错误 anchor 和不确定回滚变成可验证的拒绝边界。

## 证据与失败历史

- `RESULT_SUMMARY.json`：v3 全量 794,147 B 结果的投影，全量 SHA `732c3362d6868eea4d0348be8764c6b50b84480e0e7d60fc2764ab179bae0e48`。
- `RESULT_EDGES.v4.json`：v4 原始结果，SHA `f914ab259a60aaba4b1fff95c8b21cc1573e18f73325ca5a4237aa9f0d3f66c4`。
- `INVOCATIONS.v4.private.json`：26 次实际 native 子进程原回执，SHA `0c2e6e653744250f525411fb49c733ca286677b4c09b6f869bcb3fc3f7d41ce0`。
- `SOURCE_MANIFEST.v3.json` 与 `SOURCE_MANIFEST.json` 分别冻结 v3/v4；原 v3 文档保留为 `README.v3.zh.md`。
- v4 H job `1a29cf3d929-d253-9044`、digest `710535b3c86d60add318751742bd12e3cbbd70d2ec6285d4ccf89706dbf7aaa0`，终末 exit 0。
- v3 完整证据归档在 ROG `/home/REDACTED_OPERATOR/wsp-hia-integration-20261222-a467/f32-paged-owner-evidence-v1/evidence.private.zip`，1,690,134 B，SHA `56f2d86fb8cb637b6a5a7c2c569d55e4a91ce43d521e37091a003dcafe5fb318`。

v1 的默认 600s context 与外层硬 CPU 175s 冲突；受限重现得到与原失败逐字一致的 stderr SHA。修复是把 context 收紧为 120s，外层 1GiB/175CPU/180wall 不变。v2 的 scalar 全过（32 次 native），随后 71,187 B buffer 夹具被 65,536-character 内联门拒绝；v3 使用现有受限路径捕获和 expected SHA 接入相同字节。所有失败保留，失败控制面 CPU 未计量，不把它写成零成本。
