# F32 多页参数事务：真实原生资格 v3

本目录解决旧 F64 核的 8192-word/1024-edit 入口不能覆盖实际 Pocket W1 全对象和 3070+3072 写入集合的问题。结果是**可复用的宿主 owner + 两种实际 HIA 执行路径**，不是默认线上服务已经接入，也不是模型质量提升。

## 实测结果

固定编译器 commit：`329f2fa161091262ae6f24bff91256a66047e4f5`。主资格 H job：`1a29ce9da3c-d253-8f5b`，request digest `60c4694ddaf7486e266fa1243caa97a189c911168455679bb3a3f75e7fd5f584`，终末 exit 0。完整源归档 `source_v3.zip` 的 SHA256 为 `bd3715c32e14602f91c96fdb5b0d961e9e2261064379ebe6af4a10f495955842`。

| 写入集合与恢复 | 路径 | 正反页数 | 实际 native 函数调用 | 受限子进程累计 wall |
|---|---|---:|---:|---:|
| 合成 W1：撤销旧 3070 字 + 新支持 3072 字；再全部恢复 | v8 scalar | 6 + 6 | 12,284 | 0.884566 s |
| 同一完整父 SHA、同一候选 SHA | v9 buffer | 6 + 6 | 12 | 0.978369 s |
| 实际 Pocket W1：旧 3070 字撤销与原父恢复 | v8 scalar | 3 + 3 | 6,140 | 0.454396 s |
| 同一实际字节与完整 SHA | v9 buffer | 3 + 3 | 6 | 0.468206 s |

两路每页均使用一个受限子进程；scalar 页内调用每个字的已验证函数，buffer 每页只调用一次函数。因此不能把调用数的下降说成相同倍数的时延提升。**本轮 buffer 的累计子进程 wall 没有改善。**进程创建、快照、序列化和完整字节校验仍是显著宿主开销；当前数据也不足以作统计性能比较。

完整主资格包括 34 次固定 worker 请求、77 个 owner 原生子进程、24,619 次 owner 内 native 调用。额外内核准入工作负载为 scalar 16 个用例和 buffer 13 个用例，baseline/candidate 各执行一次，共 58 次 native 调用，同时经过 VM 对照。全流程 wall 20.434026 s，父进程 CPU 2.714352 s，子进程 user/system CPU 14.428482/2.314029 s。零模型 forward，零 BP，零生产模型应用。

## 原子事务如何成立

所有者最大 1,048,576 个 F32 字（4 MiB），完整写入集合最大 8192 个唯一升序坐标，每页最大 1024 字。父对象始终以完整 SHA 和不可变工件引用绑定；页仅是执行分批单位。

1. 持久化完整请求并 CAS 保留整个父对象。
2. 在隔离候选内存中处理各页；当前 active artifact 仍是完整父对象。
3. 所有页成功且完整 candidate SHA 匹配后才产生 quality-pending 候选。此时 active artifact 仍是父对象。
4. 可信质量回调绑定同一父 SHA、候选 SHA 和完整评估。通过后一次 SQLite 事务发布整个候选。
5. 拒绝后，以原 retained code lease 执行整个逆向写入集合，逐字节核对完整父对象；不使用浮点相减作为恢复。
6. 无法确认结果则保留 durable reservation，不允许同 key 重放或换 key 绕过。

v3 实测覆盖：末页 NaN（两种路径均先完成五页）、重复坐标、越界坐标、错误 candidate SHA、bool/int 和 float/int 混淆的完整 head、错误父 SHA、并发唯一 winner、loser 零原生执行、完成请求 replay、外部质量服务不可用时完成决定 replay、部分页面后 unknown 的 cold reopen、slot 回滚后旧 lease 仍可完成实际 Pocket 正反事务，以及 release 后零原生调用拒绝。

`owner_metadata_v2.py` 原样保留先前独审版本，SHA256 `a3e2b78fdcef090039de60c96b6a7e4b0005f871be2adb7b1f7b66139f0f0962`。v3 的跨页 caller-alias 注入与逆向中途故障资格尚未列为完成；后续版本单独记录。

## HIA 与宿主职责

| 部件 | 实际执行位置 | 已验证的边界 |
|---|---|---|
| F32 finite 位检查、old-word CAS、替换返回 | HIA v8 scalar native | 既有 3×u32 → u64 函数；同一页受限批进程，实际逐字调用 |
| 全页快照比较、u32 位检查、先验证后写入 | HIA v9 buffer native | 每页一次 borrowed-buffer 调用；借用内存由受限子进程真实拥有 |
| u32 小端访存 | 同一 HIA buffer 核内 | 固定 v9 只有 byte/u64 访存，展开为四个合法 byte 访问；未添加或伪装 opcode |
| 写入集合规划、分页、candidate 拼接、SHA | Python 宿主 | 明确的全部坐标和整对象边界，不依赖模型猜测 |
| 参数 namespace、SQLite CAS、intent/replay | Python 宿主 | 完整 canonical typed head；原有元数据回归修复保留 |
| 质量证据解释、采用/拒绝、整对象发布 | Python 宿主 | 本资格使用明确标注的机制夹具；不冒充真实模型质量验证 |
| 默认线上 HIA 入口 | 既有部署 | 本轮只读观察到 v8 scalar；未把隔离 v9 编译器宣称为默认线上 ABI |

Buffer 源 SHA256 `566da7a3cd5362001e1e1d0bf5518a28bdade4b35489c97b6d9204a4a2caf49d`，Core SHA256 `29b2560e08b0f5470ef232e02244748e826f03a9eb43a6e301830ee62c70b5e6`，native ELF SHA256 `f301cf5b182efa262f63e8a30513d2118cf68337eef6307b0ffe301c1e7d9e01`。其单页输入/输出上限分别为 24,640 / 4096 B。

## 实际 Pocket 的准确含义

实际父矩阵为 768×768、2,359,296 B，SHA256 `741ead2a4b64e46c5d08511aee1a7b4ba8e476a97d95b25e8f4352bfdb5ad26b`。它是原 Torch 保存的 effective norm anchor，含父 adapter 的四行。用原 base 前四行逐位替换后得到冻结 base SHA256 `0929ef55457361195de8e3575f05164d8107321fcee97bc0b9d4b8319010b545`；本轮只验证撤销并完整恢复父矩阵。

**没有实际新 support 的科学候选。**合成 3072 字的新支持用于机制容量资格。原模型 inference 是 nested factor 的 B(Ax)，当前 v3 绑定明确写出 `inference_equivalence_attested=false`。合并 BA 的原字恢复不证明任意嵌套 F32 前向等价。

后续必须把 `numeric_contract_id`、合同 SHA 和原始 `parent_effective_anchor_sha256` 绑定到 nested-factor 发布门；未知合同不得进入质量采用。真实数值合同仍由 Pocket 研究线封存，v3 不是可直接用于 nested-factor 生产发布的版本。checkpoint 容器 header、完整父文件 CAS、实际模型载入与独立质量证据同样尚未接入本原始张量 owner。

## 完整失败记录与证据

首轮 v1 在参考子进程初始化失败：Session 默认 600s context 超过外层硬 CPU 175s，setrlimit 被内核拒绝。独立受限重现的 stderr SHA 与原记录完全相同：`2aa6ac9eed464da663d45ec9d03506d01d870c3ac8410301e4e76b1a8ba509a2`。修复把 context 收紧为 120s，保留外层 1GiB/175CPU/180wall 限制。该次 owner/native 调用均为零；控制面 CPU 未计量，不写为零成本。

v2 的 scalar 16-case native/VM baseline/candidate 全过，32 次 native 调用；随后 buffer 的 71,187 B 夹具被 65,536-character 内联工件门拒绝。v3 通过现有 artifact-root 路径捕获接口和完整 expected SHA 接入相同字节，没有放宽输入门或减少用例。

完整远端证据归档：`/home/REDACTED_OPERATOR/wsp-hia-integration-20261222-a467/f32-paged-owner-evidence-v1/evidence.private.zip`，1,690,134 B，SHA256 `56f2d86fb8cb637b6a5a7c2c569d55e4a91ce43d521e37091a003dcafe5fb318`。归档含三次冻结源、原 worker 请求/回执、完整 owner 结果和四组原始 measurement。完整 v3 RESULT 是 794,147 B，SHA256 `732c3362d6868eea4d0348be8764c6b50b84480e0e7d60fc2764ab179bae0e48`。

本目录的 RESULT_SUMMARY.json 是该完整结果的字段投影，保留实测负结果、原始全量结果身份及失败尝试。没有宣称全 HIA 自举、默认线上接入、所有 WSP blocker 关闭，或模型质量已经提高。
