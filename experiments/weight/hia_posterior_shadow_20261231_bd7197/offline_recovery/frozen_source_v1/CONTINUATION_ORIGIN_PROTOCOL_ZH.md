# Continuation posterior shadow v1：显式复合来源的离线集成

本版本只改变保存面板的来源链准入。原九个 shadow 文件完整保留在 `original/`，逐 SHA 固定；不修改、覆盖或 monkeypatch 原 `validate_original_chain`，不把失败的旧 owner 改写成 completed。原 shadow 九文件的科学执行次数仍为 0；本版本使用单独 execution identity。

## 科学规则保持原字

原 `original/PROTOCOL_ZH.md`（SHA 4f1a684d8ad9f3f9d025f7642a47bafb8f5dc7852e6843e4c7a0cfc76611e73f）与 `original/RULE_FREEZE.json`（SHA 27bca2c225b7c0882e46bbd4164eff0b57a3149e0d16601e0e29bf477ef80cdf）继续约束全部数值与质量规则。本版本不改候选、12 个任务门、两实际 F32 target、双输出 F64 dot 与相减顺序、Fraction 读出包络、law 定义、Q16 全 packed-word 核验与方向误差界，或 always-restore 和 production=0。

完整执行仍计划 9216 次额外缓存 head 读出、18432 次输出 dot、4 次 field96 native（每表示 stage/restore 各一次）与 14 次 Q16 native。Core 状态推进、生成 seed、拟合或选择候选、梯度训练、LP、编译、VM fallback 均为 0。这些计划不代替实际计数；失败保留实际尝试、完成、资格数和未确认 transition。

## 为什么单列复合来源

原唯一 fresh 执行在 main 240 秒限额结束。可重新读取的原 ZIP 执行记录为 `status=failed`、`main_timed_out=true`、`counts_finalized=false`、wrapper 约 240.1197152 秒；`main_exit_code` 键缺省，不能伪填为 0、1 或显式 null。cold 与 checker 未完成，原 gzip 缺 EOF/footer。原 ZIP SHA 为 1e0289ae3fcc37076d7d4f05619d53d0809fc1af777e9279f7aada00f9b806ba。旧 LOCAL_OWNER_TERMINAL 与旧外层 freeze 未恢复原字，历史摘要的外层退出 1 不充当已重新核验的收据；本合同只绑定实际已恢复的原失败证据与真实新物理 owner。

原 gzip 已独立恢复 1472 个完整 JSONL 行、736 对，最后为 double_switch pairs 0–95。原字 prefix 长 6549448 字节，SHA a8295272853f7eb65e5e97c36f4485f9e4d6a09279ccd8c0321a2da7bcbc2cfd；PREFIX_ADMISSION SHA 69705d22dfa5fbad699617ad430458062572db88c2f6812f7522ba19226fa322。本 shadow 不补 seed 或重建任何状态。仅消费由单独 continuation owner 补齐原固定 double_switch pairs 96–127 的 64 行、执行原 cold/checker 后得到的完整面板。

用于原机械 checker 的完整面板 execution 记录是明确类型的 unique-panel compatibility projection；它不代表原物理进程成功，不代表实际工作没有重复/重试。复合独审和本 loader 同时保留原失败的物理回执、新物理 owner、该逻辑投影、真实累计区间和全部源码身份。已丢失的旧 continuation 草稿不冒认复原，新 continuation-v2 必须使用其新冻结与实际执行证据。

## 强制来源链

加载器先读已完成的 `INDEPENDENT_COMPOSITE_ADMISSION.json`。该独审必须列出唯一的逐角色路径、字节数和 SHA，明确准入来源/身份/核算/数值资格；单一 `accepted=true` 不足。加载器随后亲自读取每项字节、核 SHA 和归档成员，并检查下列关系：

1. 原 failed ZIP 与原 results、execution、原 30 文件 SOURCE_FREEZE 及预声明/实际任务协议一致；原失败状态和未 finalized 的计数保持。
2. prefix 原字身份与独立 prefix admission 一致；完整新面板前 1472 行必须与 prefix 原字相同，新增 64 行只能完成既定顺序。完整 1536 行的语义检查仍使用原 `saved_rows`。
3. 新 source freeze、owner source/outer freeze、唯一启动 intent、真实阶段终态和完整结果/原 cold/原 checker 都有实际字节绑定；不消费 pending、failed 或 fabricated completed 的新执行。
4. 原 checker 所需的逻辑投影必须明确标为 projection。原 results/checker/projection 的任务/source/admission identities 与固定字段对应；不能借投影绕过真实 owner/cold/checker。
5. unique-panel Core 计数与实际累计计数分账。原实际 Core 区间 [239556,239752]；原工作与补齐及 cold 的实际累计应为 [252230,252426]，不能将 unique 252034 冒称累计实际总数。若实际新执行不完整或计量与收据不一致，拒绝输入。
6. 全部原 12 任务门必须完整保留，不以平均 law 或另一个表示覆盖失败。数值有效但任务质量失败仍允许离线 shadow 实测，结果必须 reject 并恢复；数值、身份或来源不合法则在 head/native 前停止。

完整绑定及其字段由本版本冻结源码明确实现；缺任何项均 fail-closed。独审只有在取得实际完整证据后才能写 `numeric_admitted=true` 与 `shadow_execution_admitted=true`，不能预造通过记录。数据准入不等于质量采用。

## 冻结、执行与封存

先冻结本版本源码并完成 root/HIA 的独立源码审阅，再对已独审的真实全部输入生成 SOURCE_INPUT_FREEZE。实际唯一执行使用该冻结 SHA 和 create-only run 目录；任何消耗性执行前必须完成此链。元数据冻结可以读取压缩字节、核 archive/source 身份与完整 prefix 拼接，但不解码 episode JSON、不导入 NumPy、模型或 native。

复用已资格 field96 与 Q16 的原 SHA ELF 库，不重编译。进程为 Linux x86-64 LP64、小端、NumPy 2.3.5、1 CPU、单 BLAS 线程、512 MiB AS；科学 120 秒，100 秒停止新工作、余 20 秒恢复/封存；外部 180 秒、输出 ZIP 32 MiB。没有自动科学重试。常规已确认 stage 后失败仍执行同一 target 的原字 restore；native trap/进程死亡无法保证恢复，必须保留 unknown/failed，不伪报 always-restore 已完成。

只有原 12 门全部通过、所有来源/数值/实际 target/恢复检查通过、H/E 两个组合 law 都有 Q16 明确改善时，才可标 shadow_pass=true。这个标签仅是事后离线组件资格，即使为 true 也恢复 parent，生产采用始终为 0。本版本不宣称已实现生产 owner、原子 CAS、持久 journal、崩溃恢复或完整交易 NDU 收益。
