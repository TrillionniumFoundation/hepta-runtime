# 明确复合来源的 posterior shadow

本单元把真实已失败的原 fresh 执行、1472 行原字前缀、固定 64 行补齐以及真实 cold/checker 终态连成新的、可审核的来源链。它复用原数值规则与已资格 HIA ELF 库，进行一次离线 stage→实际 target 读出→NDU→restore 集成。源码及输入冻结不是执行成功证据；真实执行结果单独封存。

## 文件边界

- `original/`：原九文件逐字保留。原 `validate_original_chain` 未调用、覆盖或 monkeypatch；新版本不通过伪造旧 completed 记录绕过它。
- `composite_common.py`：原失败 ZIP、30 文件源码冻结、原 gzip EOF=false、prefix 原字身份，以及完整面板和原数值/12 门的检查。
- `composite_physical.py`：新 continuation-v2 source/outer 代码、实际 owner、三阶段 intent/returncode/deadline/同组 leaf、真实外部工具终态、逻辑投影与累计区间。
- `continuation_shadow_contract.py`：先读两类独审，再读与哈希全部必需资产；固定全部角色，不接受缺项或重名绑定。
- `run_continuation_shadow.py`：与原 runner 的来源/schema/证据归档差异见 `RUNNER_DIFF.patch`。数值循环、实际 target 消费、原生 ABI、计数与恢复流程保持。
- `freeze_continuation_shadow.py`：分别输出 source-only 与 source/input 冻结。只读元数据和压缩字节，不解码 episode JSON，不导入 NumPy/native/model，不拟合候选。

## 两类独立审阅

源码独审 `hepta.posterior-continuation-shadow.source-review.v1` 必须绑定 source-only freeze、全部源码 SHA，并确认 `scientific_rules_unchanged=true`。复合数据独审 `hepta.fresh-validation-composite-admission.bd7197.v1` 必须为原始科学来源全部角色提供唯一的 `role/path/bytes/sha256` 列表，并明确身份、来源、核算及数值准入。它可以在任务质量不通过时允许离线测量，但须保留 `quality_status=rejected` 与全部失败门。两个审阅与全部原字资产都再次由 loader 核验；没有只有一个 accepted 布尔的捷径。

原 240 秒 main 超时的执行记录保持 failed、counts_finalized=false；main_exit_code 键缺省。未恢复的旧 LOCAL_OWNER_TERMINAL/outer freeze 只记为历史证据缺口。新物理 owner 必须独立获得三阶段真实成功与外部工具退出 0；仅 OWNER_TERMINAL 的自报 returncode=0 不够。

唯一面板的 252034 次 Core 是逻辑计数。实际工作包含原失败尾部及补齐/cold，累计 Core 为区间 [252230,252426]。区间、原 prefix admission、实际新增 12674 Core 与各阶段真实墙时相互校验；不把失败前缀或重复尾部工作擦掉。

## 固定科学范围与执行

H/E 两个固定候选不变，每表示一个 384B F32 target。parent/staged/restored 均从同一实际地址逐行读出，采用两个 F64 dot 后相减；资格包络及恢复分数字节核验照旧。完整计划 9216 个缓存 head、18432 个 dot、4 次 field96 和14 次 Q16；全部计数来自实际运行。新状态、LP、BP、新候选、原生编译与 VM fallback 均为 0。

所有12原门、全部数值/身份/target/恢复检查，以及两个组合 law 的 Q16 明确改善全部通过才有 shadow_pass。任务失败或不确定都拒绝；即使 shadow_pass 也恢复 parent，production_adoptions=0。组合 law 是六族同 pair-index 平均构造的事后有限 law，不能称场景 mixture、实际交易 NDU、内部电路发现或生产端到端收益。

先完成 source-only freeze 与源码独审，再用已完成的复合数据独审补齐 `INPUTS_TEMPLATE.json`，生成 source/input freeze。独立进程仅一次执行，使用 1 CPU、NumPy2.3.5、AS512MiB、科学120s/100s停止新工作/20s恢复封存、外层180s和ZIP32MiB。没有自动重试；真实失败保留实际计数与未确认 transition。串行独占 host owner 不具有原子 CAS、崩溃安全或持久生产 journal 保证。
