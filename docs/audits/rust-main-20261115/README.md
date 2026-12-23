# 2026-11-15 Rust 分支审计历史索引

本目录保留当次验证器仍需读取的两个原始输入：

- [branches-before.json](branches-before.json)：原始分支名称与提交。
- [preserved-hia-refs.json](preserved-hia-refs.json)：当次保留的 HIA 引用及迁移依赖。

这些文件描述当次审计范围。当前分支状态与 HIA 迁移完成度以当前源码及对应提交的实际验证为准。

## 原始报告与执行记录

完整报告、合并处理、发布对照、PR 和分支清理、失败及成功记录固定保存在
[原始完整目录](https://github.com/TrillionniumFoundation/hepta-runtime/tree/f3dbd0f15942fbe8339c1b140447ad57e48377ec/docs/audits/rust-main-20261115)。
更早移出的验证子目录继续保存在
[93d43067 原始历史树](https://github.com/TrillionniumFoundation/hepta-runtime/tree/93d43067bc6e0bac92a686b04cf322c564f66a81/docs/audits/rust-main-20261115/validation)。

本次移出 82 个一次性审计文件，共 2,638,408 个原始字节。
[精确路径清单](../../../archives/repository-history/rust-merge-audit-20261222.json)
逐项记录原提交、原树、Git blob、模式和长度。原记录保持原字节和原结论，Git 历史继续可达。

恢复原目录可运行 `git worktree add --detach ../hepta-runtime-rust-audit f3dbd0f15942fbe8339c1b140447ad57e48377ec`。

## 源码保管验证

运行 `python3 -B scripts/verify_rust_consolidation.py` 检查原分支祖先、清单连续性、完整移出路径与对象身份。缺失历史对象会明确失败，验证器不会隐式下载。

本次清理不改变 Runtime 代码、依赖、当前资格输入或 HIA 原生替换状态。
