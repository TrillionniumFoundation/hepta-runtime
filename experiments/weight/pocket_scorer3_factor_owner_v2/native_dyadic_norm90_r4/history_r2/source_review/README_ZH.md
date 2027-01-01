# 90 个固定 dyadic norm 用例：r2 独立源审

**结论：源审通过；没有执行本轮 SDK、VM、编译或 native。** 本回执允许 Root 继续准备并单次运行新 metadata，实际资格仍需新 metadata 成功、单独的 Root 准入和真实外层终态。

## 已核对的范围

源树 `12ef0217c88ae8e5c1c244d1cddb07ba7a2c8746`，冻结 SHA `eac09c242d5ec1795d54883aeea7f5d59b08f63ace85d9c9e58040c2ab9b7761`。47 个绑定文件逐 SHA/长度通过。完整审读五个适配器源、协议、原固定 oracle 生成/参考源及 Hepta 329f 的 Session、evaluate、runner、encoding、adopt 与 lease 路径。仅做 Python AST/JSON/哈希静态读取。

| 保存用例 | 数量 | 本次预定验收 |
| --- | ---: | --- |
| 完整整数 expected output | 63 | 返回码、完整输出字节 SHA、只读输入身份 |
| null oracle 且 unchanged+discard | 19 | 原拒绝码，输出哨兵完整不变，结果丢弃 |
| null oracle 且仅 discard | 8 | 原拒绝码、输入不变、输出长度、丢弃；不宣称 scratch 算术正确 |

相同 built 同时作 baseline/candidate 仍会实际执行两遍。成功账是 **180 VM case、180 native 入口、各 4 batch、4 次 `_compile`、2 次新 acquire/2 次 release**。其中 4 次编译包括两个 encoding 重编译。自比较不是独立整数 oracle，同实现重编译也不是机器语义全域证明。

## 唯一发现及修正

v1 的总量检查在写 manifest/terminal 之前，遗漏这两件。v1 原树和冻结保持不变。r2 在两件 fsync 后、实际退出前只读整树，最终成功门含全部文件：每件 64 MiB、总 128 MiB、最多 8192 件；沿用原绝对截止时间，不再写新文件。若此最终检查失败，已保存的 planned-completed 终态不能替代真实非零退出，原文件保留。该差异不改变 oracle、工作负载、科学函数、预算或调用次数。

## 失败与权限边界

异常保留已确认调用下界与尚未确认的上界，不能用零个确认结果推导历史零执行。独立 PGID 的 SDK 孙进程仍需原 journal/SQL/cgroup 观察，不能仅凭 worker 已 reap 宣称全部终止。失败不自动重放、释放未知 lease 或重建成功记录。

本轮只对两个新 task-private 代码 slot 做 adopt/acquire/release，不调用 `invoke_lease`，不改模型权重。scratch 丢弃和不采用不是新增模型 rollback 实验。完整 591104 词图像来源、原 parent、同 image 的原 `norm_report`、未来 578 page+4 merge=582 次真实调用均不在此资格中。固定小例通过不改变旧 whole-A/r5、nested F32 forward、Brier/ACT/NDU 或利润结论。

原 492 源、198 资源与真实 marker 不改，fd guard 原字复用；92 个 runtime key files 加单独 GNU ld 不是完整运行时镜像。实际结果中的能力 URI、journal 与 SQL 必须先私留，公开时另做显式投影。
