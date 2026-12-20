# 复现、输入保全与资格边界

## 公开文件与私有证据

公开文件包括 8 个实际 Rust 源/测试/example 文件、两个真实执行用的参数化 Python driver、PROOF、README、AGGREGATE 和本说明。`PUBLIC_MANIFEST.json` 对本次发布白名单逐文件记录字节数、SHA-256 和 Git blob SHA。原始模型、私有 H/数据、原结果和主机路径不在 Git 中。

授权用户可由以下已保存私有归档恢复真实证据；这里仅列完整归档身份，不公布私有存储 ID。

| 归档 | 字节数 | SHA-256 |
|---|---:|---|
| HeptaRuntime_Typed_Gzip_F64_Owner_Build_R3_Preparation_20261220.zip | 3,339,809 | `4921ee3693feb69bc7cd3dbe13aec03348a66d37b9939cc993b8ea42bc1a6c60` |
| HeptaRuntime_Typed_Gzip_F64_Owner_Functional_Preparation_20261220_R1.private.zip | 3,747,922 | `290580ecfecd2769b43812c246f66c5db3580f1c25705b237f3fcce493a58d01` |
| HeptaRuntime_Typed_Gzip_F64_Owner_Functional_Result_20261220_R1.private.zip | 123,677 | `75d6f28eeec74374acc97c1f1c177ee7fbf35eae48da32cf72ac8cd207cd3cd0` |
| HeptaRuntime_Typed_Gzip_F64_R3_576_Final_Prelaunch_20261220_R1.private.zip | 7,361,408 | `a6e39b5ea391fd028525c71826d7a7a6c894fa87fd5d8991b0fb166edbd2dd38` |
| HeptaRuntime_Typed_Gzip_F64_R3_576_Actual_Result_20261220_R1.private.zip | 1,839,250 | `2425a4e81fb4f005e5be2e0e5bf978080b70b4a5578871b733c5d316e84b7dd7` |

源码包保留原 716 文件及逐文件 manifest，含原基座 75 个 compile-only fixture 和 R1/R2 失败记录。二进制准备包保留实际资格化 owner、原 ELF/profile、R3 全部编译/测试记录及合成冻结协议。合成结果包包含完整 147 文件证据。prelaunch 包嵌入前三个原 ZIP，并保留最后批准的 driver v2、完整协议、受监管启动合同及 7 个真实输入。实际结果包保留 72 个 payload 文件和 manifest，涵盖完整 owner state、journal、请求/输出、输入与 supervisor。

## 精确源码与工具链

实际编译基座是 `f4f1d289996766ac009c099abdd281e045621a0a` 的隔离 source closure，加本次 8 文件修改。R3 source manifest 为 124,283 B，SHA-256 `36d4934e444bb28d0ec2b65ca273a2c20f8bfaddea4fb433fad32bf9bd286f59`。最终 owner 是 13,641,440 B，`3bec669a74907e8950dd8e8bc138fa897579fe31cf90ac6cf8a93d4cc718ba49`。

实际工具链为 Rust/Cargo 1.95.0，精确程序 SHA 与版本见 AGGREGATE。Cargo.lock 为 90,188 B，`1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631`。没有新增依赖；复用既有 flate2、num-bigint、serde_json。原隔离构建使用 offline/locked、no-default-features、两核 affinity 与 CARGO_BUILD_JOBS=2；构建 profile 及每条原命令保留在私有 BUILD_RESULT 中。

归档包含项目源码与必要 fixture，没有打包整个 Cargo registry、编译器安装或系统动态库。原 offline 构建使用既有依赖缓存；在新主机重新编译仍需精确锁定依赖与对应工具链。实际已资格化二进制另行完整保留，不能把源码 ZIP 称为无需外部依赖的全主机构建镜像。

公开源码在更新的研究分支上发布，以保留其他线程并发成果。此次 15 项测试针对上述完整冻结 closure；**不代表后续分支所有并发修改已经跑过完整 CI**。若复现原资格，应恢复原 closure；若测试新分支集成，应建立新的明确事件，不能将其结果回填成旧资格。

## 恢复与运行次序

首先验证 ZIP 全文件 SHA 与 CRC，再验证内部 manifest，核对 source/target 完整 gzip、196 字头、原 saved-policy 三层回执和执行协议身份。恢复文件仅是只读证据重建，不需要再次调用模型。

原冻结协议中有绝对路径，owner 身份也绑定 state_dir 和实现。它们不能被声称为“解压到任意目录即可原样重跑”。若在新目录进行新的复现，须建立明确输入映射、新 protocol/installation/event 身份并预先冻结，保留旧事件不变。不得编辑旧 journal 或 owner 身份去强行让迁移后的事件冒充原事件。

本次实际执行前先保存完整 prelaunch，再将 11 个 stage 文件逐字回读；只有核实自身位于可控 systemd cgroup 后才启动一次原事件。最终输入又重新核验。最外层工具退出、inner supervisor 和 owner driver 结果均需一致；单独 worker 正结果不足以宣布完成。

`qualify_actual_r3_576_once_v2.py` 与实际执行字节相同，SHA-256 `f3f155ecd78c35803879730443c0d220b499bff6bac6d7bcf86885d99cbf49b5`。实际协议 SHA-256 `c5d5554d502d271e1e3288eed01114ef8633a601e97bfb0446ce92a6f3809824`。v2 修复了终态计数：先记录 attempted/started，完整保留 stdout/stderr/CPU/exit code/native journal，再解析响应；缺失或截断 JSON 不能被当成 0 次 owner 调用。

实际 event 以 120 s、1 GiB、CPU 100% 独立 systemd cgroup 监管，包含 start_new_session 子进程；进程组 fallback 被禁止。任何后续新验证都应单独记录自身预算与实际调用数，不能重用旧唯一 key 重发已完成 native。
