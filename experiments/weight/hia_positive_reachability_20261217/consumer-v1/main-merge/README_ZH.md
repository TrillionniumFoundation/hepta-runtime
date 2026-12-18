# 同步 main 后的 consumer 源码范围

研究分支 c9d5941 与当前读取的 main 85d2d73，共同基点为 4c68a0c。完整逐树比较仅找到三个双方修改的文件；它们均已用本地 git merge-file 实际三方合并。server.rs 与 runtime/config.rs 无冲突，weight_artifact_cohort.rs 的唯一冲突是新恢复函数与 main 的 Linux 测试 hook 限定相邻。解决保留完整恢复函数，并采用 main 的 `#[cfg(all(test, target_os = "linux"))]`。

合并保留 main 新增的 hia_slot_status、HIA 工具可见性和审计容量提示、descriptor_budget::prepare_startup，以及其他 29 个根项的全部原 tree/blob 身份。相对 main，src 内仅十个预期研究文件变化；其他 main 源码没有被旧研究副本覆盖。examples、experiments、workers 三个研究子树在 main 相对共同基点未变，直接保留研究端。

当前环境有本地 git；Git 远端命令遭遇现有 TLS 信任链失败，未关闭证书验证，也未改变网络设置。源文件经已授权 Git connector 读取，九个三方输入逐 Git blob SHA 校验；自动树合并和冲突解决均保留可重建记录。这不是完整本地 clone 或新测试通过回执。

旧 c31 源码的 format-only 准备请求从未发往远端，现明确被新合并源的准备阶段取代。此前 HIA 388 用例、MCP EOF、旧 native owner 和科学 checkpoint 记录保持原始身份，没有重执行，也不继承为当前合并源的 full CI。后续以格式化后的精确 Git 源、真实构建 ELF、限定测试与 stdio 结果重新绑定。
