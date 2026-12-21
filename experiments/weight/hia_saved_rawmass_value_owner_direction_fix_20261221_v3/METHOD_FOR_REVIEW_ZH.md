# V3：按势函数方向消费原始 Bellman 残差

本修订修复 V2 实际测试暴露的消费器错误，不修改原 24 图、6 个严格负根界、raw-mass ELF、参数、策略或共同转移 law。原 V2 已实际发生一次正向和一次逆向补丁，完整 R3 恢复已核验；已知亏损消费器未完成，因此 V2 功能资格保持失败。原完整证据已保存到 Library `libfile_fde3_f-f62d40d68778819199335fc5acd02cac_8da960a3c0b48191a74898256d846263`。

## 生产源码的唯一语义修正

原 raw-mass 分子未按上下界方向翻号：continuation 为正质量总和乘以 `T(W)-W`，terminal 为 `reward-W`。所以 lower 要求负分子计数为 0，upper 要求正分子计数为 0；全零分子在两方向均合法。

新私有函数 `check_residual_counts` 同时要求 direction 精确等于原固定图方向、`mathematically_refused_rows=0`、`first_refused_row=u64::MAX`，三个正/负/零计数均是 JSON u64，checked sum 不溢出且等于该图全部 states。它不改变 `DONE`、所有行完成、原调用全字输出、完整文件 SHA、六根依赖、owner/代际及结构失败等既有检查。

原全部 12 份 implementation 输入只修改消费器一份。旧 implementation 为 `9753638303b3a70c6b32fe4ff6b0eca3f22dd20bf3c45ac35f1613cbc08ff678`，新 implementation 为 `9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a`。完整顺序与各源原字 SHA 见 `IMPLEMENTATION_BINDING.json`。因此后继必须使用独立新研究 owner 和新 frozen request；不放松旧 artifact 的实现身份比较，也不把旧 owner 或已完成 UNKNOWN 结果覆盖成新分类。

## 具体功能检查

同一个显式 ignored 五补丁测试开始时，先运行固定 22 项纯 JSON 元数据检查。6 项应接受：正 lower、负 upper、两方向全零、两方向合法符号与零混合。16 项应拒绝：反向及双符号、计数不足/超额/溢出、方向冲突/未知、负整数/字符串/浮点数/null/缺失计数、有拒绝行或非 sentinel 的首拒绝行。这些检查仅调用实际生产的计数谓词，不调用任何 HIA、价值、Actor、模型或 DP；结果以 `00_DIRECTIONAL_COUNT_GATE.json` 保存，并在最后 Rust RESULT 中绑定完整 SHA 和 22/6/16 计数。

之后保留原 10 项 owner 事务功能路径：3 次正向、2 次逆向，正常完成预计 5 个原生 returned、6 个 intent，其中一个是明确标记的合成未知 inverse 前缀。完成重入、UNKNOWN 值证据和不可重放 inverse 的语义不变。原 23+4 项结构失败必须原样呈现。真实严格负值消费应完成并单独标明其拒绝来源；不能因为原结构门已经失败而跳过该分支。

## 构建与后继执行边界

当前仅源码准备，未编译新版本，也未执行这些元数据检查或五次补丁。新构建将复用原 Rust 1.95 工具链与锁定离线依赖，使用新 root 下的完整 723 文件源码副本，仅覆盖明确两份源码：消费器及原测试文件。原 723 源、旧二进制、失败 owner、完整日志和所有输入前后身份保持。构建只允许一次 `cargo test --no-run`；成功后再以实际新二进制完整 SHA 冻结单独的唯一测试请求。

本测试不调用 MCP transport，不声称真实进程崩溃恢复，不改变生产策略指针，也不提升 fcfc 模型质量资格。当前 live HIA 的 F64 支持仍未独立验证；研究 ELF 与本地 typed owner 的通过不能替代 live MCP 集成。
