# 执行 ABI 补充：完整 ELF 符号与 64 位返回

本文件补充 source_preparation/ABI_ZH.md。源文档的“两入口”和 u32 指 HIA Core 的两个目标 borrowed-buffer 函数及其 Core 状态；它们不是完整 ELF public-symbol 清单，也不是物理 C 返回宽度。源数学与生成后的 29,628 B HIA 完全未变。

## 完整符号合同

固定 compiler hepta/hia_program_native.py 的 wrapper 自动导出可接受的 scalar entrypoint。实际预计 public exports 必须严格等于下列三个名称；多出或少一个都拒绝：

| public symbol | 物理 ABI | 本次外部调用 |
|---|---|---:|
| hia_saved_b49_sigmoid_chain_v1 | 六个 SysV u64/指针实参；返回完整 u64 | 12：1 valid + 11 refusal |
| hia_b49_sigmoid_probe_v1 | 六个 SysV u64/指针实参；返回完整 u64 | 2：1 valid + 1 refusal |
| b49_reciprocal_one_two_rne | 一个 u64 实参，返回 u64 | 0 |

完整 HIA 程序有六个函数。四个 helper 中 reciprocal 因 scalar 签名被自动公开；另外三个 b49_emit_sigmoid_record、b49_sequential_dot48、b49_validate_hidden_row 有 buffer 参数，不在显式 foreign-buffer 列表，只有内部实现符号。它们在两个目标调用内部按冻结源码使用，不作为新的独立实验调用。

自动 scalar 倒数导出的合法域仅为有限 d∈[1,2] 的 F64 字。它是内部证明域中的 helper，本次不单独测试或开放成通用除法 API。驱动仅 getattr 两个目标名称，不解析或分派 scalar helper。

## 返回值必须完整读取

原始 borrowed-byte wrapper 在成功进入 Core 时将 Core u32 结果零扩展；在边界拒绝时返回 ABI_code<<32。因此物理返回是：

- 高 32 bit：borrowed ABI 状态，0 为已进入 Core，1 extent、2 null、3 address、4 alias。
- 低 32 bit：Core u32 状态，正常语义拒绝为源码 ABI 的 1..6。

驱动固定 ctypes.c_uint64，保存整字、高半与低半，不用 ctypes.c_uint32 截掉 ABI 拒绝。14 个固定用例的外部指针/长度均由实际独立分配产生，处于 borrowed wrapper 的合法范围；12 个负例检验 Core 拒绝，不额外增加伪造指针/ABI故障用例。期望返回仍是完整 u64 的指定小整数，而非任意非零。

## 真正只读输入与有限宿主调用

每个目标调用使用三个独立 anonymous mmap：两个 input/expected_header、一个 output。输入在填入完整 bytes 和 32 B 前后 canary 后，通过 mprotect(PROT_READ) 将整映射设为只读；输出保持可写。14 次调用合计 42 映射、28 次 mprotect。逐调用核真实地址范围互不重叠、全输入原字与 canary。

这些 mprotect 是驱动的宿主内存准备，单独计数，不计作 target/kernel 科学调用。进程异常退出时 unknown 不被转换成正常 Core 错误，也不重试。

## MXCSR 检验与恢复

glibc 固定头文件证明 fenv_t 在当前 x86_64 glibc 为32B，MXCSR位于偏移28。驱动保存完整原始 fenv，但资格结论只检查 MXCSR，不宣称32B fenv逐位等价。

每例一般读取原始、target返回后、恢复后，共3次 fegetenv，并做1次 fesetenv恢复。valid_head12 额外装入 MXCSR 0xffe5（异常屏蔽、RZ、DAZ、FTZ及已有异常标志），再实际读取确认后才调用。此例仍须与精确 RN/gradual oracle 全字相同，target后须保留0xffe5，最终恢复原 MXCSR。

总计固定43次 fegetenv、15次 fesetenv（14次原环境恢复+1次特殊安装），1次特殊环境安装。不在特殊环境下做参考计算、时间差或误差浮点计算。发生 Python 异常时也在 finally 恢复；OS信号杀死进程不被宣称发生了正常恢复。

本补充只明确实际ABI与功能验证责任，不改变14个target预算、数值源、候选或质量准入。
