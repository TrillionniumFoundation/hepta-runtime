# Q32 原生数值核：实际结果

冻结源码协议 368de19ce9f913fde9bb67cab8ddf3ec98525a6e0de0e557487ae3972952df74 已完成一次编译和一次固定资格，随后 root 对保留转录做了一次独立只读复核。

- 直接生成 x86-64 共享库 31,960 bytes，SHA256 4b1e077d0b13da249beca8ca34aef00d180a2ca3c32b8e5a7b0274ed9d8c5920。
- 唯一资格目标为 borrowed-buffer 入口 wspndu_q32_f5。库内的其它 scalar helper 导出不在已资格化公开 ABI 范围内。
- 62 个正常案例全部逐字匹配独立 Fraction 参考；22 个非法输入的错误码和 sentinel、2 个别名拒绝、8 个加载前主机拒绝全部通过。
- 实际日志为 86 个 intent、86 个返回、86 个 wrapper attempted calls，没有补测。完整转录与日志位于固定 ZIP/封装中。
- root 不导入生产者模块、不再次调用 native，核对 11 个归档成员、172 条调用日志、62 个正常转录的全部输出及 1,612 个效用位置。逐位置精确检验同一 stored-input clipped 实数递推的误差界；输出汇总 SHA 9754ec12616b6b8db298d044ed4e9838c062b5b317af068e0b7ffdf77c07fd8a。
- 512 步近单位折扣案例最大误差的 float 诊断约 2.956888899e-8；精确验收使用 Fraction，统一根界为 2^-24。512 步全夹取案例的 projection_count 为 512。

build 记录的墙时约 0.482 秒，资格程序约 0.118 秒，root 复核约 0.066 秒。这些包含控制、参考计算或记录开销，**不是独立 native 推理速度基准，也不是相对训练的速度优势**。

编译器/authoring host 为 Python；计算核是 HIA 直接机器码，外部 linker 仍参与链接。所谓 0 object emission 表示没有独立 kind=object API 调用；shared 构建内部确实生成并链接了 object。不能把这些计数写成不存在 object 或全流程自举。

本结果完成有限 deterministic Q32 clipped-path 算术与指定 ABI 的实测。它不认证 objective/event/law 身份，不做随机期望或 Bellman 优化，不解决一般 NDU/FBSDE，不证明模型质量或交易收益提升。事务控制器的接线与实际候选验收仍有独立证据义务。
