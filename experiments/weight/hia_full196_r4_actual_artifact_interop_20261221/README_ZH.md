# 真实 R3/e6 完整196维 R4 互操作

复用已资格HIA ELF，对原R3 F64头和既存e6 Q147 F32精确lift加原F64 B49各运行一次。两份完整2048字节输出符合旧精确标量；独审核对132冻结pins、41执行与辅助pins及12份完整guarded前后buffer。

见[实际结果与成本](RESULT_ZH.md)和[独立后验](INDEPENDENT_POST_REVIEW.json)。0新候选、训练、Actor、DP或NDU评价；两次原生几何重核各计196项。没有重编译或宿主范数回退。原R独立绑定，B49及四个bias均参与。owner/MCP和回滚连接需另行验证，R3/e6原质量限制没有改变。

185成员私包身份见PRIVATE_RETENTION_SUMMARY.json。公开源不含原模型或完整buffer原字。
