# Frozen SDK route v1：文字及计量澄清

本补充绑定 SOURCE_FREEZE.json 的 SHA256 62bc4b06deb99c17f67647af1e9910e0c440fc05d48817a54abd04a3dd23ca61。原10件冻结输入不改；本补充不授予执行，不补造物化或科学成功。

## 五个非 A 因子

原 PROTOCOL_ZH.md 中“B 和其余五个因子”应读为“除 A 外的五个因子（包括 B）”。总共六个因子；唯一允许编辑的是 model.scorer.3.A，其余五个因子中包含同层 B。实际代码逐字检查五个非 A 因子，文字勘误不改变写集、数值合同或预算。

## 元数据阶段的真实工作

固定 329f HIAAgentService 构造器在 _profiles → _examples 中，会对 SDK 自带 discovery 示例执行 verify_program，以及 render_assembly / assemble_program 的往返工作。metadata 阶段允许这项原构造器行为。因此它的零调用声明仅指目标程序 emit/encoding、VM reference、target native 和 lease 获取均为零，不能扩写为所有 HIA parse/verify 都是零。

这两项也已纳入独立正式源审：Runtime blob ef5a4f37a3bffbe4931abce92f27ae057389ba86，12391 字节，SHA256 b592b6e5ec4676d64dd2d4d9688fe235821fb137c9e0bffc37d6e7294db6d8be。该源审允许主线程先开展唯一 metadata 阶段；后续资格及事务阶段仍须各自实际前置结果、审查和主线程准入。
