# HIA F64 三偏置精确规划原型

本目录补上一个具体缺口：在已经认证的 fit53 四行仿射头上，把三条预先冻结的有限 binary64 闭区间转换成原生正向/逆向编辑包。选词、支持域检查和旧词检查由 HIA 整数程序完成；它不通过浮点加法生成新偏置，因此没有额外舍入或 FMA 路径。

原布局已由三份源逐字身份连接：q 的三条 continuation 分别是 WAIT、READ、REPAIR；物理偏置是48、97、146。Belief 是147..195，STOP 与两项 submit 是预测接口生成的分数，不是额外三行。LAYOUT.json 与 layout_binding.py 明确拒绝错行、错动作、错形状或换源。

## 真实新增与已有能力

- 新增 bias_plan.pseudo：全预验证、有限字位序投影、一次输出三条正向及三条逆向记录。
- 新增源绑定与独立 Fraction 对照：连接真实布局、证明193词保护和196词逆操作，覆盖正负零和无穷/NaN拒绝。
- 复用原 WSP18 finite/load/put Core 和借用缓冲ABI。准备一次新内核 build 及66项合成资格；本次不重建旧patch、不重跑旧fixture。
- 复用 private-ci weight_edit.rs 的 ContinuationQ/Affine 类型意义。既有QR/最小范数求解不再实现一遍。
- 现有 Runtime src/mcp/weight_tensor.rs 明确只接 F32/F16/BF16 safetensors；本目录处理 fit53 JSON 中的 binary64 参数视图，不能伪装成该 Rust 入口已经支持 F64。
- 本目录没有修改主线工具注册；同伴负责的 Rust 存储/注册适配层也不因这份源码而变成全 HIA owner。

## 接口与验收

输入是认证的1568字节head和216字节请求，输出144字节forward/inverse包。每条区间的 action/name/index、源布局digest和旧词都固定。输入为闭的机器词区间；开边界若来自上游数学区间，必须由上游独立证明转为正确相邻词，本内核不会猜测。

rank clamp 只给每个有效区间内最接近父词的代表。它既不证明区间本身安全，也不证明选择最优或NDU改善。真正接受仍绑定完整actual Actor、原始参数及表示、固定law/world、四组目标与尾部风险。新收益测试、模型forward、DP、训练、solver、native调用、生产adoption在本次主机源码检查中全部为0。

当前可执行主机检查：check_host_semantics.py。它明确只检查实际pseudo的整数语义；未有新ELF资格时不能称native通过。build.py 与 qualify_native.py 已给完整后续入口，须根节点绑定现有compiler/support并另发单次GO。UNEXECUTED_COMMANDS.json 不是已派发H任务。

数学证明、ABI精确布局、signed-zero规则与恢复限制见 MATH_AND_ABI.md。宿主仍负责完整原gzip/JSON字节保全、generation/revocation、未知调用协调及所有文件持久化。参数逆操作不等于任意崩溃后都可自动恢复。
