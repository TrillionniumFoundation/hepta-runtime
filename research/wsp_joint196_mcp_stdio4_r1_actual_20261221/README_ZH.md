# Joint196 四个规划路由：实际 stdio R1 保留失败

**726源隔离main build成功；stdio完整12-call资格失败。** 实际2个server均正常退出，发送并收到11个工具响应。禁用配置下四路由均隐藏并拒绝；启用配置下catalog、prepare、check_linear、prepare_inverse四路由均实际成功。随后陈旧registry和未知plan拒绝通过。

第11调用携带不允许的approved_evidence字段，实际返回result.isError=true并准确说明未知字段；原driver要求顶层JSON-RPC -32602，在该断言停止。第12个预定陈旧plan用例没有执行。保留原RESULT false、完整原响应和所有成本；不能凭拒绝已发生把整个资格改称通过。

## 原因已定位到资格合同

实际锁定rmcp3.9.0。原typed PrepareParams仅允许registry摘要及plan_key，并使用deny_unknown_fields。Parameters提取失败先于handler；SDK router将带反序列化前缀的INVALID_PARAMS转换成CallToolResult::error。已读源码SHA：router/tool.rs aeeaaf8a6032c457833fca1d25367201349354f0a7e28a460db3fed077f4a8a6；handler/server/tool.rs 8249f076e95dec0c29e3a4ed244afdd246839259beb39284c45ca4136c2a7457。

[正式MCP2025-11-25 Tools/Error Handling](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#error-handling)将工具输入验证失败归为isError结果，将整体CallToolRequest格式错误或未知工具归为协议错误。该次arguments对象内部的未知字段属于前者。后续R2只准备精确核此unknown-field全文、单text和isError真；不能宽泛接受任意错误。R2不属于本目录实际结果。

## 字节、资源和范围

原59个静态文件、26个owner文件、2个隔离artifact及路径集合均按driver终态门保持不变，无新owner journal。outer在inner失败时未执行额外85pin终态循环，明确保留此缺口。初次SSH观测失败只回收原job，未重发。独立systemd用户unit有120秒、1GiB、CPU100%、CPU0和KillMode=control-group；它不是h的嵌套子cgroup。

本事件0新native、模型/Actor、DP、optimizer或owner mutation；此前13452状态资格只绑定原结果。3条人工比较行只验证传输/host exact checker，不替代科学全部约束；prepare/inverse仅返回原owner请求，未执行patch/restore。生产服务未替换。手工语义目录、host规划和checker不等于HIA原生求解或新模型质量。

stdio R1总CPU5.706245244秒，worker墙钟9.494430098秒，独立outer12.094928826秒。此前MCP21三事件770.427147051秒与main build277.457596233秒继续保留，仅这条工程链累计1053.590988528秒。完整原50终态文件、raw wire、stderr/stdout和来源已私有保存并逐SHA/CRC核验；98MB原二进制与726源另在完整build包，不公开模型或私有标签。
