# Joint196 受限 MCP：源码准备，尚未执行

四条只读路由接入已资格 host planner / exact-linear checker，以 operator 固定注册表绑定 evidence、完整计划、行来源和原 owner subject；caller 只能选择 key 并断言身份。输出沿用原 PatchRequest / RestoreRequest，本层不发布、恢复或批准新模型。

详见 [接口与信任边界](INTERFACE_AND_TRUST_ZH.md)、[未执行的资格计划](QUALIFICATION_PLAN_ZH.md)、[准备状态](PREPARATION_STATE.json) 和 [存储状态](DELIVERY_STATUS.json)。新增4个Rust文件、3处隔离集成修改，10项测试只有源码；编译、server、native、模型、DP和optimizer均为0。旧成功11项host测试不改写，新路由尚未安装；实际operator registry尚待完整原证据恢复。

原source、overlay及恢复说明已保全。初次上传失败与临时归档丢失如实记录，恢复来源是原workspace字节；原722项基座通过独立已保存组件保留。
