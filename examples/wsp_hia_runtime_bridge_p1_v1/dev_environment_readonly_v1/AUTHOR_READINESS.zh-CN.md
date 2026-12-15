# P1 作者自审与现有 dev 环境定位

## 已完成的实际观察

这是作者自审，不是独立审阅。P1 原 9 件文件逐字保留，22 项 Rust 测试仍未执行。

本地 PATH 实际没有 rustc、cargo、cargo-nextest；当前 hepta-runtime 目录没有 Cargo.toml，也不是完整 Git 工作树。P1 实际使用 anyhow、serde derive、serde_json、sha2，不能当作 std-only 单文件编译。未创建任何依赖 stub。

H 当前列出的 configured hosts 为 ai395、desktop、mac、main、pocket4、rog、x230，没有直接名为 dev 的路由。仅一次 Mac OpenSSH 配置求值任务成功：H job mac/1a27816d050-10ced-1c7b7，succeeded / exit 0 / output_complete / output_durable。ssh -G dev 的 hostname 仍是字面 dev，没有 ProxyJump 或 ProxyCommand；原操作目录 /Users/qianqi 没有 Cargo 元数据。输出 774 B，SHA256 daf9564f7b69970d29b3ef2fe552fe25960bfd920a3540db1cb43f2b50297b61。

这次没有发起 dev 网络连接，不证明所有机器不存在 dev，也不证明 DNS 名 dev 不能解析。它只说明这条现有 Mac 配置尚未给出非字面目标映射。没有更改 SSH/网络/认证、安装或下载工具链。

AGENTS SHA256 130934918e05fcd40153e8261bcdd567ac154f822cc1f58ac46544e119697e0a 明确要求 Rust build/test/clippy 使用 ssh dev，工具链 Rust 1.95.0、nextest 0.9.137。实际 dev 的工具链和 crate 路径仍未取得，因此本次 Rust 版本执行、format、compile、test、clippy、native、model、solver、DP、部署均为 0。没有把普通 Mac/ROG 自动改称 dev。

## 源码自审与实际接线边界

完整静读核心和 22 个 sibling tests，未发现新增的源码级合同阻断；没有 compiler 验证。模块 17428 B / e9cc36b8f1313f33640cee433b6375e47b9a1cc99b3352cd64cfadba33fb119f；测试 10027 B / 372c43db0897b1c9f9427320a7429d6ef49ad310e2cfb9d0480973ee013556e7。

原四字段及注册 wire 字节得以保留，不做旧 worker 的 request_id→id 或 timeout 注入。validate_registered 在 admission 绑定之前拒绝不符合 canonical 的注册原文。decide 对原 job 和 UNKNOWN reservation 只返回原 host/job/key 的观察结果；新的 effect 要求当前启用 profile 与已保存原 profile 全部相等。prepare 的返回值仍不是执行许可，必须经过已有 owner 锁、预算及 create-only intent。

纯模块没有 process spawn、FFI、模型或 IO 执行路径；它也没有实现 Runtime 配置、session owner 持久化、engine resolver、安装资格、source/resource/path 验证或 MCP 注册。install_receipt_sha256 只是引用。scientific_pass 与 production_eligible 恒为 false，原 13-call 回滚资格不能替代这些接线门，更不能授权原始权重的自动采用。

原 native13 的独立 675 检查审计已另包完成；P1 原 README/contract 中“ledger pending”是该源码发布时的历史状态，未为此改写原文件。

## 最小真实 crate 适配

使用已批准的隔离 dev 原 crate，保留实际 Cargo.toml/Cargo.lock，仅 stage 5 件原文：核心模块、sibling tests、两份 public JSON fixture，以及 dev_qualification_shim.rs 到 tests/wsp_p1_owner_route_5177.rs。不新增 crate、不改 src/mcp、不注册 engine。

已缓存 e4d9b0c 树的 Cargo.toml 为 blob af0960b6ad360f26589de66e26cdcabe2fb3266f，edition 2021 / Rust 1.95，已有四项所需依赖。Cargo.lock blob 为 23768e4ae7b4ba44d568134e91476b1c82069887。这只是来源身份；未冒充 dev 已安装依赖或当前 checkout 已绑定。

实际执行前须确认现有 dev 路由、该 crate 的批准提交与锁文件、已安装 Rust/nextest 和缓存。缺失即 NOT_READY，不安装或伪造。然后沿原资格计划做一次 rustfmt --check 与一次定向 nextest；单测试线程、0 retries。MINIMAL_DEV_TEST_PLAN.json 给出建议追加 --offline 的命令，须由根最终冻结，避免隐式联网。

定向 integration-test 仍可能编译原 crate 的依赖；具体资源预算应在真实 dev 缓存已知后确定。22 项通过只证明纯请求路由合同，不替代完整两种 feature 配置的 Done gates，也不关闭实际 owner 接线和生产资格。
