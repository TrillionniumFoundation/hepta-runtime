# Mac 同源原生控制器 v3：源码 stage 与 27 项实际资格请求

状态为 **NOT_RUN**。本包提供可直接派发的 create-only byte stage；成功只生成下一条资格请求，不自动编译。最终源精确为 11,041 文件、250,185,556 字节，snapshot SHA256 为 a4f56fe07c8cee3cbed2348eb7e5684648b7e330fbd6ce6e05198f98e6ff79d6，与 Linux 最后两处 lint 修复源一致。

旧 Mac v2 的 Git fetch 原因与回收仍是 UNKNOWN。新目录 /Users/qianqi/wsp_f64_native_chain_bridge_20261215_5177_mac_v3 不读旧 Git 工作区，不发信号、不恢复旧 fetch。源获取改为一次公开官方 codeload 固定 commit GET，0 Git/其他子进程；验证完整 gzip EOF/CRC、全部 base blob/mode/Git tree、32 件旧 overlay 原件和 11 件最终差异，再整核全部最终源 SHA256。归档边界是 128 MiB 压缩/300 MiB展开、11,014 base文件、249,982,786 base字节、最多30,000 tar成员。任何网络、字节或树身份失败保留部分新目录，不能重新派发同请求。

## 构建与回收

新 Mac 资格的实际固定名单为27项，以 EXPECTED_NEW_TESTS.json 为准：原25项加此前已审、Linux实际通过的2项契约接线测试；不执行旧34或整套历史测试。工具链是实际观察的1.95 aarch64，严格 Clippy 参数不放松。新代码控制器在 Popen 前持久化 INTENT，获得 PID 后立即写 STARTED；清理失败也写完整 RESULT。只操作这次 Popen 及其新进程组，EPERM 记 UNKNOWN。

Darwin 的 AS 保持继承值；CPU/文件大小/CORE/墙钟有硬界，RSS 是采样停止条件，不称 MemoryMax。单Cargo job、offline/locked、新target/tmp、HOME不变；依赖缓存缺项则失败，不暗中安装。2400秒内给主工作2280秒、回收40秒、整核60秒、收据20秒。磁盘和可回收内存是准入观测，不保证整个编译的 quota 或峰值内存。

## 原件与验证范围

common 在本地纯 mock 控制14项通过，覆盖拒绝信号、未知组、逐FD关闭、RSS边界与启动失败完整留证；没有真正启动子进程。最初 mock 的参数个数错误原件保留在 fixture_failure；只修 fixture 后通过，未改生产 helper 来迎合测试。最终4个Python文本解析和所有seal字节检查通过。H/Rust/native/model均0。

Mac 原37件 A→AXIS1 输入已由根节点实际保全在独立 actual root；本包只引用其父代理回执，不重复字节 stage。后续四调用仍须实际 Mach-O operator、27资格与全部原日志、当前 Mac Runtime 配置身份、ROG七输入stage和同owner原生终态的独立绑定。ModelStore、writer fence、生产注册及质量授权未因本包而闭合。
