# Mac 原源转移与同源资格准备

NOT_RUN。AI 原源归档已经实际成功，固定 ZIP 为 130591844 B / 46e8e46e18953cab94a87e361b74945bf3fce709f13917425f24517be90c094d。当前包绑定其原 H job、RESULTS 和 COMPLETE 的精确 pins。

根节点将本包放在一个目录，并用实际原件运行仅本地绑定器：

```sh
python3 -I -B build_stage_request.py --package /absolute/package --export-result /absolute/AI_RESULTS.json --export-complete /absolute/AI_COMPLETE.json --export-terminal /absolute/AI_TERMINAL.json --output /absolute/UNEXECUTED_MAC_STAGE_REQUEST.json
```

生成器仅写 create-only 请求，不发 H。终态必须来自原 job 的实际成功/完整/durable 观察。外壳将实际输入绑定与七份固定控制源码一起封存，除 archive_binding 外不允许改 CONFIG_TEMPLATE。

Mac 使用已经观察的 /usr/bin/ssh 和 ai395-lan，单次连接读原 ZIP。远端固定 Python 发送前后核全 SHA；Mac 直接把 stdout 流写入文件，禁止大档/base64 全内存。完整 ZIP、11042 成员、原11041文件和最终11041文件均做独立核验。只在全新 workspace 内施加已审的两处 lint 修订，最终 snapshot 必须等于 a4f56fe07c8cee3cbed2348eb7e5684648b7e330fbd6ce6e05198f98e6ff79d6。

已有 mac_control_common.py 完全复用。qualify_mac.py 只改 source-stage 来源准入；后面的27名测试、fmt、真实crate build、operator build、严格Clippy及资源/回收流程逐字不变。stage只生成其未执行请求，不自动运行Rust。不能从原Linux27PASS推断Mac已合格。

所有旧失败/部分输出保留，旧Mac v2 fetch清理状态仍UNKNOWN，本包不读/杀其PID；v3六MiB不重取。新SSH写INTENT及STARTED，未知只观察同key，不自动重试。回收只针对本次持有的Mac进程组；远端是有CPU/AS/墙钟界的只读进程，不声称整远端组已观察回收。资源上限不是完成时间保证。

固定研究base6ca0a…与当前默认main f9dfe4…分叉；此处是历史完整source lineage加两处明示修改，不是假称重新Git checkout或已合入默认主线。实际live H的session/类型有限patch能力另列，不能替代F64完整模型质量门。
