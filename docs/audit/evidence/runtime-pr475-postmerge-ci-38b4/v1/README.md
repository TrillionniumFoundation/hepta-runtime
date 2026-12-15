# PR475 合并后原 CI 与完整原件

本目录只封存原 run 49610967832、attempt 1、exact job 152779837979 的真实结果。执行源码为 f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9，树为 c52e55d943cded2de5147a31327e250ba5d5fc24。

原任务于 2026-12-15 20:17:00 UTC 成功完成，30 个步骤全部成功。两组原 nextest 摘要分别为 all-features 2852 PASS / 46 skipped，以及 no-default-features 2807 PASS / 34 skipped。prospective job 因原 push 条件跳过，未把它改写为执行成功。

完整官方原日志已逐字保管。三个原 ZIP 共 43 成员已全量读取并核 CRC、SHA256、Git blob 身份，四个关键 JSON 保留了原始字节。三个 ZIP 还通过固定公开 Git blob 的完整 base64 GET 与本地原包逐字对照。数据运输初次因历史 CA 文件无证书而在发 HTTP 前失败；失败记录保留，随后使用标准系统信任链成功读取，未关闭 TLS 验证。

取消/恢复与 stderr 回压的两个原报告绑定同一实际 release image。ZIP/APK 项只证明结构检查及其四个原拒绝案例，不证明密码学签名；取消与回压也各有明确有限场景，不表示完整安装 Worker 或全语言交付资格。

读取脚本只用标准库处理已存在的 API 元数据、日志与 ZIP，没有 import 项目代码、重新运行产品、重派 CI 或部署。旧 premerge 结果保持原来源；本次结果也不转授 Hepta cf0、1913 或其他源码树。

详细依据见 CANONICAL.json、ORIGINAL_READBACK.json、ORIGINAL_JOB.log、ORIGINAL_RUN.json、ORIGINAL_JOBS.json 与三个 artifacts/original-*.zip。
