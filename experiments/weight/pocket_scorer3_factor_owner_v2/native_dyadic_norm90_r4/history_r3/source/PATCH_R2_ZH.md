# r2：最终证据上限的局部收紧

原 v1 源树 2d81e972a1a419edb216fe6133f086854a03c84a 与 freeze ca8cef16c92b1befa4bf248721b98ebf8102cc060c5c2d124c729c142cb3b035 保持不变，未执行。

独审指出：v1 在生成 manifest、terminal 之前统计 128MiB / 8192 文件，它们自身尚未纳入，不能支撑“最终包上限”。

r2 只在 supervisor 写 terminal 后、成功退出前追加最终整树只读 stat：全部 regular files；包含 manifest、terminal；每件≤64MiB，总件≤8192、总字节≤128MiB。遍历仍在同一成功绝对期限，不另起预算、不生成文件。超限则真实 process exit 非零；已保存结果与 terminal 不删不改，必须结合外层真实退出判失败，不能只据 terminal 中先前计划的 completed 字段称成功。

工作负载、source/expected bytes、180 VM+180 native、四次编译、63/19/8 oracle、科学函数、lease、资源时限均不变。配置模板使用 v2 source/run namespace；v1、r2 均未执行。guard 与其他四源原字不改。history/ 保留原 owner、协议、模板、冻结、manifest、静态记录；原完整 Git 树保持可复核。

本轮没有模型 patch，“不采用/丢弃 scratch”不是新增真实模型 rollback 测试。后续582调用、完整原父矩阵来源和原norm_report同image相交仍待独立资格。
