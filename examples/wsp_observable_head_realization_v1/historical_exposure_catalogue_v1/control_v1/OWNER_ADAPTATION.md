# 单直接 child owner 的窄适配

源祖先是已发布 PG3 owner（SOURCE_REFERENCES.json 给完整身份）。生命周期相同：原request/source/interpreter逐SHA核验→固定CPU→磁盘准入→create-only owner claim→一个Popen→限时wait→只kill/reap该直接child→核COMPLETE和RESULTS→保留owner收据。没有provider allocation、其他PID信号、重试或后备源。

本轮移除三阶段/Actor/依赖注入，入口改为stdlib历史原件恢复和签名目录；child在exec前设置AS512MiB/CPU45s/FSIZE32MiB，runner总工作210s/alarm225s，owner235+5s，H260s包括小型source stage。source/preparation的AST通过不等于网络、归档或签名实际完成；全部实际计数目前0。
