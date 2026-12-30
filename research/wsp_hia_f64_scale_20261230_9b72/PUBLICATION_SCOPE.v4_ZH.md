# 本次公开范围

本增量发布实际完成的稀疏替换资格和真实 checkpoint 批量生成桥，保留原源码与原结果字节。原始协议中的本地和授权远端路径用于来源追踪，不授予访问权。

`native_patch/qualification_v1/actual_outputs.tar.gz` 无损保存14份公共合成输入的真实输出；解压到单独目录后可按原结果逐文件核对。`observations.ndjson.gz` 解压为原156条事件。

`bulk_bridge/PROGRESS.original.ndjson.gz` 解压为原120条事件。12份真实候选参数仍在授权远端原目录，未拷入Git。公开桥代码按协议绑定既有bulk ELF、C/scalar结果及私有CURRENT；复现实际模型桥还需要原有访问权限。公共bulk ELF及资格已在同一研究目录的`bulk/`发布。

没有公开远端调度凭据、私有checkpoint、音频、隐藏状态或模型参数。独立完整file_info回执保留在任务私有证据中，公开审查明确区分远端完整摘要核验和未做的本地参数下载/重算。

源码、机器资格、实际模型质量分别判定。稀疏入口新增的是任意有限FP64参数替换能力；60-call桥仍生成先前已经评价过的缩放候选，没有产生新的模型质量结论。
