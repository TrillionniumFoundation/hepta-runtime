# HIA FP64 bulk入口

完整源码论证和实测见[独立审查](INDEPENDENT_REVIEW_ZH.md)。唯一固定矩阵完成67次原生调用、628203个输出词逐字一致；38次拒绝全部owned字节未变，所有source和canary未变。

build_v2保留实际Core/object/ELF。build_v1/BUILD_RESULT.json保留首次语法拒绝，0native调用；失败源由本轮私有证据包保留。qualification_v1/actual_outputs.tar.gz无损保存29份实际成功输出，文件名均为单个安全名称，可在独立目录解压后按SAVED_EVIDENCE_REVIEW.json核对。observations.ndjson.gz保存134条dispatch/return记录。

入口每次最多65536词；宿主提供存活、排他的owned目标。预验证拒绝无写入，异常不自动等于事务回滚。这是公共有限资格；完整checkpoint批量桥单独验证，不据此推断模型能力。
