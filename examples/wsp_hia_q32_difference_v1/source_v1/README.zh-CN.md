# 原生四节点 Q32 差分规划器

交付HIA算法、固定ABI、独立闭式oracle、点/负环检查器、104项新机器码资格runner和有限owner。当前尚未编译/运行新机器码。

核心方法：原生BF+二分输出最小半径点与r−1负环；独立Floyd闭包直接算半径，避免仅拿同一实现互验。适用范围、整数界、tie和F64限制见MATH_AND_ABI.zh-CN.md。

当前会话已实际完成60个JS BigInt语义用例（22可行、38不可行、最坏44查询），随后在恢复的本地CPython3.12.16完成102次受检伪码调用、20格点控制、7损坏证书拒绝，1.2706532659976801秒，全部通过。外层LOCAL_HOST_ACTUAL.json保留完整原件与测试时的源seal。最终交付仅补充文档/协议中的host结果，执行源码和固定fixture逐字不变。AI395 CPython3.14.4下的预检与104机器码调用仍未执行，不能把本地主机测试冒充原生资格。

## root执行顺序

1. 审阅外层MANIFEST与全部固定源码。
2. 执行外层STAGE_H_REQUEST.json，只写新目录/home/qq/wsp_hia_q32_difference_20261215_5177_v1/source_v1。逐字核SOURCE_READY全部SHA，不构造用例或导入编译器。
3. 执行BUILD_H_REQUEST.json，复用AI395已核Python3.14.4及Hepta4eb5d124…，输出只在新目录。
4. 阅读BUILD、BUILD_BINDING、owner、stdout/stderr；必须direct_machine_code、无fallback、后代全回收。
5. 执行prepare_qualification_request.py生成待审QUALIFY_H_REQUEST.json，只绑定实际新image/Core/build/owner，不调用H或kernel。
6. root审核后唯一104资格，读全RESULTS、HOST_CHECKS、逐次INTENT/RESULT、COMPLETE、OWNER_RESULT。失败或未知不自动重跑。

build标签BUILT_NOT_QUALIFIED；资格标签PASS_SYNTHETIC_Q32_ONLY。均不授权模型权重写入、质量通过或生产发布。

支持文件author_support.py和finite_binary64.hepta逐字纳入本包，无需转运模型。编译器沿用/home/qq/wsp_hia_f64_bias_projection_20261215_5177_v1/Hepta，固定commit4eb5d1242f49745f5bceb2134e2db5f189952478，不修改旧源和成功证据。

host_bigint_crosscheck.js是当前functions环境实际执行的函数体，参数名spec对应FIXTURES.json；不是独立Node CLI或native模拟器。
所有源码与控制文件immutable Git blobs提交，不移动refs。实际F64前向、质量、checkpoint绑定和native owner集成仍是后续独立门。
