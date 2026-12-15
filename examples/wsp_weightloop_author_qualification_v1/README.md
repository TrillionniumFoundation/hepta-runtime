# WeightLoop 作者软件一次资格

唯一执行对象是作者 commit cbd76b57e6ecfc0be0fda3c797146cb06e82f7be 的16核心测试、2 scientific测试及原seed17合成演示。当前源清单/协议封版时未执行。原源逐字保留，作者软件MIT许可随目录保存；本任务观察器单独Apache-2.0。

本地 metadata 已确认 Python3.12.16 / NumPy2.3.5 / SciPy1.17.0，无安装。原8个执行文件、2个包装器已静审。只运行原合成输入，没有Checkpoint下载、LLM、H、Hepta模型、图或NDU评估。

外层使用GNU timeout90s（整个继承进程组），包装器在82s内接收唯一child；child RLIMIT_AS512MiB、CPU60s，亲和性单核、线程环境1。不可改上限后重试。外层timeout导致的部分证据仍须保存。source_manifest中的15文件在执行前后核SHA。

sys.setprofile观察原函数，不包装或替换作者数学函数；按每个test及tests/demo两个phase计数。作者静态fit的返回cost用于Adam80和目标调用复核，numpy.linalg底层Python函数调用另行计数。观察器开销计入耗时，不作速度优胜结论。

完整源SHA与历史STATIC_REFERENCE.source_sha256不一致的歧义已保留；本资格只绑定现在实际字节，不修上游字段。示例使用supplied-rule程序，不是另一个official_functional.py编辑器；18测试/演示通过也不算原四科学预测器复现。

执行失败/skip不装依赖、不改source、不换seed；demo仅在18项无skip通过后执行。ROOT的原授权是执行此一次资格；此包不授权任何Hepta候选或后续模型工作。
