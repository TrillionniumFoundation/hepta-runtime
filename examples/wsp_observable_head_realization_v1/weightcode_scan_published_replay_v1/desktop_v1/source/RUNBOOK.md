# Desktop 独立 SCAN published-program replay

本包尚未派发。原 AI395 尝试的 OOM/无最终结果保持，不修改其源、任务目录或 key。该任务不是新的 GPT 搜索、Hepta checkpoint 编辑或新留出验证。

## 固定环境和变化

根代理已观察 host=desktop，home=/home/qian-qi，Linux x86_64/glibc2.39。使用已观测入口 /home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python，每阶段解析到 /home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python3.13 并核29294624字节/SHA 2f0d1c19c42c46668594cf96d6daab014349ddf9bce5f8bbcb153041805f5bfb、版本3.13.12。

官方pyproject requires-python>=3.12，官方uv.lock已有NumPy2.5.4的cp313轮子。本包保留完整上游提交297c24db4b63c09a78d3552ac5f90865eaf95c9a、原pyproject/uv.lock/.python-version；显式--python选择上述入口，不装新Python。不更改共享环境。NumPy/BLAS实际字节闭包必须在新独立venv安装完成后由根审阅。

## 顺序与唯一 owner

1. 运行独立材料化请求，将本包18文件按原字节写入新source目录。该步骤无网络、数值导入或科学。
2. BYTE_STAGE_REQUEST一次：240s字节阶段/270s H，1CPU512MiB；由固定官方URL下载并逐SHA验证代码/HF/SCAN/uv/NumPy。缺失或失败保留，不换源、不重复原key。
3. ENV_SETUP_REQUEST一次：原uv0.9.5执行sync --locked --no-dev，240s setup/300s H；无Torch/extras/model调用。原HOME保留，缓存显式在本任务内。
4. ENV_BINDING_REQUEST一次：仅实际NumPy元数据导入和环境文件SHA闭包。所有Python外层保留-I -B -u。原program子进程-I argv不改，因此setup成功后只移除本任务upstream/venv写权限，保留源字节、execute位和symlink语义。
5. 根读回setup/ENVIRONMENT_BINDING/资产回执并确认后，仅把SCIENCE_REQUEST的__EXACT_ENVIRONMENT_BINDING_SHA256__换成实际64hex。没有该绑定不运行。
6. SCIENCE_REQUEST一次：原weightcode --threads 4 reproduce scan。单CPU、4GiB H resident cap、原child8GiB AS；command360s、原program300s、H420s，CPU350/351不变。原批次、程序、数据、child目标SHA和测试门不改。
7. 只读收原owner、stdout/stderr、完整原输出manifest与RESULT_AUDIT。需权威H成功、原程序成功、子进程全部回收、资产/venv/source未变和完整数值门才能称复现成功。非零、超时、UNKNOWN或hash不符均保留，不挑seed/batch或自动加预算。

源目录：/home/qian-qi/wsp_weightcode_scan_replay_desktop_source_20261215_5177_v1
任务目录：/home/qian-qi/wsp_weightcode_scan_published_replay_desktop_20261215_5177_v1

这些时间是上界，不填充运行；原静态20forward/22396rows/49chunks不是实际完成量。没有科学调用发生在本包制作阶段。Desktop其他D1模型的PSI准入阈值不用于声称本SCAN已合格或D1已合格。
