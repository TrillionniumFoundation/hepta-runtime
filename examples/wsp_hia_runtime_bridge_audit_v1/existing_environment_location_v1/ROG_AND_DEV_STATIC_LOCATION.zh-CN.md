# 既有 ROG 数值环境与 `ssh dev` 路由：只读源码定位

## 结论

原 ROG 科学子进程使用 portable CPython 3.12.16，但 NumPy 2.3.5 与 SciPy 1.17.0 安装在独立的 `host_run_v1/deps`。WSP28、WSP30、WSP32 的已封存 runner 都将该目录写入 `PYTHONPATH`，移除 `PYTHONHOME`，用 `python -B` 启动科学入口。它们没有对该子进程使用 `-I`。

因此，裸 portable Python 的 `-I` 探针发生 `ModuleNotFoundError`，与原安装结构相容：`-I` 的隔离模式忽略 `PYTHONPATH`。这项探针不能证明原 `deps` 已丢失，也不能作为重新安装依赖的依据。本次没有探测主机，无法宣称这些历史路径今天仍存在或内容仍然相同。

证据来自 [WSP28 host_runner.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp28_native_affine_margin/host_runner.py)、[WSP30 host_runner.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp30_platform_identity_diagnostic/host_runner.py) 和 [WSP32 host_launcher.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp32_snapshot_margin_validation/host_launcher.py)。最后一份明确给出了下面全部绝对环境路径；[实际 WSP32 回执](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp32_snapshot_margin_validation/evidence/host/HOST_TRANSPORT_RECEIPT.json) 将它们绑定到已运行的 Python 镜像及 WSP30 profile。

## 1. 可直接用于下一份已审入口的既有路径

| 项目 | 已发布源码中的绝对路径 |
|---|---|
| 环境根目录 | `/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1` |
| CPython | `/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12` |
| 数值依赖 | `/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/deps` |
| 原研究源码 | `/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/research` |
| WSP28 代码/原生内核根 | `/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/code` |

Python 可执行文件为 **21,233,840 bytes**，SHA-256 `869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff`。来源是 [原 PYTHON312_RECEIPT](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp28_native_affine_margin/evidence/host_v1/PYTHON312_RECEIPT.json) 与后续 WSP32 实际回执。WSP28 外层 runner 的系统 Python 3.14.4 与数值子进程的 3.12.16 是两个角色，不能混为一个环境。

## 2. 原启动命令及依赖注入

下面是原 WSP30 `host_runner.py` 的命令构造和环境操作，属于历史源码摘录；本审查没有运行它，也不授权重放旧诊断：

```python
env = dict(os.environ)
env.pop('PYTHONHOME', None)
env['PYTHONPATH'] = str(a.deps)
for key in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
    env[key] = '1'
cmd = [
    str(a.python), '-B', str(HERE / 'run_diagnostic.py'),
    '--research-root', str(a.research_root),
    '--output', str(evidence / 'run'),
    '--private-output', str(private),
]
subprocess.run(
    cmd, env=env, stdout=out, stderr=err, timeout=600,
    preexec_fn=lambda: os.sched_setaffinity(0, {cpu}),
)
```

`a.python`、`a.deps`、`a.research_root` 对应上表。`evidence = a.work_root / 'evidence'`，`private = a.work_root / 'private'`；原归档的工作根为 `/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1`。`cpu = min(os.sched_getaffinity(0))`，实际回执是 `[0]`。`HERE` 是该封存 `host_runner.py` 所在目录；本次已读的公开回执没有保留其历史绝对源码目录，故不捏造一个全展开 argv。上述 argv 表达式及环境操作是逐字源码所能证明的精确命令。

[WSP32 HOST_LAUNCH_PLAN](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp32_snapshot_margin_validation/HOST_LAUNCH_PLAN.json) 还明确记录 `pythonpath_for_child` 为上表 deps、三线程环境变量均为 1、删除 PYTHONHOME、科学 affinity `[0]`，以及不重新安装依赖。其 launcher 用相同环境启动 `run_validation.py`，不是靠 system site-packages。

原 WSP28 的历史安装命令使用 `pip install --no-cache-dir --target <root>/deps numpy==2.3.5 scipy==1.17.0`；[dependency_install.log](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp28_native_affine_margin/evidence/host_v1/dependency_install.log) 记录两包安装成功。这里说明历史来源，不建议重跑安装。WSP30 [实际运输回执](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp30_platform_identity_diagnostic/evidence/host_v1/HOST_TRANSPORT_RECEIPT.json) 为 `prior_wsp28_environment_reused=true`、`dependencies_installed=0`、`child_return_code=0`、`observations_complete`。

如果下一入口必须保留 `-I`，仅设置环境变量 PYTHONPATH 不会修复依赖查找；显式受控的 `sys.path` 注入属于新入口源码差异，必须如实封存。它不能悄悄冒充原 launcher。本任务没有修改这两种启动选择中的任何一种。

## 3. 不能只检查版本号

[WSP30 NUMERIC_PROFILE](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp30_platform_identity_diagnostic/evidence/host_v1/run/NUMERIC_PROFILE.json) 的完整 SHA-256 为 `7a099d104199d3b239c875b811f7e4d0e5b3a50b7e6860ea8960639b932ff2d0`。实际版本是 Python 3.12.16 / NumPy 2.3.5 / SciPy 1.17.0；CPU 为 AMD RYZEN AI MAX+ 395、glibc 2.43、单核 affinity。该 profile 保存了数值扩展和已加载库的精确内容身份。

| 原扩展 / 库 | SHA-256 |
|---|---|
| NumPy `_multiarray_umath` | `ba96467ae494babaf7c3458b09cc03c4200c2e10010860d80e452ffb8b01c8cd` |
| SciPy `_fblas` | `0e03bbae64d3a3a947a21db865aff984afa8867fa292273faf56dfc887fa71ac` |
| SciPy `_flapack` | `95502d302bd1c2889c1ce7f0583c86baf06a9128e0c9c07640214dde988bbf85` |
| `libscipy_openblas-6cdc3b4a.so` | `8fb864c29cac4b25f6e2c139491ea96f2724dde42d51394f84e9c4a622e34790` |
| `libscipy_openblas64_-fdde5778.so` | `ee2039cf13a45e1e89f04d0cea9585657d93ffaa425594e1935161013fdf4e12` |

threadpoolctl 在原记录中为 unavailable，不能事后写成其已经验证了运行时线程数。原 wrapper 设置了三项线程变量；这与逐调用 BLAS trace 不是同一个证据。后续当前环境检查仍应服从目标冻结协议，不应凭版本一致替换 profile 或旧 H 身份。WSP30 的完成也没有将 WSP28 的旧 H 不匹配改为通过。

## 4. `ssh dev`：有开发约定，没有本次可验证的部署闭环

[AGENTS.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b7ef93ea309abedc6136d88a45a194562678d5b7/AGENTS.md) 要求 Rust 1.95.0、cargo-nextest 0.9.137，并明确 build/test/clippy 在 `ssh dev` 上运行；[doc/development.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/doc/development.md) 同样描述 checkout auto-sync 和 `ssh dev`。这是仓库的开发工作流合同。

但检查以下实际部署材料后，不能将它提升为当前机器可用性证明：

- [deploy/ssh_config.example](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/deploy/ssh_config.example) 仅有 hepta-rog、hepta-pocket4、hepta-mac 示例，其中地址有占位值，没有 `Host dev`。
- [config/hepta-runtime.example.json](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/config/hepta-runtime.example.json) 的主机是 rog、pocket4、mac、x230；另一个 operator 示例使用 `admin-provisioned-desktop-alias`。这些示例都不是当前 ~/.ssh/config 或已部署 dev 的 receipt。
- [.agents/remote-ssh.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/.agents/remote-ssh.md) 明确别名从调用方实际 SSH config 解析；仓库源码不能单独证明当前 `dev` 映射、身份和 checkout 路径。
- [.github/workflows/ci.yml](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/.github/workflows/ci.yml) 的 Rust 1.95.0 / nextest 0.9.137 部署是 GitHub-hosted Ubuntu 24.04 CI，每个 job 显式安装；它不使用 `ssh dev`。
- [.agents/release.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/.agents/release.md) 明确私有 release artifact 是源码绑定打包，不是 operator 主机安装 receipt；[deploy/README.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/deploy/README.md) 也没有给出 dev Rust 1.95 的部署身份。

所以可复用的是 **dev 资格工作流要求**，尚缺本次实际 dev endpoint、checkout 和已安装 toolchain 的身份绑定。这是所查固定 Git 材料的证据范围，不是声称别名或工具链不存在。本次未探测 dev，也未改用别的 Rust 主机或本地编译。P1 / typed binding 仍然只是未编译源码提案。

## 5. 本次成本与交付范围

只读取已发布源码、配置示例和已有公开回执，并计算文本长度 / SHA。host、SSH、依赖安装、profile 修改、checkpoint、模型、solver、DP、native、Rust 编译及科学重放全部为 0；没有更新 Git ref。`SOURCE_IDENTITIES_AND_FINDINGS.json` 给出 21 个读过文件的精确 Git blob 与 SHA-256，包含可机器使用的旧路径、命令表达式和范围限定。

不存在本任务产生的新科学通过结论或当前主机健康结论。
