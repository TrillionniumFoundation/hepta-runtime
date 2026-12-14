# Numerical runtime identity: primary-source verification

This note verifies interfaces and their limits only. No model, solver, native verifier, package installation or runtime-setting change was performed.

| Observation | Verified public interface | Limit |
|---|---|---|
| NumPy runtime and SIMD | `numpy.show_runtime()` | Prints stdout, including SIMD baseline/found/not_found; threadpool information depends on the optional installed threadpoolctl package. Raw text includes uname and library paths, so keep it private. |
| NumPy build | `numpy.show_config(mode="dicts")` | Build/compiler/dependency metadata; not a substitute for loaded-library byte identity. |
| Registered CPU dispatch | `numpy.lib.introspect.opt_func_info()` | Dictionary of registered optimized functions/signatures with current/available targets; not a trace of every BLAS invocation. |
| SciPy build | `scipy.show_config(mode="dicts")` | Verified in v1.17.0 source. No formatting dependency is needed for dict mode. |
| Loaded thread libraries | `threadpoolctl.threadpool_info()`, if already installed | Reports library API/version/threading layer/configured thread count and, when supported, architecture. Its filepath can be hashed; public output should keep only basename/size/hash. |
| libc and mapped libraries | `platform.libc_ver()`, supported `os.confstr` names, Linux `/proc/self/maps` | Version lookup is fallible. Mapped-file bytes provide another identity layer; a library name alone is insufficient. |

Primary documentation: [NumPy 2.3 show_runtime](https://numpy.org/doc/2.3/reference/generated/numpy.show_runtime.html), [show_config](https://numpy.org/doc/2.3/reference/generated/numpy.show_config.html), [opt_func_info](https://numpy.org/doc/2.3/reference/generated/numpy.lib.introspect.opt_func_info.html), [SciPy 1.17 show_config](https://docs.scipy.org/doc/scipy-1.17.0/reference/generated/scipy.show_config.html), [threadpoolctl](https://github.com/joblib/threadpoolctl/blob/master/README.md), [Python libc_ver](https://docs.python.org/3.12/library/platform.html#platform.libc_ver), [os.confstr](https://docs.python.org/3.12/library/os.html#os.confstr), [Linux maps](https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html).

Do not call threadpool_limits, change SIMD/BLAS environment variables, replace libraries, or import extra numeric modules just to produce a preferred profile. Missing information stays unavailable. The current WSP30 source follows the observation-only approach; its raw config/dispatch/pool records stay private.

## Why matching package versions is not a bitwise certificate

NumPy documents CPU-feature probing and runtime dispatch, while OpenBLAS documents runtime architecture detection and kernel selection. NumPy dot may use an optimized BLAS library. NumPy also documents that reduction precision can depend on axis and memory traversal. These sources establish that version labels do not fully specify the executed floating-point operation sequence. They do not identify the cause of this particular mismatch.

Sources: [NumPy 2.3 CPU dispatch](https://numpy.org/doc/2.3/reference/simd/build-options.html), [OpenBLAS architecture dispatch](https://www.openmathlib.org/OpenBLAS/docs/distributing/), [NumPy dot](https://numpy.org/doc/2.3/reference/generated/numpy.dot.html), [NumPy sum](https://numpy.org/doc/2.3/reference/generated/numpy.sum.html). OpenBLAS's [runtime-variable documentation](https://www.openmathlib.org/OpenBLAS/docs/runtime_variables/) is explanatory evidence; no such variable was changed in this review.

The GNU C Library manual states that most libm functions do not target universally correctly rounded results. Thus libc/libm byte identity and relevant CPU dispatch can be useful provenance. A mapped libm file does not prove that a particular NumPy operation used it; vector or BLAS implementations may follow other paths. [GNU libm accuracy contract](https://sourceware.org/glibc/manual/latest/html_node/Errors-in-Math-Functions.html).

To measure cross-platform error magnitude, actual provenance-bound reference arrays are required. Two different SHA256 values alone reveal no absolute, relative or ULP distance. The original same-platform actual-versus-checked score residual is a different comparison and cannot fill that gap. WSP30 correctly keeps that distinction and preserves the original WSP28/29 expected hashes.

## Fixed-version source identities read

- [NumPy v2.3.5 numpy/lib/_utils_impl.py](https://github.com/numpy/numpy/blob/v2.3.5/numpy/lib/_utils_impl.py): Git blob `164aa4ee3d8c869cf1cbeffb011dcc3f25a4fc37`; show_runtime source read.
- [NumPy v2.3.5 numpy/lib/introspect.py](https://github.com/numpy/numpy/blob/v2.3.5/numpy/lib/introspect.py): Git blob `f4a0f32a98dac1d10ded3d0f5380588d043409a3`; opt_func_info source read.
- [SciPy v1.17.0 scipy/__config__.py.in](https://github.com/scipy/scipy/blob/v1.17.0/scipy/__config__.py.in): Git blob `ecba396bf151c19ba1f35d7bd6938c9db32233ae`; dict-mode implementation read.
- threadpoolctl README observed at master: Git blob `38db8374ad416496058d2a5e256466f333fd427d`. This records documentation identity, not a required or installed package version.

No third-party implementation source is copied into this evidence package. This note is an authored summary and source map, not a platform reproduction result.
