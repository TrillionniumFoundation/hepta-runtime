# Retained 413 source-only gate: not run

This is a separate static review for commit `413d0984dd5e3cf40909c264a728d69780668d04`, tree `1647b6964b2112a2f7ff35bd643568267894d7a8`. The original complete test file contains 13 methods and remains byte-exact. No test process, new worktree, native qualifier main, FIFO experiment or external service was started.

The requested audit policy would prohibit every `ctypes.dlopen` from before repository module loading. Two original test paths import modules that import `ctypes`: the real-source loader method loads a derived `qualify_root.py` under a non-main module name, and the physical-tuple method loads `hia_native_prepare.py`. In this Python 3.12 standard library, first importing `ctypes` initializes `pythonapi = PyDLL(None)`, which reaches `CDLL.__init__` and `_dlopen(None, mode)`. The static report includes the exact dependency excerpts and source pins.

Under that stricter policy, this new gate stops at static review. `ctypes` was not preloaded, no stub was substituted, and no guard exception was added. The audit hook was not installed because no guarded test process was started. The proposed 900-second per-command diagnostic bound was not exercised.

The result is **NOT_RUN_STATIC_GUARD_INCOMPATIBILITY**, not a PASS or FAIL result for the original 13-method suite. The standard-library bootstrap dependency does not establish that native qualifier main would run, that the suite requires native qualification, or that the original suite would fail.

The old session 95549 remains unknown; an unknown-process-id response is not its test terminal receipt. The recorded current-2cf appended 13-method result and aggregate remain FAIL, with the separate seven fully passing suites still totaling 269 methods. No result is transferred to 2cf or to a whole 300-second gate.

The already frozen runtime-reader-413 publication tree remains `258c68f5ae3a0b274bae1ba011e4b9660c98df13`. Its prepared metadata, archive, manifest, tree elements, blob inventory and all 85 public file identities were checked unchanged. This separate directory is not added to or substituted into that frozen package.
