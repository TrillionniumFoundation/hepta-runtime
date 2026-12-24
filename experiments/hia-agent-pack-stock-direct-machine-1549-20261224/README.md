# Agent pack: actual stock HIA direct machine-code scalar examples

Exact original five example sources from immutable Runtime #667, Hepta #1549 `50fa70272c8f5528172b644b21d3d5630890e451` / tree `7525e5bbc2edd81efe5c127950244954aa06df04`. Prior actual stock parser/VM report is verified by its exact published raw hash. This separate finite experiment generates actual stock HIA x86-64 direct machine code from each verified Core and performs positive scalar ABI calls in disposable bounded private child processes. It does not install a service, call a tool/business owner, exercise a native trap, or prove a whole backend/language.

* Five original stock x86-64 relocatable objects, no linker/assembler/LLVM/Rust/C codegen or fallback used for object emission. Independent ELF64 parser verifies exact nonwritable executable `.text` bytes equal actual HIA emitted bytes. Actual stock source-map object equals the direct verified Core object.
* Shared linkage uses existing stock GNU `ld` only (external linker, not source/compiler optimization). Exact stock object/linked artifact identities and implementation/host assumptions are retained. Each child verifies exact linked ELF symbol bytes against its real loaded readonly executable `r-xp` mapping, checks exact pre/post bytes and file identity, then runs only the bounded legitimate scalar inputs.
* **297 actual x86-64 positive machine calls**: 64 each ordinary add, affine, branch distance and function call, plus 41 in-range checked-add. Each result equals independent Python integer/branch/function oracle and the prior actual stock VM result. The 23 expected checked-overflow cases are retained from the original stock VM and deliberately never called in native code.
* Five stock **Linux AArch64 direct ELF64 ET_REL** objects independently verify exact `.text` bytes and machine architecture. They are emitted **only** and not loaded or executed. No Mac/Android hosted profile is enlarged; no Windows, loader, Android Bionic/JNI/APK or installed runtime claim is made.

`PURE_MACHINE_ARTIFACTS.zip` contains the exact 15 observed outputs (five x86-64 objects, five x86-64 linked shared fixtures, five unexecuted Linux AArch64 objects), with archive mode0644 data members and complete independent exact member readback. `ARTIFACT_MANIFEST.json` pins every binary; this is an artifact/data delivery, not an installation package. The sanitized complete actual report retains stock receipts, finite execution rows and loaded machine bytes hashes; only the 15 private receipt output paths are replaced by relative exact bundle member names. The original private raw report identity and sanitized raw/compressed hashes are recorded in `PUBLIC_SUMMARY.json`.

Reproduce using the exact clean #1549 and Runtime source checkout with immutable #667 object available:

```sh
python3 -I -B qualify_agent_pack_direct_machine.py --hepta /path/to/core --runtime /path/to/runtime --output /tmp/pure-machine-examples
mkdir -p /tmp/pure-machine-public
python3 -I -B package_actual_machine_evidence.py --actual /tmp/pure-machine-examples --output /tmp/pure-machine-public
```

This is actual finite stock direct machine-code execution on the x86-64 host, not proof of absolute safety, installed ordinary MCP service, native self-hosted whole pipeline or universal C++/Rust performance superiority. No production/default/source role changes. All five arithmetic programs are independent illustrative source examples only.
