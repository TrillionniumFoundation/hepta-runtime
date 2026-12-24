# HIA agent cold-start guide (source-only, versioned)

**Use this pack to learn and author HIA, not to claim an installed tool or run a real operation.** It binds Hepta's current #1549 language registry and Runtime's verified #664 catalog examples to the same catalog identity. No registry grants admission, execution, deployment, or a safety guarantee. The live service's issued manifest is authoritative for what is selected and installed. 中文：这是针对 Agent 初次学习 HIA 的离线、可机查工作包；不得把源码声明、模拟执行或合成工具示例当成生产部署与执行授权。

## 1. Cold-start discovery order

1. If an authorized service actually advertises `hia_describe`, request `{"section":"manifest"}` first. Compare its issued catalog identity, registry identity, selected compiler/backend/validation profiles, artifact references, and exact target against the task. A missing or mismatched manifest means **stop at source authoring**; never use a local pack as an installed manifest.
2. Request `language`, `backend`, `examples`, `diagnostics`, or `plans` using the advertised `hia_describe` input schema. Use `cursor` and `max_bytes` for bounded pages. `observation_key` is optional and only for identical observation retry. Use `hia_read` for a specific server-issued artifact reference. The checked-in core/profile declarations are available in `CAPABILITIES.json`; their authority is source availability only.
3. Select explicit portable Core schema and exact source format. Inspect the actual opcode/type/effects constraints for that Core, then the independent target profile and its input/output kind. Never infer target support from a language schema, tool name, registry row, or another machine's proof.
4. Author a small source, canonically expand it, import as a candidate only through an authorized service or check it using the stock source parser and bounded reference VM. Use immutable identities and exact receipts for any later emission, evaluation or adoption. Treat outputs of model evaluation, machine code and proof checks as different evidence.

## 2. Syntax starter

Read `examples/01_add_u32_v8.hepta` first. Canonical text is `hia-asm.v1 <Core-schema> <module>`, followed by explicit `exports(...)` where needed, `fn name(typed-formals) -> (typed-results) effects(...) entry(label)`, named `block` with typed parameters, SSA typed result assignments, and explicit `ret`, `jump`, `branch` or `trap`. Entry parameters must equal function formals in name, type and order. Branch/block target arguments are explicit; no implicit type inference, ownership or contextual semantics. `hia-asm.v2` adds only deterministic conveniences: hash comments outside strings, `block start(*)`, `result:type = const 3`, and `result:type = call helper(args)`. Canonicalize back to v1 with identical verified Core; this does not implicitly upgrade Core versions. Use plain ASCII code, LF newlines (CRLF permitted within the declared profile), no BOM, no bare terminal CR, and explicit attribute JSON. The hosted and selected native frontends have different envelopes/whitespace/budgets. The current registry lists primitive v1–v9; assembly accepts v6–v9; canonical source output uses v1 text, while the registry's canonical Core schema and latest Core schema are distinct fields. Read exact profile before selecting v8 or v9.

`int.add.wrap` and `int.mul.wrap` use explicit modular machine arithmetic. `int.add.checked` requires explicit `trap` effect and traps on overflow rather than returning a wrapped result. `compare.lt` yields bool, `branch` chooses a block, and `call` must resolve an exact typed callee. Effects are declared and propagated; ownership/release and v8/v9 returned-loan origins are explicit. This pack's examples use only pure scalar values, plus one arithmetic trap example; they never carry memory, loans, OS capabilities or execution authority. Source maps are available through the stock assembly source map API; mapping does not grant admission.

## 3. Portable target selection, not portable binary promises

See `CAPABILITIES.json` for exact source-registered profiles and limits, including x86-64 Linux direct `native` (ELF object/shared, hosted admission/publication), explicit `selfhost` and complete-pipeline Linux x86-64 profiles (selected manifests required), Linux AArch64 direct object, macOS ARM64 and Android ARM64 hosted scalar single/module objects (v8 restricted one-block scalar functions; explicit selections). The v8 add/affine examples are intentionally within the basic restricted shape; the v9 branch/call/checked-trap examples are **not** inputs to the restricted ARM leaf profiles. The machine-readable example profile filter is only an opcode/schema/shape screen, not actual target compilation or ABI qualification. Every declared build profile in this registry reports no whole native delivery qualification. These source declarations do not establish a Windows PE/COFF installed path, all-device app compatibility, macOS x64, Android Bionic/JNI/APK integration, GPU/NPU, or universal target execution. Cross-platform binaries need explicit target ABI, loader/runtime and independent execution evidence. Machine plans are separate from portable Core and current registry plans target x86-64 Linux; ARM register plans are not supported by that declaration. Module import and package locks are distinct; the advertised `module-workspace-json.v1` source import is explicitly compile-only under its selected x86-64 Typed producer, not an automatically installed module owner.

## 4. Agent tool map and synthetic schema fixtures

`PORTABLE_TOOL_FIXTURES.json` is the exact verified #664 pack of twelve minimal `tools/call` request **fixtures** and seven current-only profile examples. They are complete synthetic input schema examples, never a service client or authorization to send them. `CAPABILITIES.json` exposes each tool's input and output schema identities, required arguments, annotations and fixture selector.

| Tool | Purpose / prerequisite |
| --- | --- |
| `hia_describe` | Discover manifest, language, backend and plans before proposing code. |
| `hia_artifact` | Retain permitted, immutable input; no compile/execute. |
| `hia_read` | Read bounded pages of an exact issued artifact. |
| `hia_context` | Bind objective, permitted target/compiler profile, workload and budget. |
| `hia_inspect` | Inspect retained Core/base/source slice without replacing it. |
| `hia_candidate` | Isolated source import or exact-base patch from a retained artifact. |
| `hia_verify` | Submit explicit claims on exact candidate/subject under selected validation profile; do not equate a finite check to all-program safety. |
| `hia_emit` | Request a selected machine-code producer/output kind after required proof; support for an input field doesn't imply every backend supports it. |
| `hia_evaluate` | Evaluate retained baseline/candidate with actual target/workload, preserve failures and budget. |
| `hia_adopt` | Conditional effectful adoption with exact expected current generation and independent authority; never automatic from fixture or a score. |
| `hia_rollback` | Conditional effectful compatible rollback with current authority; not an ordinary source test. |
| `hia_slot_status` | Read-only configured slot snapshot, no lease or adoption authority; current source schema available, not proof of installed support. |

The agent selects candidate source and explicit machine plans, then verifies/compares under the exact target. Macro-level optimization (including any NDU policy) can prioritize candidate choices and costs; it is not a hidden backend optimizer, absolute safety, or a general C++/Rust speed guarantee. Retain independent evidence and only adopt with separately authorized actual current state. The official selected proof profile has explicit finite subject, assumptions and excluded operations; the registry does not prove backend refinement or whole-language soundness.

## 5. Reproducible bounded source validation

Five `.hepta` examples, exact stock parser/core admission, v2→v1 canonical roundtrip, stock source maps and public bounded reference VM versus independent Python integer/branch/call oracles. Explicit checked-overflow traps and grammar/type refusals are kept. Run the supplied `build_and_check_agent_pack.py` in check mode against the exact clean Hepta and Runtime source commits indicated in `DEPENDENCIES.json`; the check never calls MCP or a business/installed owner. The generated packet and hashes are deterministic. Do not interpret a finite source result as physical machine-code execution.
