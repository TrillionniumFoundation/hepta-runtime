# Current operator working-directory validation

The current Rust `HostConfig` permits an operator host to constrain the initial working directory with `allowed_cwd_prefixes`. The retained configuration validator still counted this field as a claimed command/path sandbox and rejected otherwise valid installed operator configurations.

`author_observation_config_validation.py` binds the complete current `src/mcp/runtime/config.rs` (29,552 bytes, SHA256 `229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc`) and the complete retained HIA validator. It removes only the obsolete working-directory term in function f98. The four current sandbox restrictions, subsequent absolute-path checks, native job profile checks, error order, and the other 101 functions are preserved. Both forward regeneration and whole-source inverse are byte exact. No existing native source or source contract is overwritten.

The resulting source has 102 functions and 1,132 blocks, within the unchanged original limits. Its SHA256 is `2d7d59117269a94c81f73258d38459d8d7e0924ac9adaf3ceac1d6162619769c`; its composition SHA256 is `3782ea6df7af47e1f7a447cadbf42561102e50fd3b0958c74b81515ef639b46a`.

## Oracle scope

The independent oracle uses the complete current host types, native-job types and validation body through all hosts/actions, stopping immediately before the three external profile validators. Its three-field RuntimeConfig container is an explicit fixture. This comparison does not claim full configuration deserialization or complete weight, REA and HIA profile equivalence.

The configured Serde features, original dependency lock, actual Cargo/rustc identities and original fixed Rust sources are bound. The derived lock follows the existing derivation process and is then built offline with the fixed lock.

Diagnostics have two explicit original domains selected before execution:

- Ordinary host cases retain the archived original `run_probe` Display/to_string contract.
- The five named `native-prior-error-*` cases retain the original NativeJobEntries full-chain diagnostic plus its original host context.

The oracle records both Display and full-chain results for every case. It does not choose whichever string happens to match, and it does not claim one uniform whole-configuration Display contract.

## Executed controls

The normal 6056 compiler admission constructs nine real HIA images: the original and derived validators, the typed JSON owner, and the original complete regular-expression child graph. The test transport's only derivation admits and services the original HIACAL01 child protocol; its complete inverse is recorded. It does not use a Python regular-expression implementation.

The qualified run passed 197 semantic cases and 18 capacity/frame controls, with 619 native calls and ten actual regular-expression child calls. The corpus includes empty/relative/Unicode/NUL working-directory values, all four retained sandbox restrictions, native-job errors, ordering, sorted-host errors, and the actual installed configuration's host projection. Short-capacity continuation and error-prefix behavior retain their original assertions.

The complete report is 1,284,153 bytes, SHA256 `ec4a3306a72625be81f5fd1ce83d7643c85798412bdad9a4b58d9bbe91342dd1`. Its `original_process.elapsed_seconds` is the cumulative interval from the original subprocess start through the later native/guard work, not a stand-alone Rust runtime measurement. The subprocess's original 30-second timeout is unchanged.

The earlier three-image qualifier failed on the real regular-expression CHILD continuation. That failure is retained. The later nine-image qualifier executes the complete child graph rather than removing that corpus case or increasing a budget.

## Public adoption

The derived public builder replaces its `validation` member explicitly, alongside the observation frontend replacement. The full original public ELF is still replayed byte for byte first.

The first installed fixture also accidentally removed the installed Worker's original permitted roots while retaining its HIA profile; both the current Rust rules and HIA correctly reject that configuration. The later fixture preserves all original installed roots and appends only its private test roots. No production profile check was relaxed for that correction.
