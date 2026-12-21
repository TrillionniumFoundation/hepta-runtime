# Complete cohort readback over MCP

This addition exposes the existing complete-member owner projection through
`weight_cohort_complete_subject`. The sole request field is `artifact_id`; the
installed runtime supplies the owner state. The original nested v1 subject,
64-MiB evaluation limit, complete target readback and streaming inverse remain
unchanged. The call cannot run a model or change model adoption state.

The qualification driver consumes the twelve exact previously archived B49
inputs from `native_owner_complete_subject_20261220_ef9a/INPUT_PINS.json` in a
fresh private state directory. It starts a separate non-test MCP binary,
checks two complete artifact projections and one repeated read, and verifies
missing-artifact and extra-field refusal. It then verifies normal EOF exit and
unchanged original and copied model bytes. The runtime's ordinary request audit
may write records in this isolated state; no cohort transaction journal is made.

This extends the earlier in-process `cfg(test)` owner qualification to the
configured public wrapper and production descriptor route. The actual non-test
qualification passed on 2026-12-21. It did not install or replace a running service.

## Observed execution

The compiled Rust source is commit
`36bc4b35d24ecd324e8cb9392bed89af12832e8f`, tree
`36221deab1df9a54160b5e4c3a31226cb65a3ca8`. The executed binary SHA256 is
`b1132f8442f0aa67090390ec38098f0c0677d12c54e60fdbd8770a0a28e2f43e`.
The qualification driver was subsequently corrected as described below; this
did not change or rebuild the binary.

| Gate | Observed result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| Locked offline build, all features, non-test CLI | Passed with Rust 1.95.0 |
| Actual MCP process | One process, five tool requests in successful attempt |
| Complete-member readback | Two real artifacts, two members and 49 edits each; repeated patch read identical |
| Target and inverse source | Complete original hashes and all five original context commitments preserved |
| Invalid requests | Missing artifact and unknown `state_dir` field refused |
| Exit and retained inputs | Normal EOF, originals/copies unchanged, no cohort transaction journal |
| Model/training/patch/restore calls | Zero |
| Quality/scope/production admission | False |

The successful durable job is `1a29726ad88-d253-276b`, exit 0, with complete,
durable output and terminal publication confirmed. Public scalar receipts are
in `results/`. The selected source route uses the production isolated descriptor
worker; its separate process spawn count was not instrumented. This is a
functional qualification of the new route, not a full release test suite.

The initial attempt, `1a29724ab99-d253-2759`, failed before MCP initialization
because its fixture used an empty host map. Existing `RuntimeConfig` requires
at least one host. The driver now follows the previously qualified EOF fixture:
one unused host with execution and writing disabled. No runtime validator,
authorization rule or binary was changed. The original failed attempt and its
zero-tool-call outcome remain recorded; the second attempt uses a separate
output directory and operation key.

The successful driver SHA256 is
`d4919a476de960dff12ffbecdc595d0a1f9488f5ddeed51f24fd9a27362c738f`;
the unchanged stdio client SHA256 is
`5c0dd909b9cd0f214387725294150d93496e79d790f6f72dfe9a889dcdfd5351`.
The driver records its configuration digest before starting the process.

## Resource accounting and reproduction

The desktop build used an isolated source closure and target directory, a
pre-existing locked dependency cache, and external limits of two CPUs and
10 GiB. The observed cgroup values matched the requested limits. The build
took 255.73 wall seconds and 402.26 child CPU seconds, with peak child RSS
2,840,672 KiB. Both source and twelve private inputs were unchanged afterward.
The profile is unoptimized with debug information disabled, not a release
performance build. `run_isolated_build.py` preserves the command and environment.

The successful MCP qualification used a one-CPU, 2-GiB external scope and took
9.393 wall seconds and 1.025 child CPU seconds. Its peak child RSS was
138,348 KiB. The failed initialization took 1.183 wall seconds and 0.009 child
CPU seconds. These are readback costs; no model-quality speedup is inferred.

An authorized holder of the original B49 archive can extract its twelve pinned
members using `native_owner_complete_subject_20261220_ef9a/extract_original_evidence.py`.
Build the CLI from the exact source, then run `run_actual_readback.py` with
`--binary`, the independently measured `--binary-sha256`, `--evidence`, the
checked-in `--input-pins`, and a new `--output` directory. The output directory
is create-only. Do not use a live service's state directory.

The source archive used for the build includes 740 selected tracked files and
the twelve pinned evidence files; it is a compile closure, not a full repository
checkout. Its SHA256 is
`475e275221bf350d6c0337db97a9ae5d9cc9db54ba60e929e0a39422ffe50fff`.
The initial direct Git fetch on the desktop timed out; the checked archive was
then transferred with total-size and hash verification. Private model bytes,
raw responses and build inputs remain in the separate private evidence package.

The native HIA patch and inverse were exercised by the original archived B49
experiment. This read-only addition performs no new HIA patch, numerical model
evaluation, training or quality admission. A complete owner subject still needs
the actual loader's full behavior context before causal scope and NDU assessment.
The existing 64-MiB owner limit remains. The 17,592-byte B49 artifacts are within
that limit; the 643,835,514-byte Laya base model is not qualified by this result.
