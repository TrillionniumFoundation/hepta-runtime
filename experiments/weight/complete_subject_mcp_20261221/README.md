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
configured public wrapper and production descriptor route. The first commit
prepares this qualification; its execution result is reported separately after
the binary is built. It does not install or replace a running service.

The native HIA patch and inverse were exercised by the original archived B49
experiment. This read-only addition performs no new HIA patch, numerical model
evaluation, training or quality admission. A complete owner subject still needs
the actual loader's full behavior context before causal scope and NDU assessment.
