# JobRecord observation and host-binding guards

`process_record_guard.hepta` implements the original post-read decisions for
observation-only reuse, configured target/directory binding and reference-host
binding. It consumes the complete arena produced by the admitted original
`process_record.hepta` decoder. It performs no filesystem, configuration loading,
registry, launch or remote effect. Existing HIA request identity, full-digest
reuse and polling owners are retained.

## Input and output

All words are little-endian unsigned 64-bit values. The 80-byte input header is:

| Offset | Value |
| --- | --- |
| 0 | `HPRUGQ01` |
| 8 | Operation, 1–3 |
| 16 | Complete original record arena byte length |
| 24 | Configured SSH target byte length |
| 32 | Configured remote state directory byte length |
| 40 | Configured host key byte length |
| 48 | Requested host key byte length |
| 56 | Configured execution mode: isolated 0, operator 1 |
| 64, 72 | Zero |

The header is followed by the complete `HPRJRA01` arena and the four UTF-8
strings in header order. Every consumed arena node and byte range is checked.
The caller must retain the admitted complete original arena; this component is
not a replacement validator for arbitrary fabricated arenas or configuration.

Operation 1 retains original launch-state handling: `launched` is observable;
`pending` and `launch_failed` are indeterminate; all other states, including
`launch_unknown`, are refused. This preserves the current original Rust
function and does not infer permission to replay an uncertain launch.

Operation 2 compares the recorded SSH target and the exact remote job directory
against `configured_state_dir.trim_end_matches('/') + "/jobs/" + record.id`.
Operation 3 first checks the configured host key, then applies operation 2,
compares execution mode and finally compares the requested host key. This keeps
the original refusal ordering.

The 48-byte output contains `HPRUGR01`, operation, decision and three zero words.
The owner returns 48. Decisions are 0 admitted, 3 indeterminate launch state,
4 unknown launch state, 5 target/directory binding changed, 6 execution mode
changed, 7 requested host differs and 8 configured host absent. Workspace is
unchanged. Invalid frames return `0xffffffff`; insufficient output returns
`0xfffffffe`; both leave the complete output unchanged.

## Qualification scope

`author_process_record_guard.py` binds complete original function fragments and
performs exact inverse checks for imported scalar HIA functions. It retains the
128-function, 1,536-block and 8,192-operation compiler limits.

`build_original_process_record_guard.py` compiles complete unmodified original
guard functions with the original dependency versions and checksums. Its explicit
fixtures supply one already-admitted record and host. They do not implement or
qualify registry IO or configuration admission.

`qualify_process_record_guard.py` first decodes every record using the unchanged
native HIA decoder, then captures every actual guard call and every boundary
control. It reads those captures back before executing the original reference.
The current qualification has 120 semantic cases, 38 boundary controls, 278
native calls and 120 original reference processes. The standalone public
registry, complete source graph and installed process routes remain separate
qualification obligations.
