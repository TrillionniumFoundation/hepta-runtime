# Relative checkout arguments in the real current-target gate

The first real four-checkout run for #324 reached and passed the original frozen-target gate, all 22 original controls and all 21 new controls. The current CLI then refused the workflow's ordinary `../production-target` path. Python's `Path.absolute()` preserves parent components, so a direct comparison with physical `resolve()` incorrectly classified the normal relative argument as a redirected directory.

This child normalizes the supplied absolute path lexically before comparing it with the supplied path's physical resolution. Redirected roots remain refused, all four canonical roots remain independent, and every commit/tree/source and terminal readback check stays in place. Two new controls run the actual workflow-style relative CLI and reject a directory symlink.

The failed invocation is preserved: [run 47089959764, job 144195976025](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47089959764/job/144195976025). Its complete gate output is in `relative-root-failure.json`. It is not retried as though the old source had passed. The 23-control corrected reader awaits this child's actual CI at publication.

This child keeps the #321 and #324 heads intact so their in-flight native and Rust jobs retain their original identities. The review targets the same frozen R6 base as #321 so the complete combined source diff also triggers the unchanged original historical source workflow on the corrected exact head.
