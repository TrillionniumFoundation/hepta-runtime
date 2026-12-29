# Weight worker graceful close qualification — 2026-12-25

Base source: `4e0225bf4d426743ee800189d326e4d68fed0a59`.

The prior normal Rust close path sent process cancellation without obtaining a worker cleanup acknowledgement. The new coordinator fences admission, persists the original close request identity, sends one owner-bound close request, and separately confirms cleanup and worker termination. Recovery observes the original client/job; an unknown cancellation never triggers a second signal. Completed receipts can be replayed after controller restart without host contact.

The Python transport now calls session cleanup on EOF and exceptional exit, including broken stdout, while preserving the primary error. This does not make an uncooperative provider's `close()` result trustworthy; native provider admission and its retained UNKNOWN state are separate integration work.

## Actual validation

| Check | Result |
| --- | --- |
| Explicit Rust 1.95.0 formatting of the four changed Rust sources | Passed |
| `cargo +1.95.0 check --locked --offline` on the fixed full compilation source | Passed, 56.810 s |
| Isolated production coordinator fixture tests | 13 passed, 0 failed |
| `cargo +1.95.0 test --locked --offline --lib mcp::weight:: -- --test-threads=1` | 28 passed, 0 failed, 2928 filtered; 704.002 s including compilation, 0.16 s tests |
| `python workers/weight/qualify_transport_cleanup.py --run OUTPUT` | Five real subprocess/AF_UNIX cases passed |

Related test output SHA256: `eadcd5d1940e972459cfc19b89fd81820d733a3e4782a1d9c43873aa36fe6ce6`.
Full related-test receipt SHA256: `399d24fa2348747db45413a2a6ee13abaf1fa8ede9f34744ed9c0f446ab879af`.
Transport result SHA256: `6fdb9fa450da03d7f44eb5aafb951b4d869e52e667ce923fc98f3e3ddbffbf8b`.

The related tests cover wrong identities, duplicate/partial/multiple JSONL responses, unknown or failed clients, cancellation intent and lost responses, replay after controller restart, and existing weight-owner behavior. The transport cases cover EOF, input failure, simultaneous primary/cleanup failure, broken stdout, and a daemon exception after accepting a client.

Original dependency, temporary-directory quota and 4 GiB OOM failures were retained. Only the original locked `serial_test` dependencies were fetched from the official registry. The final recovery reused this task's isolated build target with 12 GiB, two CPUs and one Cargo build job. Source bytes, Cargo.lock, command selection and assertions remained unchanged. Test failures were not converted into retries or skipped assertions.

## Scope

These are current-source engineering checks in an isolated ROG workspace. They are not the full dev release gate, both feature configurations, a shipped-binary qualification, an installed-service update or a live model test. The original repository release requirements remain in force. Native HIA provider dispatch, policy quality and joint parameter publication are separate work.

The unchanged Cargo.lock SHA256 is `d3cda2ac15280c6c5dc864dee1a2eb8481ccbca790d71c54d7ed698c12e79050`.
Private logs retain complete process-owner terminal publications and source manifests.
