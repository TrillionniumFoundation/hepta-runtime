# Complete original five-project result on source61

H job `1a23e01dd91-e37d-6a8e` completed with exit 0, complete durable output, and no timeout. It executed all 3,426 source-bound runnable test identities; all finally passed, with the exact 15 original explicitly ignored identities. There was one slow test and one retry. Nextest elapsed time was 229.752 s; the owned build/test command took 232.872425256 s plus 0.004171800 s cleanup. No owned PIDs remained. Actual memory peak was 2,285,780,992 bytes, with no OOM event and zero swap.

The complete original REPORT.json is 1,477,931 bytes, SHA256 `2723d3fef503260b0c30dabc3970dd4c1579818b742f992cf12a036ac735980c`; original JUnit is 705,203 bytes, SHA256 `965000b489cb750cb2f794017564c045664414c761d0544fc31d44f12e1238e4`, UUID `6f2999e4-553e-47af-b61d-c77da8753b8c`. They remain at the exact original Desktop gate directory in the companion driver. Their full archive publication is pending; this directory currently includes the complete independent readback report and retained retry record.

The independent reader `1a23e07c1f3-e37d-6aac` passed complete original JUnit/stderr/stdout checksum reads, equality to all 3,426 expected identities, final result and cleanup checks. Its report SHA256 is `9fb70b205ee177b412973530cb5e3f27e189f87175e8f38bda9a22dd743b294c`.

The retry was `session::tests::managed_network_proxy_decider_survives_full_access_start`: its first attempt took 2.431 s and timed out waiting for a proxy response at core/src/session/tests.rs:912. The original one permitted retry passed. Its full flakyFailure record is retained, SHA256 `7f722fc3eb92ef6c307e8970f23e596addebb4eabc4c262f006c39bb7d803c8d`. This is a pass under the unchanged retry policy, not a claim of a clean first attempt.

All 5,412 source files remained at manifest `ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70`. Full workspace and actual derived-CLI inspection remain pending. Zero model generation and input-count requests were made; P1 provider and strict token-budget execution qualifications remain ungranted.
