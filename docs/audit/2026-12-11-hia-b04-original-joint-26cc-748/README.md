# Original GitHub joint qualification: Runtime 26cc / Hepta 748

This snapshot records the original, first-attempt GitHub-hosted joint runs for Runtime PR 452. Both joint workflows and the original helper contract workflow passed. **The separate complete Runtime exact-head and prospective-merge CI jobs were still running when this snapshot was prepared.** This snapshot does not report those unfinished jobs as successful.

## Exact inputs

| Input | Commit | Tree |
| --- | --- | --- |
| Runtime | `26cc5c6bd983fe8ddcf3f8711393aa16fe6a0e98` | `4737c98962f9c438a36a392256dca39df3825a44` |
| Hepta | `7486880f39d0b422bf724475ac9d61ed9ebdc82b` | `6f45fc642d03dc3500229b86b32540424cc42929` |

The original reports contain identical before/after source pairs and empty cleanup-error lists. The generated tool catalog is SHA256 `93117a7d1bc48a7626d244f45910c567492e34cb69ce7b4fd626f66985d8f1f4`. The original historical checker and current checker each actually ran all three catalog controls.

## Original results

| Lane | Run | Job | Result |
| --- | --- | --- | --- |
| Common candidate | [48899184380](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48899184380) | 150385481671 | PASS; 11 checks; fresh cold 129.437160831 s |
| Audited worker | [48899184367](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48899184367) | 150385481406 | PASS; 25 checks; fresh cold 131.691751709 s |
| Native helper contract | [48899184712](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48899184712) | 150385482543 | 53 tests passed under each of all-features and no-default-features |
| Full Runtime CI | [48899184395](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48899184395) | 150385482137 / 150385481798 | Pending at snapshot preparation |

Both original cold qualifications kept the 180-second qualification limit and separate 3-second cleanup limit. Neither limit was enlarged. Both original language-coverage stages passed.

The audited lane exercised the explicitly selected `selfhost-scalar-shared-execution-v1` profile through actual Runtime MCP and SSH. Its original records contain five fresh native child processes, 515 measured calls, 2,060 complete-RAX ABI probes, and 25 fresh proof-obligation instances using five distinct original SMT query byte strings. The accepted comparison outcome was **unchanged**. External costs remained unknown and null; neither a complete search cost nor a net optimization benefit was proved.

The original accepted candidate was adopted, then rolled back. A held generation-1 lease continued to refer to that generation, while a future lease selected generation 0. Each invocation produced new proof and loaded-byte observations. A released lease was refused. The prior object path and shared-delivery-only execution refusal remained part of the same original audited workflow.

## Evidence and identity

`qualification.json` is the exact original read-only extraction-and-validation summary, with SHA256 recorded in `raw-evidence-manifest.json`. This review did not execute a new native child or solver. The raw execution witnesses, complete RAX values, loaded/sealed RX observations and five original SMT files are included here. The full original reports, ZIP archives and logs are retained under the paths and SHA256 values in the manifest; the GitHub run links identify their original artifacts.

Both ZIP digests were checked against GitHub's artifact metadata. Artifact names contain the pull-request context SHA `157ef45daba67bd6598410542501ec28591ce2d8`; the tested source is established by checkout and the original report's before/after records, which name the exact Runtime 26cc / Hepta 748 pair above.

The audited job constructed its own compiler from its own fresh cold evidence. Its explicitly selected backend SHA256 is `cc86fd14ea701c3b69ac019dfc00c260b5ebd39b2bafecd79ab38dec6abd74ec`. That identity is bound to this job's compiler manifest; it must not be replaced by a default-profile identity or by a backend hash from a different local installation.

## Limits

This is a bounded Linux x86-64 pure-u8 scalar shared-object execution result. It does not qualify arbitrary HIA programs, the entire runtime or worker as native, general memory/concurrency safety, whole-platform portability, or superiority to optimized Rust/C++. It does not prove a positive economic optimization result. The local strict-net-benefit refusal experiment is separate evidence and is not counted as an additional assertion of this official workflow. No production profile or SSH authorization was changed.

The complete Runtime CI result remains an independent gate. Any later terminal result must be recorded separately without rewriting the original pending status of this snapshot.
