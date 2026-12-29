# Native transaction qualification v1

## Observed result

The same production Python controller and official HIA owned-lease service
completed this sequence in one isolated session:

| Phase | Owned native calls | Observed result |
| --- | ---: | --- |
| Original adapter quality | 72 | ACCEPT |
| P321 patch of ACT2 B words 64 and 65 | 1 | Exact stage bytes |
| Actual returned stage quality | 72 | REJECT |
| P321 inverse consuming the actual stage payload | 1 | Full original bytes |
| Restored adapter quality | 72 | ACCEPT |

There were **218 completed owned calls**, plus **4 native and 4 Core calls**
for the two kernel admissions. The total physical native count was therefore
**222**. Exact same-key receipt replay issued zero extra calls. Changed content
under the same key was rejected; a new key after completion was not evaluated.
Both generation-1 leases were released and the original owner was closed.

The standard-library, read-only audit verified all 100 artifact records,
459 lifecycle records, 218 owned results and buffer metadata, the original
owner and generation, actual patch-to-inverse dataflow, and all 9,988 restored
bytes. It also verified 2,480 source files in the recorded upstream snapshot.
The database digest was unchanged and the audit issued no native calls.

`PUBLIC_RESULT.json` retains the original result digest, exact executed runner,
worker and kernel digests, test counts, time scope and explicit limitations.
`READ_ONLY_AUDIT.json` is the independent byte audit receipt. The complete
private artifact database, lifecycle journals, native images, admissions and
original failures are retained in the accompanying evidence archive.

## Scope

The kernels are the original P321 patcher and the official software RN-even
`act2_b2_rne`; neither was replaced by a toy kernel. HIA import, Core checking,
native emission, encoding verification, frozen admission evaluation, isolated
code-slot adoption, owned leases and actual machine-code calls were used.
The Runtime lifecycle, transaction controller and native buffer checks were
unchanged in the qualification.

The scientific admission is deliberately a **synthetic fixture**: a six-factor
adapter with B equal to `[1, -1]`, and 72 labeled rows repeating a finite numeric
template. The fixture supplies frozen snapshots in place of the complete
48-role actual-data provenance admission. Quality decisions are still computed
from the actual native outputs. This demonstrates controller composition and
byte recovery; it does not establish actual-model quality, a new holdout gain,
full model execution, or the installed Rust MCP/socket route. No production
model slot was adopted and no source checkpoint was written.

The actual machine-code run took 80.259 seconds wall time. Coordinator process
CPU was 22.256 seconds; child user/system CPU was 42.721/6.798 seconds. These
measure the combined qualification and its orchestration, not a model-training
speedup. Whole-model forwards and backward steps were both zero.

## Reproduction

Use a fresh isolated checkout or exact archived source snapshot of
`TrillionniumFoundation/Hepta` at
`efc25976cddc127aca6ec763aea404a723adc7e1`, including its original
`pyproject.toml`, `setup.py`, `hepta`, `tools`, `docs` and `examples`.
The execution environment must support the upstream HIA native backend and
linker. The Runtime worker is this patch on base
`d3d7256cd3f08a7e2aa73f8962e61255d0d30750`.

The exact kernel inputs were:

| Source | Repository path | SHA-256 |
| --- | --- | --- |
| P321 patch | Hepta `examples/hia_f32_patch/patch_f32.hia` at the pinned commit | `71b61f0b1e3b99183e7543f688ea76056ef1d58e0ffff5fc01cbb32b8bf61e7d` |
| ACT2 B2 RN-even | hepta-private-ci `research/wsp_continuation_20261225_3b67/act2_b_cache/source/q2/B2_PROGRAM.hia`, Git blob `79c446a9c350f948329eb1197288fe79f392748f` | `8c56bd7a204a5f15e639e95d6363979ca7ed41f0cdcb7034ef622de5ff7a744c` |

From the Runtime root, with the source paths supplied by the reviewer:

```sh
python workers/weight/qualification/native_transaction_v1/qualify_native_transaction.py \
  --hepta-source /absolute/path/to/pinned-Hepta \
  --worker-source /absolute/path/to/hepta-runtime/workers/weight \
  --patch-source /absolute/path/to/pinned-Hepta/examples/hia_f32_patch/patch_f32.hia \
  --quality-source /absolute/path/to/pinned/B2_PROGRAM.hia \
  --output /absolute/path/to/new-isolated-run
```

The output directory must not exist. The executed runner is retained verbatim;
its `hepta_commit` field records the declared source provenance of this run,
not an automatic assertion about an arbitrary future `--hepta-source` path.
Verify the source and kernel digests before reproduction. A source archive's
`SOURCE_IDENTITY.json` maps each relative source file to its byte count and
SHA-256, with the pinned repository and commit. The byte-audit tool requires
that manifest to independently verify the supplied source tree.

The audit opens a closed SQLite snapshot with `mode=ro&immutable=1`, imports no
Hepta modules and never loads a native image:

```sh
python workers/weight/qualification/native_transaction_v1/audit_native_transaction.py \
  --run /absolute/path/to/completed-isolated-run \
  --hepta-source /absolute/path/to/pinned-Hepta \
  --output /absolute/path/to/new-audit.json
```

The three regression suites passed: transaction **20/20**, original quality
v2 **33/33**, and cleanup **8/8**. They exercise meaningful failure boundaries,
including lost acknowledgement, interruption before inverse, post-inverse
journal failure, malformed actual outputs, changed native metadata, final
revalidation failure and prohibition of replay after UNKNOWN.

## Preserved failures and remaining work

The first accepted-path unit fixture expected a negative zero while its
independent sum produced positive zero. The expected fixture bytes were fixed;
the exact-byte production gate was kept. A preliminary native attempt failed
before admission because the source archive lacked original project markers
needed for upstream resource-path detection. Those exact upstream files were
restored before the successful run. The preliminary failure had zero tool
calls, native invocations and slot creations, and its receipt is retained.

Actual 48-role checkpoint/cache provenance, the installed Runtime transport,
and actual-data combined quality rejection and recovery remain separate
qualification requirements. Historical completion receipts describe the
original transaction; they are not observations of any current model slot.
