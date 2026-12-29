# Offline Worker role reconstruction

These checks compare Hepta `632c7a928a762b2de842fed56f4d658ad07ff675`
with the historical native Worker source at
`33c3a026adbe7e2c163dce1897e73e898da5aade`. All measurements below are
for Linux x86-64. Protocol 03 specifies a historical native installation
process. Its public HIA tool catalog has eleven tools. The newer catalog
adds `hia_slot_status` and changes six of the shared tool descriptions or
definitions.

## Reproduction

Use clean, independently trusted checkouts named ARCHIVE and CURRENT at
the two revisions above, and a fresh private OUT directory outside both.
Python must support Linux sealed file descriptors. Run from this Runtime
checkout. BUILDER is the historical `hia-source-build` constructed by
[the installation protocol check](HIA_WORKER_INSTALL_PROTOCOL.md).
COMPILER is the standalone compiler from the same check. These tests
compile and run code from the checkouts. The source and binary digests
bind the inputs. They do not establish a new trust root.

| Input | SHA-256 |
| --- | --- |
| BUILDER | a269d454dbad5ec5ed9b7ab2e2fa6c43b34ff58f0324ae2e234d84a6bc4071fb |
| COMPILER | 763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60 |
| COLD_RECORD | 51c3dbf91acd779efdaa459076005f0a38e6190eba382d58377db1fec5b434f8 |
| SUBJECT_RECORD | 6d2f03ed3a598f8b394f62b0f7fca86bef25ac0f0fe7cfad27028500031fbeba |

COLD_RECORD and SUBJECT_RECORD are the earlier sanitized observations
`runtime-33c3a026-cold.json` and `runtime-33c3a026-worker-subject.json`.
Only their exact bytes are accepted. The first two commands need neither
record. The last two consume the measured cold digest for manifest
formatting. The final command also consumes the measured collection digest
for profile construction. It recomputes the four identity outputs before
comparing them to the independent observation.

```bash
set -eu
umask 077
base=(--archive "$ARCHIVE" --current "$CURRENT" --builder "$BUILDER" --current-compiler "$COMPILER")
"$PYTHON" -IB tests/check_hia_worker_role_compatibility.py "${base[@]}" \
  --output "$OUT/compatibility" --jobs 2
"$PYTHON" -IB tests/check_hia_worker_role_inventory.py "${base[@]}" \
  --output "$OUT/ordinary" --jobs 3
inputs=("${base[@]}" --ordinary "$OUT/ordinary" --cold-observation "$COLD_RECORD")
"$PYTHON" -IB tests/check_hia_worker_role_closure.py "${inputs[@]}" \
  --output "$OUT/auxiliary"
"$PYTHON" -IB tests/check_hia_worker_protocol03_replay.py "${inputs[@]}" \
  --subject-observation "$SUBJECT_RECORD" --closure "$OUT/auxiliary" \
  --output "$OUT/replay"
```

Each command writes a report.json. Build times depend on load. The first
command checks relative source paths and assembles available roles with
both compiler generations. A separate wide development compiler is
reproduced three times after the shim. Its output is reported separately
whenever the ordinary compiler refuses an input. Archived inputs to the
newer compiler stay explicitly labelled. A matching file name alone cannot
establish functional or ABI compatibility.

## Scope of the native results

The archived ordinary member plan has 207 recipes. It directly reconstructs
159 of 173 distinct requested roles. The additional build uses the archived
native Store, SQLite, nominal constructor, Safe Core, Core edit, linker and
typed coordinator stages. It rebuilds the remaining fourteen roles, four
Store modules, the full evaluation launcher and the entry packer. All 171
programs in the union match the length and SHA-256 in the historical
prepared subject retained in CURRENT. The ordinary plan overlaps 158 of
172 full evaluation roles and 12 of 18 profile roles. After reconstruction,
170 of 172 and 18 of 18 respectively match that fixture.

The retained fixture identifies a separate historical package beginning
`0c188b42`. Its two typed manifests differ from the manifests constructed
with the independently observed cold digest beginning `d8dc2fd0`. The
latter two products are pinned separately. They enter only the offline
comparison with the measured package beginning `f6f1e344`. No historical
locator, lease, activation or installer result is imported as authority.

The last command compares each generated recipe with its archived HIASTD01
bytes. The Python driver schedules ten selected recipes and the first 59
nodes of the entry recipe. HIA performs native compilation, manifest
framing, profile binding, identity construction, all 172 role checks and
the full capsule check. The discovery adapter refuses an ordinary input
pipe and accepts the same bytes on a sealed descriptor. The entry recipe
stops after comparing the envelope, all three relocations and the complete
payload. It writes a read-only copy of the entry for inspection. Nothing
runs or installs that entry.

This experiment does not reconstruct the original cold run or the full
373-member package from their digests. It does not publish MCP aliases,
install leases, issue a native installation receipt, invoke a business
tool or select a Worker. The original refusal of the 12-tool hosted Worker
by the native selector remains a separate result. A production port still
requires current source recipes, helper and scheduler bindings, catalog
and ABI agreement, a complete new package and an independently qualified
installation with new identities.

## Measured compatibility limits

Of the 1,888 historical authority paths, 208 have identical bytes in
CURRENT, 149 differ and 1,531 are absent at those paths. The 17 compared
Worker stage recipes are absent. This check does not classify replacement
implementations with other names.

| Domain | Original roles | Same source | Changed source | Missing at path |
| --- | ---: | ---: | ---: | ---: |
| Helpers | 45 | 4 | 13 | 28 |
| Execution observation | 8 | 8 | 0 | 0 |
| Core lowering v2 | 40 | 0 | 0 | 40 |
| Core emitter | 9 | 9 | 0 | 0 |
| Byte wrapper | 9 | 9 | 0 | 0 |
| Machine object | 13 | 13 | 0 | 0 |

All 56 available inputs and all 68 separately marked archived inputs
produced flat images with the newer toolchain. The ordinary compiler
refused `agent-schema`, `agent-response-schema` and
`agent-verify-response-schema` twice each. The independently checked wide
compiler generated all three. None of the 124 resulting images was
byte-identical to the corresponding old compiler output. Reaching a
fixed point for the wider compiler does not qualify these programs for
the new runtime.

Of the 159 ordinary requested roles, only `hia-agent-store-init` and
`hia-patch-result` retain a full set of same-path program and packer
inputs in CURRENT. Each was assembled both with the archived member
harness and directly with the newer compiler and packer. The current
ELFs have 147,614 and 845,922 bytes respectively. Their digests differ
from both the archived fixture and the old compiler's output on the same
current inputs.

The independent profile replay made 573 native calls including one
expected pipe refusal. The recipes contain 145 HIAWMF03 calls and 173
HIAWCC01 checks. All four recomputed identity hashes and the complete
764,765-byte entry digest agree with SUBJECT_RECORD. The two manifest
derivations and the collection pin use historical observations. The
result only qualifies the offline components described above.
