# Native acceptance of the frozen current Worker23 data component

This additive evidence package executes the pure profile component published at
`e79b6939239952d0a945714ac5de9ecc9b24020f`. All 35 files from that publication,
including its original VM-only receipts and README, remain unchanged. The
historical statement that no native image was executed describes that earlier
package. This directory records the new native observation separately.

## Result and precise domain

The fixed development B3 compiled the unchanged 240,031-byte HIA source
`6540846ba7de65e27d02544e706be907aca8d6ceed4524aafb98f1618d95d74a` into a
322,833-byte image, SHA256
`fa419162b0528dc849b98ff1f584450fcb855e2ba1fe50667c5ffdde3ef725a5`.
Compilation used the retained ordinary compiler observer with its original
1 MiB output and workspace caps. No alternate compiler observer was selected.

Actual qualification completed **683 native calls and 683 fresh independent
machine calls**. Every return value, complete output buffer and complete
workspace matched. Each fresh VM result also matched the frozen prior report's
full-buffer hashes and exact step count. The 683 calls contain 645 distinct
framed inputs; the original 640-row corpus contains 615 distinct JSON payloads.

| Calls | Domain | Comparison |
|---:|---|---|
| 633 | Original standalone profile semantics | Exact code against recorded Rust results; 438 full field/default projections |
| 7 | Strict JSON guards | Same native/VM private refusal; original Rust refusal is recorded separately |
| 9 | Restored prior buffers | Exact original code, 8 projections, complete resulting buffers |
| 12 | Private frame/capacity controls | Exact private result and all output/workspace bytes |
| 22 | Private parser/host-projection boundaries | Depth, nodes, Unicode and selected-host shape |

The result therefore includes 642 comparisons to the recorded original Rust
predicate code and 446 field/default projections. The private JSON, frame and
capacity guards are not attributed to the original Rust predicate. Original
codes 16 through 35 remain covered. All eight optimized-Python entry controls
refused before creating their requested outputs.

The original Rust oracle was not started again. Its completed 640-request output,
source, dependency lock, executable identity and closed execution receipt remain
the exact public inputs. The regenerated request bytes are identical to that
recorded run. The prior job with unknown status is neither replayed nor counted.

## Buffer and resource contract

The application ABI, 23 field bindings, strict Unicode domain, 65,536-byte JSON
limit, 512-node limit and retained depth convention are unchanged. Normal output
and workspace are exactly 131,072 bytes. Capacity one below and one above the
required values are explicit refusal cases. All mutable buffers begin nonzero.
Nine continuation observations restore the exact previous bytes into fresh
guarded processes; they do not establish reuse of one physical allocation.

The existing application observer is used unchanged, SHA256
`e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78`.
It checks read-only source, guarded buffer boundaries, the sealed read/execute
image and explicit initial bytes. Each child retains its 10-second CPU and
256 MiB address-space limits; the caller keeps the 20-second timeout.
IndependentMachine retains 8,000,000 steps, 8 MiB heap and 128 frames.
The measured maximum was 3,651,849 steps and 873,854 native
nanoseconds in a single observed call. Full output/workspace comparison includes
untouched tails and partial parser state on refusal.

## Remaining integration boundary

This closes the development native-equivalence gap for the exact standalone
current-profile component. It does not replace `RuntimeConfig::load`, validate
the global host policy, obtain a configured host or filesystem authority, install
a Worker, select or execute a compiler, launch a process, or register a public
route. A future pure configuration caller must derive the eight-field selected
host projection from the established validated configuration owner and preserve
the original configuration and profile validation order. Installed admission, the production
compiler/cold package, default route, whole-runtime replacement and old-stack
removal remain unqualified. No service or default route changed in this work.

The immediate source/dependency captures are checked before and after the run;
this is not a complete transitive or in-memory dependency seal. Byte-equivalent
private buffers and observed original result codes do not establish identical
Rust error text, unbounded JSON or resource-exception behavior.

## Reproduction

Use fresh output directories, the exact 35 source files in `SOURCE_INPUTS.json`,
the pinned direct Hepta inputs and fixed B3 (646,696 bytes, SHA256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`).
The existing application observer is already published under
`hia/authoring/public_network_inspect_v1/chain-v1/continuation_probe_v2.py`.

```sh
python3 -I -B build_native.py \
  --runtime /path/to/exact-runtime-source \
  --hepta /path/to/exact-hepta-inputs \
  --compiler /path/to/B3.image.bin \
  --output /new/worker-profile-native-build

python3 -I -B qualify_native.py \
  --runtime /path/to/exact-runtime-source \
  --hepta /path/to/exact-hepta-inputs \
  --build /new/worker-profile-native-build/BUILD.json \
  --probe /path/to/continuation_probe_v2.py \
  --output /new/worker-profile-native-qualification
```

`--plan-only` verifies and emits the exact 683-case plan without compiling or
executing a native component. The qualification entry point records partial
counts, exceptions and existing child bytes on failure. The compact public
receipts contain the build, plan, observations, source identities and durable job
states. `receipts/raw-evidence.json` identifies the complete separate archive of
all actual requests, initial/final VM/native buffers and raw observer logs.
