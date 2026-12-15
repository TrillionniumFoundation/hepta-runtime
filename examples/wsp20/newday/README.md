# Dec 14 · Which edits changed the controller?

This directory reruns two locked controllers on five overlapping UTC clocks for 2026-12-14. The joint controller carries both threshold indices and a STOP across hours. The hour controller uses the same program's final four time layers each hour with fresh thresholds and STOP status. In both modes missing settlement on a trade ends trading for the day. This is a single historical date. The interventions below explain the observed replay after the date was opened. No coefficient was refit.

## Results

| Clock | Joint known cash, bp | Hour known cash, bp | Joint daily NDU | Hour daily NDU | Scenarios passing, joint / hour |
|---|---:|---:|---:|---:|---:|
| Y | −7.557832 | −5.229380 | −2.715737 | −2.715737 | 0 / 0 |
| W | 0 | 0 | 0 | 0 | 0 / 0 |
| X | 0 | 0 | 0 | 0 | 0 / 0 |
| Z | 2.499030 | 2.499030 | 1.310642 | 1.310642 | 12 / 12 |
| A | −1.128265 | −1.128265 | −0.693923 | −0.693923 | 0 / 0 |

Cash and NDU use the nominal 250 ms lag and 0.1 bp added fee. Passing requires no missing settlements and strictly positive known cash and daily lower NDU. Both controllers failed the five-clock gate. W and X abstained. A pass on Z does not establish an independent second date.

### What separates joint and hour on Y?

At nominal settings, the actions common to both controllers account for −3.821246 bp. Joint-only actions add −3.736586 bp, hour-only actions add −1.408134 bp. Their difference explains the −2.328452 bp joint cash disadvantage. Hourly NDU differs by −0.471125. Daily NDU is identical.

The table reports **baseline minus erasure** in bp. A positive number means keeping the coefficient improves cash under that comparison. The direct test freezes all other actions. The feedback test erases the single active F32 word, lets HIA pick, restores the word, and recomputes every later decision. Labels group sites across scenarios without giving the decision order.

| Nominal extra | Direct cash | Cash with feedback | Later action changes | Change in missing count |
|---|---:|---:|---:|---:|
| joint Put 2 | −2.886214 | −0.554079 | 6 | −1 |
| joint Put 3 | −0.285820 | −0.829078 | 2 | 0 |
| joint Call 2 | −0.564552 | +2.617955 | 3 | 0 |
| hour Put 2 | −0.285881 | −0.285881 | 0 | 0 |
| hour Put 4 | −1.122253 | −1.122253 | 0 | 0 |

Erasing joint Put 2 introduces a missing fill, so its feedback comparison measures only known cash. The Call has negative immediate cash but prevents a worse continuation on this replay. Effects with feedback overlap and should not be summed. Both hour-only nominal Puts occur after the joint controller has already halted.

Across all twelve Y scenarios, all 33 joint-only exercises disappeared when the lower threshold index alone was set to zero for the current decision. Resetting the upper index alone to 32 removed none. Undoing just the latest update removed none. Replacing only the action coefficient with the hourly layer's coefficient at the same state and rights removed six. This localizes a dependence on accumulated lower-threshold memory. It does not establish that these coefficients are erroneous.

### Why the extra decisions cannot rescue daily utility

Let the first trade disagreement between the actual paths be the cut. At that cut any admissible continuation utility is in [−4,4]. For each observed payment r in the identical prefix, the map v ↦ clip(r + 15v/16, −4, 4) is nondecreasing. Composing these maps backwards on both endpoints gives a valid interval even for an arbitrary replacement suffix. The nominal Y interval is [−2.715737, −0.243992]. The largest upper endpoint over all twelve scenarios is −0.116418. Improving only decisions from the cut onward cannot make daily NDU positive in any of them. The argument is conditional on holding the earlier actions and their payments fixed.

In ten scenarios both actual path utilities hit the same clipping endpoint in the common prefix. In the other two joint has lower daily NDU. Erasing the first common exercise improved daily lower NDU in all twelve scenarios for both arms, by 0.328859 and 0.429767 respectively at nominal settings. This action survived the threshold and alternate-layer probes. No individual probe on Y changed pass status.

## Interventions and validation

The seven interventions at every baseline slot are resetting both thresholds, resetting each separately, undoing only the most recent threshold update, replacing the current action word by WAIT, replacing it with the other time layer's word, and combining the latter replacement with a threshold reset. The last two borrow one readout coefficient only. They keep the original continuation table and time progression. A reset forks a private copy of the modified state before reversing the memory edit. Rights, current state and halt status remain unchanged. STOP is distinct from WAIT even though both produce a zero trade.

The host constructs inputs and the joint law, applies the locked lag and fee, chooses the time page, traces branches and sums known cash. The existing HIA object commits decisions, updates rights and memory, computes daily and hourly utility bounds, and performs forward and reverse byte exchanges. Only the post-decision call receives a successor and realized payment. The reference recomputes each selected coefficient and next state with the frozen F32 and F64 tables. The replay also compares base actions to `law.decide`, scores every path against `replay.score` and checks the locked aggregate file.

- The 120 baseline paths contain 2,976 scheduled slots, including absent observations, waits and halts.
- The 20,832 individual interventions produce 358,800 total steps including baselines. All action and memory comparisons matched. Maximum absolute utility difference was below 2.0e−15.
- The measured 23,808 forward exchanges include no-ops and the two writes in a combined probe. Of these, 3,073 altered the target contents. Every exchange had a verified inverse.
- Separate faults injected NaN, infinity and an invalid F32 code at a genuine exercised address, stale before-image bytes, malformed rights, indices and pending state, and an out-of-range value at the selected next corner on a copied Q page. Each was rejected. The interruption test reversed a temporary erase and checked the next native transition. The final eight-page inverse restored the blank digest.

## Reproduce

Use the Linux x86-64 toolchain described in [the HIA controller](../global/README.md). From this directory run

```sh
make test HEPTA_SRC=/path/to/Hepta
make replay HEPTA_SRC=/path/to/Hepta R20=/path/to/r20 \
    SAMPLE=/path/to/R13/control/sample.npz DAYDIR=/path/to/ticks/2026/11/14
```

The second command needs the private inputs and SciPy. The provider uses a zero-based month for the UTC directory. The audit checks source digests, every hourly receipt, panel digests and the compiled program digest before comparing results. The staged build uses only this directory's ignored target tree. The report contains no quotes, decision timelines or raw weight arrays.
