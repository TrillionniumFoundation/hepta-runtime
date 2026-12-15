# WSP20 · Generate and test a continuation weight in HIA

This offline example derives a scalar parameter from a frozen price circuit and preceding market days. A shared bias adds to the Call and Put advantages while both exercise rights remain. At one right the offset stays zero. WAIT wins a tie at zero. The bias is an explicit weight of the research controller. The six PRICE and ACT adapter tensors and the original calibration are read-only. There is no broker, service registration or deployment route.

## Result on the archived Y panel

The procedure performed 3,697 candidate evaluations over 11 distinct date windows. All 3,724 private parameter exchanges, including zero-bias checks, interval checks and eligible next-day previews, were reversed and compared byte for byte. A null choice forces WAIT for the entire day. Zero bias executes the unmodified controller. Those two cases have different behavior.

| Day under evaluation | Rolling three-day bias | Cell midpoint | Expanding window |
|---|---:|---:|---:|
| Dec 4, 7 and 8, 2026 | WAIT | WAIT | WAIT |
| Dec 9, 10 and 11, 2026 | −0.0730286 | −0.07649625 | −0.0746384 |

The rolling policy made two Put decisions in six evaluated days. Its minimum known cash and lower NDU sums were 0.103638 bp and 0.256416 over twelve combinations of delay and fee. Both minima became negative on removing one day, at −0.867931 bp and −0.715153. The three parameter choices produced the same aggregate behavior. The unchanged control made 59 Put decisions and its minimum known cash was −58.247042 bp with two missing settlements at worst. A permanently frozen first-window rule abstained throughout. None cleared the deletion test. These reused historical observations do not support live replacement.

The independent floating-point walk and this native version matched all 18 bias or abstention choices and the count metrics of five arms. Across 72 numeric comparisons, the maximum observed difference was 2.70e−9 or less. See `verification.json` for the exact reference digest. The observed agreement is specific to this packet.

## Reproduce

Build on Linux x86-64 GNU with a trusted checkout of [Hepta 4eb5d124](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478), C++17, OpenSSL headers, Make, Python 3.11+ and NumPy. Run from this directory.

```sh
make test HEPTA_SRC=/path/to/Hepta
python3 -B replay.py "$R13" > target/replay.json
cmp replay.json target/replay.json
python3 -B verify.py "$R13" "$WALK_JSON" > target/verification.json
cmp verification.json target/verification.json
```

The synthetic tests require no market files. The second and third commands need the R13 directory of the private R14 archive. The independent check also takes the matching R19 frontier `walk.json`. Compiling verifies the assembly, machine text, whole ELF digest and absence of fallback. The binary has no runtime Python dependency. Python only builds the private input for replay and carries out independent tests.

## Native algorithm and finite search

The C++ host hashes the packet, checks the image layout and all F32 words, validates slot chronology and quote ages, and recomputes the effective last row from W, b and the A3/B3 factors. Starting from post-GELU H fixes all earlier encoder and activation computations. The host applies the given affine probability map and frozen continuation table V. For each available slot at each right count, the two action advantages are the expected clipped marker payoffs with continuation, less the value of waiting. The fixed signed markers are −13, −6, −2, 0, 2, 6 and 13.

Five exported HIA Core v8 functions run directly in the same ELF object. Their byte buffers use little endian. Every mutating operation targets private scratch. The host treats nonzero error status or mismatched independent recomputation as a failure of the entire request.

| Entry | Inputs | Native work |
|---|---|---|
| w20_grid | Rows of four signed i64 advantages | Derive zero, the two-right WAIT boundary at every observed slot, and its first strict neighbor |
| w20_store | Two i64 weights, expected old bias and replacement | Verify range and locked second weight, compare then write, run again with exchanged arguments to undo |
| w20_path | Q rows, current weight image, output bytes and scale | Chronological four-slot episodes, missing input, right exhaustion, WAIT and side ties |
| w20_settle | Action bytes, paired gross / cost, fee | Compute known cash, backward clipped NDU, and missing traded settlement count |
| w20_select | Up to 721 rows of bias plus twelve triples | Require all twelve conditions for the same weight, maximize worst NDU then worst cash, prefer smaller magnitude then smaller bias |

For training, round both advantages to integer units of 1e−7. Write c for the negative maximum of the two two-right advantages at a slot. The bias changes only the sign of the advantage against WAIT. Exercise occurs strictly above c. The relative ranking of Call and Put is constant. A fixed action at each slot with two rights fixes the later one-right policy as well. Consequently the full path is constant in each interval between adjacent thresholds, open on the left and closed on the right. Including c and c+1 at each cut and zero covers all paths and the closest-to-zero integer representative in every cell. No lattice search outside this set can improve the stated objective. The host sorts and deduplicates HIA's output and independently checks this set. A center uses the midpoint of the neighboring cuts when both exist. It must exactly preserve the training path.

The in-memory controller stores its two weights in half-ticks of 1e−7. The HIA evaluator uses a 1e−13 grid on the subsequent day to check unrounded transfer without fitting again. The host preserves the original 1e−7 grid on estimation days. Slots with no input use a reserved negative sentinel. The price clock must precede the decision by 0–5000 ms. Each day has 40 scheduled slots and the gap to the next day must exceed 311000 ms. The host runs the three preceding dates and all preceding dates as separate training windows. They coincide on the first test date, which is computed once. The held-out day enters neither search.

Each exercise uses its signed gross less settlement cost and fee. The three lags are 1, 250 and 1000 ms. Extra fees are 0, 0.1, 0.25 and 0.5 bp. Monetary inputs are rounded to integer units of 1e−9 bp. Within each independent hour the controller applies `clip(cash + (15/16) continuation, −4, 4)` backwards, with no inner cash clipping. This matches the historical research walk. A missing traded quote contributes a hole, no known cash and a lower continuation of −4. Utility uses units of 1/(4096 × 10⁹), so all three nontrivial discounts in an hour are exact on the quantized inputs. The largest permitted single payment times 4096 stays below 2^56. Accumulated cash and utility are bounded by 4 × 10^15 and 2 × 10^15 integer units, respectively. A malformed record returns 65535. The selector returns zero on an empty feasible set, or a one-based array index. The host checks every path, settlement and ranking independently. It enumerates day deletions and reuses the HIA selector to veto failed subsets.

## Packet and evidence boundary

A trusted producer can run `target/wsp20 PACKET_SHA256 SOURCE_SHA256 < raw.packet`. The caller owns the independent commitments. A digest proves consistency with the supplied bytes. Chronological validity of upstream features and calibration ownership require independent records. Do not commit packets or weights.

| Order | Raw fields in little-endian order |
|---|---|
| 1 | ASCII WSPY020 plus one zero byte, u32 observed count, 9988-byte canonical source image |
| 2 | W as 768 F32 values, b F32, affine coefficient and seven intercepts F64, 4×3 continuation table F64 |
| 3 | 360 scheduled UTC timestamps in i64 ms, 360×3×2 F64 gross/cost pairs with NaN pair for a missing quote |
| 4 | For each observed input, i32 slot, i64 timestamp, F64 decision cost, 7×768 row-major F32 hidden activations |

Only the market snapshot, weights and fixed controller inputs enter the native calculation. No externally computed winner, bias, path, logits or utility is accepted. This implementation solves the one-parameter controller intervention on the declared grid. Earlier state encoders, belief models and a separately tunable one-right bias are outside that optimization.
