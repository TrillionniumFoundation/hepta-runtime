# Cash and recursive-utility acceptance with two omitted days

This standalone offline example evaluates supplied daily totals. Rust reads JSON, rounds each decimal down to an integer multiple of 10⁻⁹ and verifies the native HIA results by enumerating the 137 subsets of up to two days. The binary never reads a model, changes a live policy or sends orders. The input producer supplies the independent trade replay, fee model, hourly recursion and quote completeness. No model or market data is bundled.

## Build and run

Use Linux x86-64 GNU, Rust 1.95, Python 3.11+ and [the pinned HIA compiler](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478). From this directory with HEPTA_SRC set to the trusted source checkout run

```sh
python3 -B compile.py "$HEPTA_SRC"
cargo build --locked -j 1
cargo test --locked -j 1 -- --test-threads=1
python3 -B smoke.py
target/debug/wsp17-ndu < panel.json
```

The HIA driver emits two relocatable objects directly and verifies them against objects.json. Rust links them into an independent executable. To compare its output with an additional rational-arithmetic oracle, run `python3 -B smoke.py panel.json`. The smoke test creates all fixtures in memory.

## Panel contract

The closed JSON object contains version set to `wsp17.ndu.v1`, a Boolean search_expectation and a paths array of 1–128 policy objects. Each policy contains a unique id with 1–96 ASCII letters, digits, dots, dashes or underscores, quote_gaps equal to zero, and daily with exactly two keys, `"0"` and `"0.5"`, the extra fee in basis points. Each fee contains a 2 × 3 × 16 array of JSON numbers with axes [cash, recursive utility], execution lag and calendar day. Missing data must be accounted for upstream. Unpriced positions cannot be silently entered as zero.

Input is limited to 2 MiB. Number lexemes have up to 80 bytes with an optional decimal exponent of magnitude at most 10,000. The integer floor of each scaled entry must have magnitude at most 2⁴⁴. Emit the source decimal values directly. Rounding a binary floating-point product at the input can discard the intended one-sided bound. The resulting guarantee concerns the supplied decimals. Each retained sum differs from its exact decimal value by less than 16 × 10⁻⁹.

## Individual policy decision

Each of twelve lanes covers one fee, metric and lag. For any lane the worst remaining sum equals the total less its two largest positive entries, using zero for absent positive entries. The HIA kernel scans all days once per lane. Rust independently checks all 1,644 residual sums per policy and validates each omitted-day witness. Each metric takes the minimum over its six lanes. Strict positivity of **both** minima is required. Among accepted policies the largest worst-case utility wins, then cash, then the earlier input index. The receipt gives per-fee and joint integer minima, a SHA-256 of the raw input and a nullable offline_pick. Score units are sums in ticks over remaining dates. No metric is divided by the number of days.

## Optional expected-value calculation

Set search_expectation to false for general panels. The optional second kernel applies to four paths with an idle first path, a nonnegative third path and exactly three active days across the quantized panel. It considers fixed 256-part distributions over policies. Moving any idle share to the nonnegative path can only increase every lane. The remaining triangular grid has 33,153 points. The kernel maximizes the worst single active-day contribution across twelve lanes.

Dropping the other two active days gives an upper bound on each candidate's robust value. If this upper bound is strictly positive, every active day in every lane is positive and the worst residual equals the bound. Hence a positive grid maximum is exact for this discrete family, and a nonpositive maximum excludes strict improvement. Rust checks all grid points independently and replays all deletion sets for a positive optimum. Ties are counted on the zero-idle face. Worst numerators have denominator 256 × 10⁹.

This calculation averages **already evaluated** daily payoffs under a lottery on whole policies before an adversarial deletion common to all outcomes. It cannot establish robustness for any realized trajectory, or the utility of averaged actions or weights. The expectation result never enters offline_pick.
