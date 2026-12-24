# Same-host actual contextual JSON string-limited performance

Three genuine same-Dot-host native C-caller campaigns (4,6,8 arms),
432/432/768 timing rows, 19,170,432 /9,585,216 /17,040,384 timed
calls respectively. Every native call contributed to exact expected
checksum. Four valid UTF-8 input workloads (ASCII, mixed escaping,
all-control, UTF-8) at 64 B, 4 KiB, 1 MiB. CPU and wall measurements
retained without selecting only favorable rounds. Actual optimized C++
and Rust scalar functions use the same valid-input semantics and C ABI;
they are not the stock serde writer linked from debug dependencies.
HIA variants use stock Direct (explicit v5 selected where applicable),
not the B3 native selfhost compiler.

The 8-arm rotation tests all six HIA candidates and C++/Rust jointly:
use-weighted v5 candidate has the best median CPU in all 12 HIA cases,
5.97–7.72× faster than the original HIA byte implementation. Nevertheless
it remains **2.67–4.27× slower than optimized C++ and 2.53–3.64× slower
than optimized Rust**, median CPU across the finite test matrix. 0/96
paired wins vs C++; 1/96 vs Rust; no universal superiority or general
compiler optimization claim. Earlier fast-path and branchless/inline
progress plus negative workload results remain in the raw campaigns.
The release reference scanners do not charge HIA's foreign wrapper
guards, so the comparison is valid-input API performance, not proof
of identical guard machinery or arbitrary language safety.

Source verifiers and exact plan witnesses are in #672. BENCH_TOOLCHAIN
records actual compiler identities. Native source and plan correctness
were established separately with original Runtime serde writer.

Build reference and driver executables from the checked sources:
  g++ -O3 -shared -fPIC scan.cpp -o cpp.so
  rustc --crate-type cdylib --edition 2021 -C opt-level=3 -C panic=abort scan.rs -o rust.so
  gcc -O3 -Wall -Wextra -Werror bench_word.c -o bench_word -ldl
  gcc -O3 -Wall -Wextra -Werror bench_all.c -o bench_all -ldl
  gcc -O3 -Wall -Wextra -Werror bench_plans.c -o bench_plans -ldl

See summarize_bench.py for exact required candidate binary identities and
argument ordering. Reproduce the folder layout with the already verified
candidate shared binaries, then run each driver with the same arm order,
and summarize. No production changes.
