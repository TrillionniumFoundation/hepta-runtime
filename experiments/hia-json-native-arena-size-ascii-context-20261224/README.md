# Context-selected native arena size source experiment

Exact original stock HIA decoder and existing independent arena materializer retained. Derived from the Runtime source and actual target corpus in the immediately preceding native arena-size evidence. No ordinary catalog, dispatch, source admission or deployment changed.

Two explicit HIA source variants use an 8-byte ASCII fast path. The first checks the wider lane on every fresh boundary; the second only enters after the original UTF-8 state machine identifies a fresh ASCII byte. Both preserve the original non-ASCII and continuation fallback, use the exact previously proved 66-operation weighted ASCII source fragment, and have four new finite source-level UNSAT obligations. Both performed 4696 actual x64 candidate/original size comparisons each, including 4181 newly decoded and independently materialized arenas checked against the pinned Rust Value writer. The third source variant adds exactly two finite integer quotient/remainder predicate obligations; 11082 actual original/candidate integer cases, 10042 original Rust Value writer comparisons and 1040 preserved numeric-range refusals, plus 4696 actual string regressions.

Three independent repeated paired process-CPU campaigns use a C caller only to time actual direct-emitted HIA symbols, same immutable input arena/wire, matching answer checked each call batch. 1,094,580 actual timed native calls per campaign, 3,283,740 total, 27 alternating arm pairs per case. Original baseline is the native HIA arena sizer, not a C++ or Rust end-to-end workload. All raw timings, including regressions, are retained:

| source | short | ASCII | escaped | Unicode | mixed | numeric |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| first | 1.320x | 3.935x | 4.317x | 0.578x | 0.887x | 0.996x |
| ASCII-entry | 1.705x | 5.919x | 3.887x | 0.928x | 1.018x | 0.998x |
| ASCII-entry + integer | 1.484x | 6.062x | 3.931x | 0.981x | 1.192x | 0.951x |

The agent should select the separately verified ASCII-entry source for known ASCII-heavy workload context, not globally replace the baseline. The numeric experiment was slower despite the equivalent predicate; it is retained, not selected. Unicode and mixed performance cannot be called universally improved. No compiler optimizer, default path or production route changed. This is a bounded source proof, native differential test, and same-host empirical measurement, not a general performance or safety guarantee.

Authors generate sources from the original arena sizer and earlier exact weighted-inline source; verifier scripts use exact stock native objects, oracle and source; bench generator materializes original decoder arenas. BENCHMARK.json and nine CSVs record actual results. No use of the original generated source outside this explicit arithmetic experiment.
