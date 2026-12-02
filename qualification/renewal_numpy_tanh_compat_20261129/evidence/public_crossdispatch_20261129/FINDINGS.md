# Public finite-f64 mechanism result

The frozen experiment at source `6b745ce47d78684abf41817ded33efe4a496620e`
completed successfully in run 46346014015, job 141608346699. The observed NumPy
dispatch was AVX512_SKX. AVX2 was permitted by the new source-based protocol,
but no AVX2 numerical result was observed. The earlier protocol's AVX2
environment rejection remains a separate failed attempt with zero primitive calls.

| Implementation | Unequal words against the original NumPy output | Maximum ULP distance |
| --- | ---: | ---: |
| Frozen Rust table plus 16 FMAs | 0 / 3,164 | 0 |
| Same table and order, with rounded multiplication before addition | 10 / 3,164 | 1 |
| Original Rust/libc output, reused without executing it again | 527 / 3,164 | 2 |

The new fused output has the exact original NumPy SHA-256
`3819250615d5f949e184691ec4569a919edde7bd233cc2131916fffb159b4bf4`.
The complete new ZIP and old reference ZIP were independently downloaded through
the official GitHub artifact connector and verified against their archive digests.
All 15 new and 7 old members were read with ZIP CRC checks. Every reported raw
buffer digest, all 3,164 echoed input words, interval indices, fused/unfused
response words and equality with the original input/reference bytes were checked.
That readback made no additional primitive or checkpoint calls.

The ten unfused mismatch rows are 843, 958, 963, 979, 1003, 1048, 1072, 1088,
1093 and 1208. Six also occur in the original libc mismatch set. Comparing the
unfused output to the cached original libc output still yields 527 unequal words.
Therefore subtracting the aggregate counts to attribute all differences to FMA
would be invalid; the table/polynomial algorithm and fused rounding are distinct
parts of the implementation.

The diagnostic made one NumPy vector call and one native child call, producing
3,164 fused and 3,164 unfused words. The native conditions each used 50,624
Horner multiply-add steps. Driver plus waited native CPU before final serialization
was 0.095694 seconds; wall time over the documented driver scope was 0.118026
seconds. Complete waited native CPU was 0.001381 seconds. The new build used
0.232856 waited CPU seconds; the separately rerun compiled cancellation control,
including compilation, used 0.223788 seconds. The job's metadata spans 24 seconds,
including setup and artifact publication; setup and transport CPU were not measured.
Independent artifact readback used 0.010298 CPU seconds. Earlier eight controls
and the rejected attempt retain their own original costs.

This establishes the fixed public primitive result. It does not prove all-f64
equivalence, directly improve model utility, establish the cause of every cached
hidden-state discrepancy, or change the original five-parent native gate. No
production kernel, checkpoint parameter, neural optimizer or graph was changed
or executed by this experiment. The separately owned private single-state
diagnostic and a newly frozen full-graph compatibility experiment are distinct
steps with separate identities and cost records.
