# Read-only cost attribution for the original Runtime dependency gate

The original Runtime Native prepare job 145057112924/run47337674991 was cancelled
at its unchanged 15-minute bound after the original full cold gate passed
(172.850476195/180 seconds) and nine fixed parallel recipes completed. It has no
terminal aggregate PASS. The older input-overlap a32 run47195975803 was also
cancelled; that failure is retained and its source is not silently merged into
the active product pair.

This independent once-only data observer invokes precisely the full original
0a7727 scripts/hia_native_build.py check_dependency function on its original
d3e2c901 compiler checkout three times. It validates the complete source tuples,
reader Git blob, all unchanged reader results and terminal reader bytes. The
third sample captures all cProfile rows and caller counts; it is instrumented
cost attribution, not an uninstrumented timing result or performance claim.

No module, compiler, native ELF, benchmark, MCP operation or model is executed.
Only the original ordinary Git/read/hash source admission runs. This observer
does not change any original source, reader, input identity, 15-minute gate or
cold180+3 budget, and does not reclassify any failed gate. Any future optimization
requires separate complete source review and actual original qualification.
