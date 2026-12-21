# Fixed Q147 row constructor: V2 observation window (SOURCE ONLY)

This is a separately frozen qualification request. It has not been executed. The prior V1 run remains FAILED and is retained in runtime commit da9d379817a41ac68d8f940b1544cc6ebbb26ca3.

V1 completed one reference and one target call. Its full 12,352-byte output/canary frame matched exactly, and return was zero, but MXCSR changed from 0x1f80 to 0x1fa0. That observation window included host file metadata, durable logging and timing. The saved evidence does not identify which operation set the 0x20 sticky precision flag. No new getter probe has been run.

V2 retains complete per-call MXCSR equality and original-state restoration. It moves all files/stat/logs, clocks and argument construction outside the before/target/after window. Target timings are explicitly observation-envelope timings, including fenv setup/reads/restoration, rather than isolated kernel timings.

The actual 38,432-byte ELF (SHA-256 02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739) is reused without generation, assembly, verification, emission or linking. The full saved p00 reference is reused without numerical recalculation. The new request permits 35 independent references and 36 target calls; if complete, cumulative counts including V1 are 36 references and 37 targets. All 36 cases and target/source bytes retain the original identity.

The 124-member private preparation archive and all original V1 failure evidence are independently retained in Library. FINAL_READY, the scoped protocol and full request identify the exact source, host pins and limits. Root review and a distinct explicit admission are required before one execution. This commit makes no native-pass, complete-planner, model-quality, live-MCP or production-admission claim.
