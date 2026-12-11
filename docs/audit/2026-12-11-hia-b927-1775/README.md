# Runtime b927 / Hepta 1775: retained joint qualification

This directory records the **original common and audited GitHub Actions runs** for Runtime `b927111f0c2086d5c7a2ac2ff8b10b9d35732b1f` and Hepta `1775befa43cdb540e5083e4201cb906ad9ad28e8`. It does not alter the candidate source.

The original reports bind both repositories before and after execution to the same commits and trees. Common passes all 10 checks; audited passes all 18. Both report no cleanup errors. Both independently pass the original cold replay at the unchanged 180-second qualification limit and 3-second cleanup limit. The exact cold durations, report hashes, source bindings, stage outcomes and GitHub artifact references are retained in [qualification.json](qualification.json).

The audited run preserves the object-only control: native selfhost output matches the public CLI object and executes all 256 u8 inputs. It also exercises the operator-selected `selfhost-scalar-shared-v1` profile through actual stdio MCP and loopback OpenSSH. That shared profile makes 33 tool calls, binds the actual object and final shared-image bytes to five proof obligations, and retains the original independent proof result across replay. Evaluation and adoption return `E_HIA_EXECUTION_PROFILE`; execution of the generated shared program is not claimed by this integration.

The five retained SMT queries are byte-for-byte reconstructed from complete `hia_read` responses in the original audited artifact, with two identical complete reads per query. Their hashes and original solver results are in the JSON. This evidence-retention operation did not rerun the solver.

The original helper-contract gate passes 49 tests with all features and 49 without default features. Its exact job and original successful result lines are retained. **Complete Runtime exact-source and prospective-merge CI is still pending at this snapshot**; its run and job IDs are provided rather than treating the joint subset as full qualification.

Full original ZIP archives and reports remain in their linked GitHub Actions artifacts and the audit evidence directory. This small public snapshot contains source-bound summaries and actual SMT queries, not a fresh qualification of its own evidence-only commit. The older 677/890 fresh-Agent experiment is separate evidence and is not relabelled for this newer pair. No production profile was changed.
