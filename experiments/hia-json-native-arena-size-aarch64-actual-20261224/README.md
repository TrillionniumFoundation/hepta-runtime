# Actual AArch64 decoder-to-size chain

Exact Hepta source 576965f6ca5717d6d445017ef4eb7f196dc506d3 and Runtime 1916eefe96ac1772c427a531b146eef6c2c38e71. The stock AArch64 direct emitter produced separate native decoder and size objects from the exact HIA sources. This is an evidence-only experiment: no ordinary Runtime catalog or dispatch change.

- Actual independent x64 native decoder created 523 fixture records. Existing independent arena materializer accepted 515 exact produced arenas; the pinned Rust Value writer provided 512 ordinary size answers. Three numeric range refusals and eight original integer-only JSON decoder refusals remain explicit.
- Under the original six resource caps both in the actual QEMU host and guest, the AArch64 decoder performed 523 calls. The 515 accepted arena bytes exactly matched the independently materialized x64 source arena before the guest size call. All 515 native size results matched reference answers or explicit numeric refusals. Eight original decoder refusals never invoked the size function.
- Both objects' 194900 text bytes, all 191 CALL26 relocations, and 33 exact function spans are independently reconciled against the linked image. Both complete loaded text regions matched before and after.
- This is actual emulated AArch64 execution, not a physical device run, installed Runtime route, production activation or generalized verifier proof. No change to existing arena checks, tool owners or limits.

Reproduce from the pinned sources with emit_objects.py, make_fixture.py (exact prior x64 decoder and Rust oracle hashes are checked), build_observer.py (official tool hashes pinned), verify_link.py and run_qemu.py. ACTUAL.json records exact source/object/fixture/tool/target outputs.
