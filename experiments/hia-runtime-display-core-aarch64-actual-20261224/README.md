# Actual unified HIA display Core on Linux ARM64 QEMU

Exact previously emitted #666 HIA AArch64 object
705ca31e0300572d0866987a19318a3e383601963944dc352220c491db4a884c
is linked directly to a C observer using the pinned genuine AArch64 GCC and
glibc static library. No source or native HIA output is substituted.
All 46 original function spans, 56 CALL26 relocations (33 internal, 23
abort), and all 27,516 linked text bytes after relocation restoration are
independently checked. All nonrelocation bytes match; linked image
has no RWX segment or executable stack. Three local builds were byte-identical.

Two fresh exact executable QEMU runs each completed **9,728 actual native
calls over 512 synthetic cases**. The fixture is generated from the exact
prior stock Rust index/display reference libraries plus the exact prior native
window planner (already independently checked against Rust strings in #663).
Each run verifies full loaded HIA linked text against the executable bytes
before and after, and 1,024 short output capacities leave output untouched.
The six original host+guest numeric resource limits are independently read
back before starting the calls; zero stderr, exit 0. This is emulated
AArch64 execution on x86-64, not a physical ARM64 board, Mac, Android,
Windows, installed route or whole-machine safety proof.

Reproduction after recreating exact previous #658/#661/#663 reference
libraries and #666 native object, with the matching official toolchain:

    python -B make_fixture.py DISPLAY_REF_SO INDEX_REF_SO WINDOW_SO FIXTURE
    python -B build_observer.py TOOL_ROOT observer.c EXACT_A64_OBJECT OBSERVER
    python -B verify_link.py EXACT_A64_OBJECT OBSERVER LINK_JSON
    python -B run_qemu.py QEMU OBSERVER FIXTURE LINK_JSON ACTUAL_JSON

The candidate's mixed nominal export limitation from #666 is unchanged:
a static observer is a test, not a public export contract or deployment.
