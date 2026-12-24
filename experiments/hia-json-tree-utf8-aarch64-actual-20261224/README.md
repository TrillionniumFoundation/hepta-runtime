# Actual bounded HIA JSON tree and UTF-8 on Linux AArch64

The exact #679 HIA UTF8 tree source is directly emitted to AArch64
ELF (stock Linux A64 backend), independently statically linked to
the genuine AArch64 glibc observer. All 19 original function spans,
29 CALL26 relocations (19 internal, 10 abort), complete 27,432 HIA
text bytes and loaded text before/after verified. Rebuilt observer
identical. Two fresh Linux A64 QEMU guests each ran 1,045 actual native
calls, including 379 actual invalid packet/string refusals; all
expected results from exact #679 original Rust Value and UTF8 references
or explicit malformed negative inputs. Maximum packet 1 MiB included.
The actual input remains unchanged. Original six host+guest numeric caps
verified before every guest campaign; zero stderr, exit zero.

This is emulated AArch64 on x86-64; not physical ARM64, not native ARM
runtime installation, not general JSON text parsing, floating point or
whole-machine safety proof.

Reproduce in a separate output directory using exact #679 HIA source
and stock Rust reference output, matching pinned A64 toolchain.

    python -B emit_object.py HEPTA JSON_TREE_UTF8_SOURCE OBJECT
    python -B make_fixture.py EXACT_RUST_REFERENCE_SO FIXTURES
    python -B build_observer.py TOOL_ROOT observer.c OBJECT OBSERVER
    python -B verify_link.py OBJECT OBSERVER LINK_JSON
    python -B run_qemu.py QEMU OBSERVER FIXTURES LINK_JSON ACTUAL_JSON

No production changes.
