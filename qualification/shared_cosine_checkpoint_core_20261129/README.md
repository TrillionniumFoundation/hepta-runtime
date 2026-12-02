# Fixed shared-head checkpoint byte primitive

This module reuses the ZIP member, CRC, opaque-byte-preservation and transpose implementation from the qualified full-checkpoint writer in hepta-runtime commit `404a500be758e237387db6816f2a10c0d5eeec2c`, file `qualification/shared_cosine_compiler_20261129/src/checkpoint_writer.rs`.

The public transformation fixes the original extent at 3,286,207 bytes, the one shared-head storage at offset 2,493,568 and its size at 98,304 bytes. It updates the stored payload and its applicable local, central and descriptor CRC fields, then checks the resulting ZIP view and every byte outside those declared ranges. The transpose retains the exact F32 word bytes.

**This module authenticates neither an arbitrary parent nor a caller's authority.** Its Runtime caller must first authenticate one of the three permitted whole originals, obtain the selected head from its own complete compiler proposal, and recheck the exact represented F32 radius. The original offline writer remains frozen and retains those checks. No generic pickle execution or model-session support is added.

The isolated crate exists to validate the shared byte primitive before Runtime integration. It has no file I/O, subprocess, model forward, gradient, training, publication or adoption operation. Root Cargo.toml and Cargo.lock are unchanged. Runtime can include the same source under its already present serde_json dependency; no new root dependency is needed.

Tests reuse the original small binary-format fixtures, cover all five descriptor forms and preserve the exact inverse. They contain no actual checkpoint and do not substitute for #198's three-parent framework loading evidence. Actual full-checkpoint MCP ownership/publication/recovery remains a separate subsequent gate.
