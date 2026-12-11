# External checkpoint fixtures

The two checkpoint files are intentionally excluded from version control.
Obtain them from the authorized read-only pocket4 checkpoint evidence before
compiling the qualification package. Do not substitute synthetic files.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| parent_adapter.safetensors | 9572 | 52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73 |
| latest_adapter.safetensors | 9988 | 94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0 |

These are real parent and trained child bytes, rechecked against live pocket4 on
2026-12-11. They are used only to test artifact identity and transactional
publication. Test evaluator decisions and the other semantic contract fields
are fixtures, not scientific quality evidence or production authorization.

The 643,835,514-byte frozen base is not included and exceeds this owner's 64 MiB
artifact bound. The owner in this qualification publishes adapter artifacts.

Current schema v2 also requires the complete frozen-base digest:
`9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204`.
This covers the entire base file, including scorer and ACT weights, not only the encoder.
The host verification is recorded in the frozen-base qualification; the 643 MB file is not an owner test input or a published artifact.
