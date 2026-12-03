# Cargo cache aliases and the independent inspection image

The first source61 image observer stopped before its Cargo command because it incorrectly required one hard link for an existing mutable Cargo cache output. Original H job `1a23e194b4f-e37d-6b08` and its HOLD report `eaea08b3ceaaef07aa1fdc758798265a44a459b44305645a14eb1bc73d101416` remain unchanged.

A separate metadata-only read `1a23e1c0706-e37d-6b1d` found exactly two names for the same owned, regular, executable inode: debug/codex-maintenance-inspect and debug/deps/codex_maintenance_inspect-0ea1d074092fe8a6. Both names account for the complete link count; there is no symlink or unknown external name. The read did not execute or alter those bytes.

The revised observer admits one cache name, or exactly those two normally shaped names in the original owned cache directories. It opens with O_NOFOLLOW, reads the entire bounded file, verifies descriptor, pathname and every link before and after, and rejects unlocated links, unexpected names, writable group/other modes, unsafe directories and mutations. The later frozen ELF remains a distinct 0500 file with link count one and complete independent byte readback. No source, Cargo argument, compiler budget, inspector memory/output cap or model budget changes.

All nine filesystem controls passed in H job `1a23e1e6cf6-e37d-6b29`, 0.357525449 s owned work and 0.001278642 s cleanup under the original 60+3 control limit. The controls include actual normal hard links, third/external/unexpected links, a symlink, writable mode, identity mutation during reading, and the independent one-link frozen copy. Full controls REPORT SHA256: `8fab262c8cb2d2dd087258cd10a6f2b948f9cb27193b7032a7aac16187dc7a49`.

The new original Cargo build is prepared separately and has not run at this checkpoint. The source remains the complete 61-path candidate `ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70`. There are zero model generation and input-count requests.
