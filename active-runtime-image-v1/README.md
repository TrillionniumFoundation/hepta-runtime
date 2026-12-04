# Active Runtime image and candidate source observation

This packet records a bounded, read-only observation of the existing Mac
controller. It does not deploy the candidate, restart a service, run the
observed Runtime binary, or qualify a native Worker.

The original operator job is `1a2434b3696-e37d-be07`. It completed with exit
status 0 and retained all 2,322 stdout bytes and zero stderr bytes. The probe
observed PID 58237 with the same process start identity before and after the
read. The `current` selector also retained its complete observed identity.

The backing executable is 17,135,680 bytes, SHA-256
`ab55d57ae179ef06badb39e1c4e0f51474b54311e8805787e8823ed5c05d0741`.
Its complete descriptor read and a separate `file_info` call agree on the
digest and physical identity. The process's `lsof` text vnode has the same
device, inode, size, and exact physical pathname. This observes the backing
file; it does not read or attest every executable memory page.

The complete 59,857-byte release manifest has SHA-256
`bf6cfcc683f242345a09d3db0637fa064a4c7786e449ba582457273b04170a2c`.
Its Runtime artifact digest matches the complete observed executable. It
declares base commit `09464736e815940ee4c5bf91d36f6c84a3faee2c`, tree
`47d589e794d4cba3104b477af2ee752330231753`, and 521 source-file hashes.
The base commit is present in Git. This packet does not retrieve the complete
521 source files or the original build receipt, so the base commit is not
promoted to an independently verified complete build source revision.

The live `process_list_page` call for ROG returned a pending cursor and then
refused continuation with `durable inventory source entry bound exceeded`.
The manifest's hash for `src/mcp/runtime/jobs_inventory_source.rs` exactly
matches the whole file on main `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`.
That implementation contains the reported guard. Candidate Runtime
`01ab246fa19ce190db2969c1956d425c265bbbcc` has a different full file, with
the old directory-entry guard removed and JSON receipt filtering before row
admission. The active image is not that candidate.

The original failed `file_info` through the `current` symlink is retained.
The read-only probe resolved only that exact observed installation selector,
required its referent to remain inside the runtime installation root, and
opened the regular physical executable without following a final symlink.
It never changes installation files, permissions, services, or task records.

`read_observations.py` reads only retained data and checks the complete original
stdout, terminal status, selector and process observations, independent file
identity, text vnode, release-manifest digest, source comparisons, and the
original pagination refusal. `review.json` preserves the exact scope and
explicitly leaves full loaded-memory and full source-to-build attestation
unproven. `INPUTS.json` identifies the 28 original inputs and first readback.

No broad project requirement is closed solely by this packet. The concrete
result is a measured distinction between the installed image, its manifest,
main, and the current integration candidate.
