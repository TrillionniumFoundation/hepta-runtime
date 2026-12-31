# Repeated compiler capture custody

`CurrentServiceCompilerV2.capture` now retains one original `PhysicalFile` per
absolute path. Repeated references perform that original capture's full byte
read and before/after identity checks before returning it. They do not append
another independently rebound capture. The complete retained-file pass still
checks every original physical identity, and every product tree, compiler
source, loaded module and custody check remains in place.

Different ordinary paths keep separate identities, even when their bytes are
equal. Symlink and hardlink aliases still fail the existing single-link reader.
A changed inode, changed contents, changed stamp or incomplete read fails;
neither a failed initial capture nor a failed repeated capture replaces the
original identity.

The controlled file-lifecycle comparison uses 129 calls against one unchanged
ordinary file. Before this change it retained 129 entries and reread that same
file 129 times in one retained pass. The current implementation still makes
129 fresh reads for those 129 calls, retains one entry, and rereads it once in
the next retained pass. This is an operation-count observation, not a native
compiler throughput result or qualification of emitted code.

## Source binding

This source successor uses integration base Runtime
`98a71acae3f0b0aa2499ee3497332732828aaf5f`, tree
`dc3a7e5a8f6a8160b1af093f7d7b4ca8e687ad22`. Its original bound predecessor is
`2f35060acd31b9b3822a9a13297a219a4e910801`, tree
`8c2ab5107001bb7a9d51b575e5a270d69203f6f7`. All 3345 bound source bytes and
modes match that predecessor, when the required original documentary input is
provided. `INPUTS.json` pins the two changed
files: the compiler adapter and its source controls. `BASELINE.json` pins the
complete eight retained predecessors. The new domain contains the preceding
3345 sources and sixteen author, control, manifest and retained-source files,
for 3361 bound sources. The complete 618-leaf native directory is unchanged
except for separately derived source metadata.

`integrate_source.py --source hia --check` replays the full new binding. Both
the source map and source binding have byte-exact inverses to the complete
predecessor. The original source owner changes only its explicit map pin.
The preparation reader changes only by adding the exact new binding/map/owner
tuple; all previous profiles and function bodies remain unchanged.

Before deriving outputs, the author captures every unchanged member of the
original bound source domain and verifies its original byte pin. Before the
original owner admission, it captures the complete current bound domain,
including newly generated map and owner sources. Reusing a path preserves its
first physical identity and exact bytes. The final full capture pass rejects
content, inode or mode changes after the original owner check, including in
unchanged non-native Python sources.
`CURRENT_NATIVE_README.md` retains the later clarification that the 136-name
declaration domain is a historical migration target. That clarification stays
in the current generated README; the exact earlier README belongs only to the
predecessor replay.

The public `qualification/public_hia_worker_v1/summary.json` is a documentary
derivative. The original owner still requires its original 39682-byte input,
SHA-256 `f6aff61621faa573436e93a18b44c6b570bd1219175c0fc070a44bc9a4b6afcc`.
This author does not change that digest, accept the derivative in its place,
or restore private text into the public repository. Authorized original bytes
may be supplied in an independent private source view. Their bytes can be
authenticated through the repository's existing publication-state checker;
doing so recovers neither old inode custody nor original execution. A public
checkout without this original input still fails the original source boundary.

`--materialize-predecessor <fresh absolute directory>` reconstructs the full
physical 3345-source predecessor and runs its unmodified source-closure
author. It checks all native leaves, modes and their original Git subtree.
Historical source and execution records retain their original subjects.

## Validation scope

The seven new lifecycle controls join the original 26 source controls. They
cover repeated fresh reads, content drift on the same inode, identical bytes
at a replacement inode, different ordinary paths, link aliases, changed read
bytes despite a stable observed stamp, and failure before identity retention.
The seventeen source-successor controls additionally check complete inverses,
physical modes, metadata drift, namespace changes after admission, unchanged
bound-source mutations after the owner check and the original predecessor replay.

These are source and custody controls. They do not execute a native compiler,
raise an original budget, select another execution mechanism, qualify a new
Runtime binary, activate a route, or transfer a historical native result. All
existing qualification and activation flags remain false. Native integration
and installed acceptance must record their actual final source pair.
