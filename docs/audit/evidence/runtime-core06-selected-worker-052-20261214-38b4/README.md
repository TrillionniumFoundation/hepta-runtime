# Runtime 052: original selected Worker lifecycle evidence

This capsule preserves a bounded, actual Rust MCP stdio → existing localhost SSH → installed native Worker lifecycle. Its Runtime source is commit `05205a89d99cfd6686a15e7e82f83e817a2c354a`, tree `cde1371d0814e37068e389c91b139fe809ff8ae3`, compiled with the explicit `c703-native-v1` contract. No production configuration was changed.

## Actual outcomes

The original lifecycle attempt remains **HOLD / failed / exit 1**. Three installed Worker children completed before the independent test client mishandled a valid typed terminal refusal. The first continuation also remains **HOLD / failed / exit 1**: its read-only prefix incorrectly assumed ledger insertion order and made zero MCP calls. These original results are unchanged.

The second continuation is **PASS / succeeded / exit 0**, original durable job `1a271e602db-10ced-156db`. It revalidated all eight retained prefix calls and their original artifacts without resending them, then issued three previously unissued suffix calls. Its 289 checks are recorded assertions in this bounded qualification.

Four distinct native Worker children actually completed. The exercised routes were manifest discovery, artifact creation, and artifact reading. The unread-ACK case recorded `terminal_existed_before_disconnect=false`; after the isolated controller restarted, 26 observations followed the same original request owner to completion. No replacement job was allocated.

The actual observations cover complete selected installation inventory and sealed entry capture; the exact original admitted stdin bytes passed through a sealed descriptor; durable original-owner and native lease binding before the sole launch; same-key changed-body refusal; old-owner observation after the next selection's manifest disappeared; observation after new execution/write permissions were revoked, with new admission refused; and refusal of a different controller namespace using the old authority. The original 120-second call budget remained unchanged.

The 5,378-file source map and 672-file / 130-directory installation inventory were unchanged. The native ledger ended at sequence 11 with five BOUND rows: one preserved earlier pre-spawn failure and the four successful children.

## Scope that remains open

This is local development qualification. It does not establish the official protocol gate, a complete eleven-tool Worker campaign, four-profile Rust test qualification, production activation, arbitrary namespace migration, or absolute safety.

These 052 jobs have no later cgroup origin capture. A completed direct child does not prove whole-process-tree quiescence. **No lease was released and no release directory was deleted.** The exactly-once observation claim is limited to the same persistent controller namespace.

The archive preserves the parent four-profile targeted run: both default configurations passed; explicit c703 all-features had 36 real failures from tests that assumed the other catalog; c703 no-default did not run. Later test corrections have separate source identity and do not overwrite that result.

Runtime 052, the original c703 installed supplier, the ce8 fixed helper, and the native HIA ledger image retain separate identities. No qualification is transferred between those sources.

## Exact originals and reconstruction

- `SUMMARY.json` is the unchanged successful continuation summary.
- `PUBLICATION.json` records source, binary, supplier, attempt, and archive identities.
- `MEMBERS.json` lists all 306 original regular files with names, modes, sizes, and SHA-256 values.
- `ARCHIVE_RESULT.json` and `ARCHIVE_TERMINAL.json` are the archival operation's original result and authoritative terminal.
- `archive/part-0000.b64` through `archive/part-0024.b64` losslessly encode the complete tar.xz.

The archive is **889,648 bytes**, SHA-256 `edb2bef148815f5d00692e93eeff681d417675f1195bd4600999f4e9de7a8e34`. Its **306 members contain 24,376,860 original bytes**. Every member was read back with exact name, mode, size, and SHA verification. Full original request, started, exit-witness, exit, and child records for all four successful jobs are included.

Tar metadata normalizes uid/gid, user/group names, and timestamps; original regular-file modes and all file bytes are retained. The full Runtime executable and 335-MB installed package are explicitly excluded; their exact retained identities are recorded. This is an evidence capsule, not an installation package.

Base64-decode the 25 parts in numerical order, concatenate their decoded bytes, and verify the full archive size and SHA before inspecting the tar. Both encoded and decoded part checksums are recorded. Reconstructing and checking these originals requires no native execution, solver invocation, or business replay.
