# Original d749 / 2a CI cold failures

Both original jobs used the same frozen source pair and catalogs:

- Hepta commit 2a03549ad6e9a6bf616a182b3888d10bdb2e134b, tree b18e30cf14f211b24b94ae4122ca40c3ac5132d8.
- Runtime commit d7498afe6257cdd4f70a0eaf382f8f442e77d526, tree c8adf235f449e7dee1be086ab6abdc12c145c117.
- Native and Runtime catalog: 233965 bytes, SHA-256 bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26.
- Deployment catalog: 233059 bytes, SHA-256 227a37f5d73133b98fec398a9d6f1b46a0f9adb4c25c5664d25540bdbd3498d2.

The first observed native failure in each retained artifact is the original
180-second cold qualification timeout after successful seven-stage source
construction. The outer native-owner call returned 74 before its 756-second
observer limit; the original inner owner records return 124 and status 2.
The original workflow outcomes remain failures. This evidence branch does
not change the product candidate, its limits or the historical F/D gate.

## Complete original observations

| Item | Native-only installed campaign | Common Rust/native campaign |
| --- | --- | --- |
| Workflow run | 47305132264 | 47305035909 |
| Failed job | 144946081922 | 144961241879 |
| Artifact | 15825828317 | 15827984877 |
| Complete ZIP bytes | 230619492 | 338462961 |
| Complete ZIP SHA-256 | e47a412abbf9c20a801f14a03ead72d8c6d8985ddb8f45b1e2a679a9dbbdb21a | 6e74c97ba0fc77e96c865c46780a1fe9516ab4e66f6b8bd866cb3100dee88715 |
| Members, all CRC and SHA-256 read | 2091 | 2262 |
| Uncompressed bytes, all read | 954979904 | 1406747687 |
| Inner work through cleanup start | 180003155103 ns | 180003317336 ns |
| Cleanup interval | 34455458 ns | 41272171 ns |
| Original cleanup | ECHILD, zero children, leader reaped, complete | ECHILD, zero children, leader reaped, complete |
| Phase journals present | 27 | 36 |
| Complete phase archive byte inventories | 24 | 33 |
| Their declared nodes | 189930 | 367652 |
| Required full domain | 60 phases / 479882 nodes / 14 checks | 60 phases / 479882 nodes / 14 checks |

Every retained phase archive member was completely read and matched to the
corresponding original external phase file, with its original plan hash and
node declaration. These counts describe retained complete byte inventories.
They do not turn those phases into newly qualified native phases, prove
journal semantics, or establish a performance cause.

All seven original construction-stage success receipts bind their complete
original journals. Both artifacts retain all 1898 authority source files;
all 1897 source-contract hashes match the full source bytes. The native
contract is 371573 bytes with SHA-256
e689bb771b065bae1fe5c1eeeb402b0f515bb2dc1bd3cd73523c485bf523ae9e.
B1/B2/B3 are equal in each original artifact. Thus the earlier frozen-contract
mismatch is not the reproduced cause in these two jobs.

## Fresh Rust release within the common campaign

The original common report records one passed check:
complete_same_source_private_rust_release_admitted. Its source is exactly
d749, and its retained manifest identifies the same source tree.

The original admitted tar pin is 11039252 bytes,
c1577dbe37b9da36b9ac3226ecf585d9fea89cff342a4b36245e8677a0743601.
The manifest is 21401 bytes,
09b124858c15d6dc037ac0a61cab0c04adffa06fc681f695c227fd4a577917dd.
This readback separately verifies every byte of all 117 extracted release
files retained in this failed-job ZIP against that original admission,
including the actual Runtime and jobctl binaries. It also checks the complete
12541677-byte source inventory against the original report, the original
download pins, and both complete native-child output streams.

The tar itself is not reconstructed or executed by this observer. Independent
full original release admission is retained in Hepta evidence commit
9e9bf40f5760c5f6a61b1e2f65014a1815ecba82. Passing release admission does not
make the common campaign pass: its only subsequent native command failed.

## MCP boundary

Both native acceptance reports retain an empty transport_sessions array and
only the first public-default-and-false command. No successful lifecycle
output is assigned by these readers. These failed jobs do not qualify the
11 MCP calls, adoption, rollback or cold recovery. The separate successful
AI395 native chain is a different original observation; it does not replace
either CI outcome.

## Observer source and capture history

The two complete observer sources, the three exact unchanged Hepta source
format references, both complete member inventories, both detailed reports,
and complete original public job logs are included here. Each inspector was
frozen as a Git blob and fully read back before its artifact scan. Their
successful local read intervals were 4.482328158 and 6.665656847 seconds.

The temporary executor was lost after an earlier complete download of the
native-only artifact. The original artifact was obtained again with the same
full ZIP hash after its expired signed download URL returned HTTP 403.
Only the authorized artifact download URL was renewed. No remote native job
was replayed, no ROG fallback job was launched, and no budget was increased.

Fresh local copies initially lost trailing newlines during transfer. The
source-pin check failed before either inspector started. The first copy
repair restored the three format references but still failed the inspector
Git-blob check. The final repair restored its original final newline; all
four complete Git blobs then matched. The original artifact bytes and CI
results were unchanged. LOCAL-SOURCE-COPY-REPAIR.json and CAPTURE.json retain
these failures and the final exact checks. Credential-bearing signed URLs
are deliberately excluded from this public capture record.

The source-only scanners never execute retained native or Rust images,
import the referenced Hepta helpers, create replacement success receipts, or
rerun either workflow. The common failure still needs a real candidate that
satisfies the original full cold domain and budget, followed by the actual
installed MCP lifecycle.

Original jobs:
https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47305132264/job/144946081922
https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47305035909/job/144961241879
