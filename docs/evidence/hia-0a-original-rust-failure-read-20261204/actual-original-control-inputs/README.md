# Two original native lifecycle input frames

These bytes belong to the failed original Runtime 0a7727ea05da105dc13269b87c437d8f38c682f3 / Hepta c3796719e1a57028d33ae3de28a67a39c14466d1 campaign: run 47337595887, job 145072906649, artifact 15857842852.

The separately frozen read-only source 28a3c595e98884a7b70e00d2a7a26622c6d57f48 ran successfully once in [47377545801](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47377545801), job 145196534792. It checked the complete original 3013470386-byte archive and SHA256 63acacaca4ccc34015141e8eaaf940503d960c6c0845ff6d1bfa3cb8b8c81160, then opened only the two exact already-pinned stdin members.

The exported artifact 15863377598 is retained here: 304847-byte ZIP, SHA256 487c74d664cf3c8fb5c4bbf0a45a230e4afc2caa5726d23690041a694a3d0c0d. All five members were independently read with CRC, SHA256 and Git blob identity checks. Its 7908-entry directory confirms that no other member bytes were opened by this follow-up reader. This selection does not reopen or execute source/executable members of the original archive.

The original input frames are binary data, not reserialized JSON:

| Original input | Format | Bytes | SHA256 |
| --- | --- | ---: | --- |
| native-control-1.stdin | HIAJOBQ1 | 310 | b35dd2c7134650396a165bf9ea9c386ccf7cfc9c081a7f83459f308296b931f0 |
| native-control-2.stdin | HIAJCQ02 | 508989 | 169081c308474b233742cadf7c2da255411dba7871880114e2e012675a5031c4 |

The finite pure-data packet review confirms exact frame lengths and complete EOF. Both frames bind the same original job, unit, directory and request digest. The cancellation frame also contains the complete 321288-byte worker-prepare and 187327-byte job-receipt images; both digests match the original installed binding and retained ordinary-depot member identities. Those embedded images were hashed as inert input bytes and were not executed by either reader.

This excludes an input-frame mismatch or mixed cancellation-helper identity in these specific records. It does not explain the original missing starter identity, establish that the original Worker completed, or turn cancellation exit 65 into confirmed cleanup. The original 137 same-request accepted responses and HOLD reports remain unchanged. No original business job was replayed and no native, MCP or SSH operation was executed by this readback.
