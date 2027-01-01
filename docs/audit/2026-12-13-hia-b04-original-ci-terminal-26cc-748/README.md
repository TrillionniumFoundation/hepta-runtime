# B04 original CI terminal reconciliation

All six original workflows for runtime 26cc completed successfully on their first attempts. No qualification job was restarted. The original full jobs completed all 26 prospective and 30 exact-source steps successfully. Each job records 2,740 passed / 46 skipped with all features and 2,695 passed / 34 skipped without default features. Skips remain skips.

Exact source 26cc5c6bd983fe8ddcf3f8711393aa16fe6a0e98, prospective merge 157ef45daba67bd6598410542501ec28591ce2d8, and actual merged main 13867ae583a924c8b969216fb89fe423967b6cda share tree 4737c98962f9c438a36a392256dca39df3825a44. The actual merge, with parents 7f0d and 26cc, was published at 2026-12-13T06:46:24Z. Hepta remains pinned to 7486880f39d0b422bf724475ac9d61ed9ebdc82b.

Both original decoded full logs and their SHA256 hashes are retained. qualification.json contains the six original run metadata, original job steps, and Git commit records for all three identical trees. Earlier joint snapshot 14c570f68b3aaeda7abba3c66abd166118ca1276 is unchanged, including its then-accurate full-CI-pending status. Its actual native/MCP/helper/source-integrity evidence is supplemented by this final-status snapshot. No evidence is transferred to B11 or later source.

Original full run: https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48899184395

Merged PR: https://github.com/TrillionniumFoundation/hepta-runtime/pull/452
