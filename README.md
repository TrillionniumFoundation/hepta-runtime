# Original 70ff phase cost data reader

This isolated evidence workflow only downloads the fixed 66,637,240-byte artifact 16822537203 from the original failed run 49418260662. It verifies the full SHA-256 and Git blob, then recovers exactly 36 original phase reports and 17 original reference-worker reports with fixed sizes, CRCs, and modes. It executes no native images, product code, subprocesses, Worker requests, or qualification.

The timing projection preserves scalar values from the original JSON and records their full JSON paths. Nested timing fields are not automatically summed. All 53 complete original report byte strings are preserved in a new lossless transport ZIP; this is a container for existing data, not newly generated product evidence.

Actions has contents write solely for fixed POST /git/blobs followed by full-byte GET readback of four allowlisted data outputs. The script cannot create commits or refs and does not expose credentials to subprocesses or logs. The original cold 180-second failure, cleanup bounds, and qualification remain unchanged. The original readonly reader result e986e81cdcbba99d570f3f3b7ada410f13018b57 and complete log bcaa1f68f7fdbfff4e190a2a000958017afaf208 already retain the earlier selected originals.
