# Compare the complete serialized packing source relation

The first OS readback on Runtime `f5cf6fafabdd3355f4145bb950c7a80f2ac85ebc`
reached the complete packing source reader, then rejected the original producer
JSON. The in-memory deriver uses tuples for each edit pair; the producer writes
those pairs as JSON arrays. Direct Python equality therefore rejected exact
serialized evidence after the complete executed source bytes had matched.

The successor changes only that relation comparison to canonical JSON with
sorted keys, exact scalar values, and `allow_nan=False`. It still compares every
complete edit string, order, original/current source pin, and inverse flag.
Boolean values cannot be replaced by equal Python integers. The exact old
17,376-byte reader is restored by the recorded one-context inverse in the new
control; its SHA256 remains
`f5b8780cf6a1b9d07746912b8c72e55a40e9f635152b781142d6a13c28cc9217`.

The new controls exercise both complete original qualifier bodies through the
actual JSON serialization boundary, reject reordered/changed/missing edits,
reject boolean-to-integer substitution, and independently reject changed
executed source bytes. Together with the original mutation and kernel reader
controls, all 19 source controls pass with zero skips, expected failures, or
native entries.

The original OS attempt is retained at
`ai395:/home/qq/hia-current-service-a205-v2/authority-os-f5cf6faf-03b2-r1`,
job `1a288f93cd0-774e-5276`. Its 67.5067-second failure is not relabeled. Its
complete `actual-os.stderr` is 2,197 bytes, SHA256
`a1c3246784cf6d767b7fc24550bb93f44b375c6a12ba61140e62ac0f8c61ae76`.
The separately completed packing R4 remains unchanged: job
`1a288ecac25-774e-51e5`, complete qualification SHA256
`f816bbb684dfe4ec92df72fa6618a4c2511673df60d9cd08c605ca577c06ef95`.
This source-only reader fix adds no native qualification and changes no native
test body, budget, producer, image, or default route.
