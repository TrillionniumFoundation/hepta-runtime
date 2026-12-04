# Original public input artifact readback and bounded transfer

The already successful transport run 47350523520 produced artifact 15848378444:
1,120,147,705 ZIP bytes, SHA256
4a5e994e4a95c9e7172d2c7bc290cd1497e62b55d9a5c1e7b223183acdd2e3aa.
The connector accepts individual artifact downloads only up to 536,870,912 bytes.
This separate one-shot observer therefore reads that exact existing original
artifact once and preserves five ordered ZIP byte parts of at most 256 MiB.

The original capture is not rerun. All original ZIP bytes/CRCs, every inner tar
member byte/mode, both source inventories and tracked Git blobs are independently
read before splitting. Reassembling the five exact parts must reproduce the
original complete ZIP count and SHA256. Metadata remain original raw JSON,
including exact nanosecond integers. The finite synthetic file controls grant
no actual-source or product qualification.

The workflow token is used only for the fixed GitHub artifact API request. Its
redirect is fetched separately without the Authorization header. No token,
signed download URL, operator credential, home directory, machine archive,
native execution or model request is retained or performed. This fixed branch
has one push trigger and no schedule. Neither Runtime0a/Heptac379, fresh release,
active common campaign nor any original product budget is changed.
