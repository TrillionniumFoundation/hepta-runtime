# Bind admitted tracked source to the tar's exact snapshot

The earlier transport producer read all tracked Git bytes before taking the payload snapshot. It did not explicitly join these two full captures. A stable replacement between them could therefore let the producer report transport success even though its source manifest and tar differed. The receiving original source/Git reader still had to reject that mismatch; transport success was never product qualification.

The narrow change preserves every original source check, full ZIP CRC read, tar member read and terminal snapshot. Before archiving, it now requires the fixed two source tuples and all captured tracked file bytes, SHA256, POSIX mode and all nine physical fields to equal the exact snapshot used by the archive. It introduces no hash-result cache, weakened identity check, deadline extension, new credential, native execution or model call. Original source and target paths are not mutated by this check.

Actual finite local controls: all 16 earlier methods remain unchanged; nine additional real-file/identity controls pass, 25/25 in 0.014 seconds. These fixtures are explicitly not a full Git or product qualification. Independent source review of both complete files found no new blocking issue and did not substitute for executed controls.

The complete retained source manifest (20249587 bytes, SHA256 c7a2cf07bf0c6414558859c5e2658b10171955d17e7c59ebdd4ec39d29abe3c9) and payload inventory (18784616 bytes, SHA256 6bb00f05fa758dc7484d6d86dea4e7f5e2e81a130e645f60b9daa2e340922835) from original artifact 15848378444 were also parsed with exact Python integers. The new join admitted all 38577 tracked rows. This is an actual cross-check of the retained capture relation; it is not a claim about the current remote filesystem or any product execution.

The earlier original producer run, original failed metadata observer, five-part readback and all original common task identities are unchanged. This source-only evidence branch is not a new transport run and does not alter the active Runtime 0a7727 / Hepta c379 campaign.
