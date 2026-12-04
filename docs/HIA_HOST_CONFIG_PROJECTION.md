# Installed Host configuration projection

Operation 18 of HRCFGQ01 reads one exact configured Host from the existing immutable installed arena. It does not reparse the raw configuration or reload the configuration file.

The request has a 64-byte header: magic, operation 18, exact payload length, three zeros, UTF-8 Host-name length, and one zero, followed by the decoded Host name. A successful HRCFGM01 response contains a 64-byte HHCFT001 header and the exact SSH target and remote state path bytes. The eight inner words are magic, platform, execution mode, allow_execute, target length, remote path length, owner-lock token, and legacy-lock token.

The two lock values are the original nonzero opaque resource tokens. They are neither raw kernel file descriptors nor arithmetic encodings of them. Only the original descriptor registry may resolve the pair. Queries never acquire, close, replace, or transfer the parent locks.

Host fields use the original 64-byte arena nodes. The name lookup returns the first-child table offset. Fields 3, 4, 5, 6, and 7 are execution mode, SSH target, platform, remote state path, and allow_execute. The current native_jobs extension appends physical field 20; physical fields 1 through 19 remain unchanged.

An unknown Host returns private status 2 with no body; it does not authorize execution. A disabled installed owner returns status 1, private diagnostic 0, and the complete original business error. Existing queries 6 and 7 retain their original diagnostic 9. These distinct internal records are checked exactly.

The complete original owner is retained through an exact source inverse, including queries 0 through 17. Operation 17 returns the unchanged first administrator file bytes and its original token pair, without a new cumulative input quota.

Qualification executed the full original 19-field configuration graph and the current 20-field JSON, validation and identity leaves. Each of the three actual-process profiles performed 47 complete original Rust Host comparisons, 202 malformed-query refusals and 260 queries through seven native ELF processes. Profiles retain complete raw configuration captures larger than 33 MiB, output growth, file mutation, directory replacement, competing lock refusal, EOF release, and reinstallation. Both Some and None native_jobs configurations were installed in the current profile.

This component qualifies configuration custody and lookup. Public Host business execution, remote helper installation and operating-system-specific effects remain separate components.
