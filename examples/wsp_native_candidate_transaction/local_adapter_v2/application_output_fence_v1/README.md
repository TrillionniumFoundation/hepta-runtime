# Application-only metadata OUT fence

Status: frozen preparation only; 0 dispatch / 0 source execution / 0 AST qualification / 0 native or science.

This package performs one new, separately authorized application-output fencing operation. It never replays the original job, invokes its runner, reconstructs its supervisor binding, retires the operator, or grants a profile/native admission.

## Exact package

- application_fence.py: 11820 B, SHA-256 e81a6947a8ff64ae4c331653163470131830ea1e75f2a0f70ca7c6971e0e4e8f.
- mac_gateway.py: 7431 B, SHA-256 67b59ed9b7c21563927cbfb497a5b29d465e0dad9d9e7d5c5da2d8d1906811e2.
- PROTOCOL_FROZEN.json: 3876 B, SHA-256 7cae78a8e04d9af179a0caed375cf908b3d58203947cb0d8b2c9d0c10ab93fc6.
- PUBLIC_SOURCE_PACKET.json: 21949 B, SHA-256 2c1a053d643c43826e0ddff6e45850e85e5d9ad08883da51445657e8c9ffc3f3.
- H_REQUEST_TEMPLATE.json: 8338 B, SHA-256 1c32442c99236ad6932309c164a1d664a170dc7a088d3c951644bd2b9022526e.

## Materializing the one request

After root review and publication, replace exactly two placeholders in the parsed H_REQUEST_TEMPLATE object: the last argv element with the full 40-hex publication commit, and stdin with the exact UTF-8 contents of PUBLIC_SOURCE_PACKET.json. Preserve every other typed argument. Seal/hash and retain that complete actual H request before invoking h_process_start once. The stable key is wsp-metadata-application-output-fence-5177-v1. There is no request dispatch in this preparation.

Only Mac /usr/bin/python3 -> one /usr/bin/ssh rog-ts -> one fixed ROG Python process is used. ROG enforces CPU0, CPU10s, 128MiB and kernel SIGALRM30s independently of Mac. SSH is bounded50s plus at most3s reap; H outer75s. No extra ROG operator/owner subsystem is created. Mac system executable paths use the existing trusted route and are not claimed to have newly qualified binary hashes.

## Effects and evidence

Before mkdir, authenticate the exact original request, runner, stdin and Python ELF; retain/open and recheck parent identity. Only a successful exclusive mkdir of the fixed original profile_context_v1 permits two create-only small evidence files. EEXIST means no write into that directory. Any IO uncertainty retains partial files; no cleanup, overwrite, changed-key retry or binding reconstruction exists.

The result must be reviewed together with the original fence job's authoritative terminal evidence and the two files. Directory stability/no external deletion remains a proof assumption. An UNKNOWN operator history is not rewritten as failure, retirement or global quiescence.

## Following work

POST_FENCE_METADATA_PLAN.md specifies one new explicitly authorized metadata preparation under a separate context after the fence is proved. It declares all repeated metadata cost and preserves original history. New proposal/activation still require root review, and the subsequent real pre-COMPLETE 11-controller/2-patch qualification remains separately authorized. Nothing in this fence request runs it.
