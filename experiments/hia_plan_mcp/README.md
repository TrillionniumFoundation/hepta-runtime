# HIA machine plans over local stdio

Use this development endpoint with the exact clean Hepta checkout named in
[the M3 manifest](../../config/hia-capacity-v97-m3-source-pair.json).
It is separate from the Runtime SSH worker and its 12 operations. It uses the
reference implementation of [the v5 text plan](https://github.com/TrillionniumFoundation/Hepta/blob/1f4cca1f35bd5ee2b93d5c3d8b9e92b676192636/docs/HIA_MACHINE_TEXT.md).
No generated object leaves the worker. No service registration is needed.

## Launch

On Linux with CPython 3.12, set HEPTA to the absolute path of the trusted
read-only checkout, separate from this Runtime. The parent and each worker
check the Git commit, tree and file inventory. Use trusted Python and Git,
a protected working directory and no concurrent edits. The audit hook limits
effects during planning. It cannot provide operating system isolation.

```sh
python3 -I -S -B preview.py --checkout "$HEPTA"
```

A client starts with initialize and notifications/initialized, then tools/list.
Each message is a single JSON line. Use one of 2025-11-25, 2025-06-18 or
2025-03-26. Only the first two expose structuredContent and outputSchema.

1. Call hia_v5_profile with {}. Its next_call includes a multi-function source.
2. hia_v5_template binds that source, canonical v1, Core, effects and entries.
   A borrowed entry needs a function and a positive decimal extent string.
3. hia_v5_choices takes source, sidecar, function and value. It checks one
   change at a time against the other assignments. The client chooses the edit.
4. hia_v5_check rechecks the entire plan, byte limits and canonical replay.
   Pass core_path to inspect one operation. The output includes identities,
   omitted-proof flags and frame footprints. Changing source requires a
   fresh template. A passing response does not prove the proposed rewrite
   correct, profitable or authorized for deployment.

The site is Linux x86-64 SysV ELF. Limits are 32 KiB of inline source, 128 KiB
of sidecar, 256 KiB per request and two active requests per process. A third
gets -32001. Cancel with notifications/cancelled and retry under a fresh ID.
There is no durable queue. After a cold start the client resubmits its source
and plan. No path, command, raw object or execution option is in the tool API.

## Reproduce

From this directory, use jsonschema in the client environment for session.py.
The server uses only the standard library and the pinned Hepta tree.

```sh
python3 -I -B session.py "$HEPTA"
python3 -I -S -B admission.py "$HEPTA"
```

The session checks both output representations, two concurrent plans, a
register conflict, legal repairs, text budget and source mismatch, and cold
replay against a separate object digest from the CLI. Admission exercises
busy replies, progress notices, withdrawal and cold retries on three protocol
versions. These tests start real subprocesses and never load user output.
