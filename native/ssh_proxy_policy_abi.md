# HIA typed SSH fd-pass policy

This component turns a trusted, normalized set of candidate addresses into
the original stable usb4 → ethernet → wifi → tailscale order. It also owns
the binary64 attempt and total deadline calculations and classification of
unconsumed SSH identification bytes. It has no I/O, authority lookup or
workspace state. The Linux x86-64 capsule performs socket calls and one Unix
`SCM_RIGHTS` transfer. OpenSSH owns SSH negotiation, host-key checks and
authentication; neither the capsule nor the HIA component relays SSH bytes.

## Wire format

All words are unsigned 64-bit little-endian. IEEE 754 binary64 fields are
carried as their unmodified bits. The borrowed byte ABI has an input span,
an output span and an unused workspace span. Return value is the output byte
count, `0xfffffffe` for insufficient output, or `0xffffffff` for refused input.

| Operation | After eight-byte magic `HSPPRQ01` | Reply words after `HSPPRP01` |
| --- | --- | --- |
| 0, ordered plan | `0, total_seconds, count` then 1–16 endpoint rows | `0, count, total_seconds` then ordered rows |
| 1, start | `1, now, total_seconds` | `status, total_end, remaining` |
| 2, attempt | `2, now, total_end, attempt_seconds` | `status, min(now + attempt_seconds, total_end), remaining` |
| 3, remaining | `3, now, end` | `status, end, remaining` |
| 4, banner peek | `4` then 0–8192 raw peeked bytes | `status, offset_within_peek, identification_length` |

An endpoint row is 136 bytes: five words (tier index 0–3, attempt seconds,
IP family 4 or 6, destination port, flags), then 16-byte destination and
16-byte source fields in network order, then 64 bytes for a NUL-terminated
ASCII interface. Pad IPv4 and interface fields with zeros; an absent source
is all zeros. Flag bits 0–2 mean source present, interface required, and
banner check. Only HIA sets reply bits 3 and 4 to request destination and
source IPv6 scope. Endpoints must be nonspecified and nonmulticast. A scoped
IPv6 address requires a configured interface with the required policy.
Timeouts are 0.05–60 seconds inclusive.

Clock status is 0 for positive remaining time or 1 for expiration (remaining
is then zero). Banner status is 0 for a complete accepted identification,
2 for a partial peek, 3 for EOF, 4 for an unsupported/oversize first SSH
identification, or 5 for no SSH identification in the full 8192-byte peek.
Offsets and lengths are zero on refusal. The accepted length excludes the
newline and all trailing carriage returns. The capsule does not retry another
endpoint once it begins handing off a descriptor.

## Build and scope

From the Runtime checkout, set `hepta` to the checked-out compiler root
accepted by `scripts/hia_native_build.py` and `out` to a new private directory.
The authoring tool is build-time only; compare its output against tracked HIA
before building. Use the flat image emitted by the admitted builder, not the
standalone policy ELF, when linking the Linux capsule.

```sh
python3.14 -I -S -B authoring/ssh_proxy_policy/author.py --hepta "$hepta" \
  --output "$out/reproduced.hepta"
cmp native/ssh_proxy_policy.hepta "$out/reproduced.hepta"
python3.14 -I -S -B scripts/hia_native_build.py --hepta "$hepta" \
  --build-root "$out/policy" --source native/ssh_proxy_policy.hepta \
  --name ssh-proxy-policy --transport filter
module="$out/policy/modules/ssh-proxy-policy"
cc -static -std=c17 -O2 -Wall -Wextra -Werror -Wformat=2 \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,noexecstack \
  -Wa,-I,"$module" -o "$out/hepta-ssh-fdpass" \
  native/ssh_proxy_fdpass_linux.c native/ssh_proxy_fdpass_linux.S
```

`tests/hia_native/test_ssh_proxy_policy.py` runs the actual standalone ELF
against the exact independent original selector. `qualify_ssh_proxy_fdpass.py`
adds loopback A/B controls and, when given a configured SSH alias, authenticated
original/native/original reads with per-process syscall records. The latter
uses a client-only ProxyCommand override after checking that all other
effective SSH settings match.

The default public119 network qualifier also accepts
`--native-proxy CAPSULE TYPED_PLAN`. It gives only its Runtime child a
private static argv launcher on PATH and traces its exec into the original
OpenSSH. This lets the three public file calls exercise the new proxy while the
independent application comparisons still use the installed original proxy.
The test checks the actual processes and Unix descriptor transfers. It does
not satisfy or weaken the separate `--require-direct-ssh` gate.

The binary capsule consumes an **already admitted** private typed plan from
a trusted ordinary file. It is not a drop-in for the original JSON inventory
CLI: raw UTF-8 JSON, duplicate-key rejection, peer/default lookup, IP literals,
`--port` override, and the original diagnostic/inspection modes have not yet
been migrated. Qualification converts the frozen inventory with the original
loader before launching the capsule; no such conversion may be claimed as
native inventory admission. Neither the capsule nor this fixture replaces
the live configuration, supplies cross-platform support, or exercises a
provider call. OpenSSH's own ProxyCommand launcher can still execute a shell.
