# HIA SSH inventory and fd-pass policy

The typed policy turns a trusted, normalized set of candidate addresses into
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
endpoint once it begins handing off a descriptor. IPv4-mapped IPv6 addresses
retain the original selector's IPv4 unicast and link-local classifications.

## Raw inventory owner

`ssh_proxy_inventory.hepta` admits a complete UTF-8 inventory of at most
262,144 bytes; the Linux capsule reads it directly from a regular file owned
by the effective user or root, without following a symlink or reading a
group/world-writable file. The capsule does not parse JSON or transform the
inventory into another file.

The input is a 96-byte header followed by the exact document bytes. The header
is eight-byte magic `HSINVR01`, three words (operation, port override or
`UINT64_MAX` when absent, peer name length), and a 64-byte peer-name field.
Operation 1 selects the exact peer, applies the defaults and optional port
override, and returns a complete `HSPPRQ01` operation-0 request in inventory
order. The typed policy consumes it independently. Internal qualification
operation 0 ignores the peer and port, and returns `HSINVJ01` and the number of
lexically admitted values. Both operations use the same parser and fail
without publishing output on invalid input or insufficient capacity.

The parser checks all decoded object keys for duplicates, including escaped
spellings and unselected peer data. It deliberately does not use the generic
Rust-compatible JSON Value projection, which would discard earlier duplicates.
It handles the legacy JSON lexical nonfinite tokens in unselected data, while
selected numeric fields must satisfy their own type/range checks. The
retained decimal primitive provides binary64 rounding; no C float parser is
used. The 13 MiB workspace contains an iterative node arena, decoded string
spans and an equality-checked key table. For (n) values, the raw document
needs at least (2n-1) bytes (value tokens, container closers and separators).
The arena therefore covers the entire declared byte bound without imposing a
separate fixed nesting limit.

This does not reproduce CPython's platform-dependent C stack exhaustion:
the installed original failed with `RecursionError` on a 64,000-level nested
unselected value that the iterative HIA parser admitted. It still parsed all
of that value and enforced the unchanged 256 KiB file bound. Do not claim
full parity for that resource-dependent legacy refusal.

## Build and scope

From the Runtime checkout, set `hepta` to the checked-out compiler root
accepted by `scripts/hia_native_build.py` and `out` to a new private directory.
The authoring tool is build-time only; compare its output against tracked HIA
before building. Use the flat image emitted by the admitted builder, not the
standalone module ELFs, when linking the Linux capsule.

```sh
python3.14 -I -S -B authoring/ssh_proxy_policy/author.py --hepta "$hepta" \
  --output "$out/reproduced.hepta"
cmp native/ssh_proxy_policy.hepta "$out/reproduced.hepta"
python3.14 -I -S -B authoring/ssh_proxy_policy/author_inventory.py --hepta "$hepta" \
  --output "$out/reproduced-inventory.hepta"
cmp native/ssh_proxy_inventory.hepta "$out/reproduced-inventory.hepta"
python3.14 -I -S -B scripts/hia_native_build.py --hepta "$hepta" \
  --build-root "$out/policy" --source native/ssh_proxy_policy.hepta \
  --name ssh-proxy-policy --transport filter
python3.14 -I -S -B scripts/hia_native_build.py --hepta "$hepta" \
  --build-root "$out/inventory" --source native/ssh_proxy_inventory.hepta \
  --name ssh-proxy-inventory --transport filter
mkdir "$out/link"
cp "$out/policy/modules/ssh-proxy-policy/module.image.bin" "$out/link/module.image.bin"
cp "$out/inventory/modules/ssh-proxy-inventory/module.image.bin" "$out/link/ssh_proxy_inventory.image.bin"
cc -static -std=c17 -O2 -Wall -Wextra -Werror -Wformat=2 \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,noexecstack \
  -Wa,-I,"$out/link" -o "$out/hepta-ssh-fdpass" \
  native/ssh_proxy_fdpass_linux.c native/ssh_proxy_fdpass_linux.S
```

The execution command is
`hepta-ssh-fdpass --inventory PATH --peer NAME [--port PORT]`.
It requires OpenSSH's Unix fd-pass stdout. The earlier single positional
typed-plan input remains a private qualification arm. The original
inspection/diagnostic modes (`--show`, `--probe`, `--verbose`), diagnostic
text, and every argparse spelling are not drop-in equivalents.

`tests/hia_native/test_ssh_proxy_inventory.py` and `test_ssh_proxy_policy.py`
exercise the actual standalone ELFs with the independent original selector.
`qualify_ssh_proxy_fdpass.py --raw-native` adds loopback and authenticated
configured original/native/original SSH controls. The public119 qualifier
accepts `--native-inventory-proxy CAPSULE JSON_INVENTORY PEER` and verifies the
actual capsule opens that original JSON path, without a preconverted plan.
Only the Runtime child uses the private argv adapter; the independent
application comparisons use the installed original proxy. The tests retain
the host-key/authentication settings and the separate `--require-direct-ssh`
gate. They do not change deployed configuration, prove other platforms or
exercise a provider call. OpenSSH's own ProxyCommand launcher can still
execute a shell.
