#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original-method differential inputs, separate from the production author."""
import copy
import struct


def baseline(mode=0):
    return dict(id="base", op=1, mode=mode, effective=True,
        config="/private/config", known="/private/known_hosts", agent="/private/agent",
        parent="/private", hosts={"local": "user@local", "remote": "remote"}, host="local",
        socket="/private/hp-o-1-0123456789abcdef0123456789abcdef/m-1", stdout=[], stderr=[], status=0)


def effective_fields(case):
    # Literal test inputs, not values obtained from the new implementation.
    pairs = [(name, "no") for name in (
        "forwardagent", "forwardx11", "permitlocalcommand", "forkafterauthentication",
        "controlpersist", "proxyusefdpass", "passwordauthentication", "kbdinteractiveauthentication",
        "gssapiauthentication", "hostbasedauthentication", "addkeystoagent", "updatehostkeys",
        "verifyhostkeydns", "checkhostip", "canonicalizehostname")]
    pairs.extend((name, "yes") for name in (
        "batchmode", "stricthostkeychecking", "clearallforwardings", "pubkeyauthentication"))
    pairs.extend((name, "none") for name in ("identityfile", "certificatefile", "pkcs11provider", "knownhostscommand"))
    pairs.extend((
        ("preferredauthentications", "publickey"), ("securitykeyprovider", "internal"),
        ("identityagent", case["agent"]), ("userknownhostsfile", case["known"]),
        ("globalknownhostsfile", "/dev/null"), ("controlpath", case["socket"]),
        ("proxycommand", "none" if case["mode"] == 0 else "/usr/bin/false"),
        ("controlmaster", "yes" if case["mode"] == 0 else "no"), ("remotecommand", "none")))
    return pairs


def output(pairs, ending="\n", final=True):
    return (ending.join(key + " " + value for key, value in pairs) + (ending if final else "")).encode()


def cases():
    rows = []
    def add(label, case):
        value = copy.deepcopy(case)
        value["id"] = label
        for field in ("stdout", "stderr"):
            value[field] = list(value[field])
        rows.append(value)
    configurations = [dict(), dict(config="/私有/配置", known="/私有/已知", agent="/私有/代理", parent="/私有", socket="/私有/m-1"),
        dict(hosts={"": "empty", "A": "A", "local": "user@a", "z": "z", "é": "utf8"}),
        dict(config="/" + "c" * 4095, known="/" + "k" * 4095, agent="/" + "a" * 4095, parent="/" + "p" * 4095),
        dict(hosts={"a%04d" % i: "t%04d" % i for i in range(128)}, host="a0127"),
        dict(hosts={"": "first"}, host=""), dict(hosts={"line\nname": "line-target"}, host="line\nname")]
    for i, overrides in enumerate(configurations):
        for mode in (0, 1):
            for effective in (False, True):
                case = baseline(mode)
                case.update(overrides, op=0, effective=effective)
                add(f"argv-{i}-{mode}-{int(effective)}", case)
            case = baseline(mode)
            case.update(overrides)
            case["stdout"] = output(effective_fields(case))
            add(f"profile-{i}-{mode}", case)
    for mode in (0, 1):
        base = baseline(mode)
        pairs = effective_fields(base)
        base["stdout"] = output(pairs)
        add(f"effective-base-{mode}", base)
        for i, (key, value) in enumerate(pairs):
            mutations = {
                "missing": pairs[:i] + pairs[i+1:],
                "empty": pairs[:i] + [(key, "")] + pairs[i+1:],
                "wrong": pairs[:i] + [(key, "wrong")] + pairs[i+1:],
                "duplicate-same": pairs + [(key, value)],
                "duplicate-bad-last": pairs + [(key, "wrong")],
                "duplicate-bad-first": [(key, "wrong")] + pairs,
                "space-value": pairs[:i] + [(key, " " + value)] + pairs[i+1:],
                "uppercase-key": pairs[:i] + [(key.upper(), value)] + pairs[i+1:],
            }
            if i < 15:
                mutations["false"] = pairs[:i] + [(key, "false")] + pairs[i+1:]
            if 15 <= i < 19 or key == "controlmaster" and mode == 0:
                mutations["true"] = pairs[:i] + [(key, "true")] + pairs[i+1:]
            if key == "controlmaster" and mode == 1:
                mutations["false"] = pairs[:i] + [(key, "false")] + pairs[i+1:]
            for mutation, chosen in mutations.items():
                case = copy.deepcopy(base); case["stdout"] = output(chosen)
                add(f"field-{mode}-{key}-{mutation}", case)
        for label, raw in (
            ("crlf", output(pairs, "\r\n")), ("no-final-lf", output(pairs, final=False)),
            ("final-cr", output(pairs, final=False) + b"\r"), ("empty-lines", b"\n\r\n" + output(pairs) + b"\n\r\n"),
            ("ignore-tab-lines", b"ignored\tkey\nno-space\n" + output(pairs)),
            ("tab-separators", output(pairs).replace(b" ", b"\t")),
            ("leading-spaces", b" \n ignored value\n" + output(pairs)),
            ("unknown-duplicates", output(pairs) + b"unknown x\nunknown y\n"),
            ("nul-unknown", output(pairs) + b"unknown \0\n"),
            ("unicode-unknown", output(pairs) + "unknown 世界\u2028\u2029\n".encode()),
            ("unverified-connect", output(pairs) + b"connecttimeout wrong\nconnectionattempts 999\nproxyjump not-none\n"),
            ("only-credentials", b"identityfile none\nidentityfile none\n"),
            ("empty-output", b""),
            ("duplicate-priority", b"identityfile none\nidentityfile bad\nforwardagent bad\n"),
            ("provider-omitted", output([(k, v) for k, v in pairs if k not in ("knownhostscommand", "pkcs11provider")])),
            ("remote-omitted", output([(k, v) for k, v in pairs if k != "remotecommand"])),
        ):
            case = copy.deepcopy(base); case["stdout"] = raw; add(f"lines-{mode}-{label}", case)
        if mode == 0:
            case = copy.deepcopy(base);case["stdout"] = output([(k, v) for k, v in pairs if k != "proxycommand"])
            add("master-omitted-proxy", case)
        for i, invalid in enumerate((b"\x80", b"\xc0\x80", b"\xc1", b"\xc2", b"\xe0\x80\x80", b"\xe1", b"\xe1\x80",
                b"\xe1\x80A", b"\xed\xa0\x80", b"\xf0\x80\x80\x80", b"\xf1", b"\xf1\x80", b"\xf1\x80\x80",
                b"\xf1\x80\x80A", b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80", b"\xff")):
            for location in (0, 1, 2):
                case = copy.deepcopy(base)
                prefix = b"" if location == 0 else (output(pairs) if location == 1 else "é世界".encode())
                case["stdout"] = prefix + invalid
                add(f"utf8-{mode}-{i}-{location}", case)
        case = copy.deepcopy(base); case["stdout"] = b"identityfile none\nidentityfile none\n\xff"
        add(f"utf8-before-duplicate-{mode}", case)
        size = len(base["stdout"])
        for excess in (0, 1):
            case = copy.deepcopy(base); case["stdout"] = b"x" * (262144-size-1+excess) + b"\n" + bytes(base["stdout"])
            add(f"stdout-bound-{mode}-{excess}", case)
        for n in (4096, 4097):
            case = copy.deepcopy(base); case["stderr"] = b"\xff" * n
            add(f"stderr-bound-{mode}-{n}", case)
        for status in (256, 9):
            case = copy.deepcopy(base);case.update(status=status, stdout=b"\xff")
            add(f"status-before-utf8-{mode}-{status}", case)
        for op in (0, 1):
            case = copy.deepcopy(base); case.update(host="absent", hosts={}, op=op)
            if op == 0:case.update(stdout=[],stderr=[],status=0)
            add(f"absent-host-{mode}-{op}", case)
        case = copy.deepcopy(base);case.update(host="absent", stdout=b"\xff", status=256)
        add(f"host-before-capture-{mode}", case)
    assert len({c["id"] for c in rows}) == len(rows)
    return rows


def word(value):
    return int.from_bytes(value.encode(), "little")


def wire(case):
    paths = [case[k].encode() for k in ("config", "known", "agent", "parent")]
    hosts = b"".join(struct.pack("<QQ", len(k.encode()), len(v.encode())) + k.encode() + v.encode()
        for k, v in sorted(case["hosts"].items()))
    view = bytearray(256)
    struct.pack_into("<8Q", view, 0, word("HPOPCP01"), 0, 0, len(case["hosts"]), *map(len, paths))
    struct.pack_into("<Q", view, 192, len(hosts))
    view = bytes(view) + b"".join(paths) + hosts
    host, socket = case["host"].encode(), case["socket"].encode()
    stdout, stderr = bytes(case["stdout"]), bytes(case["stderr"])
    return struct.pack("<12Q", word("HPOSHQ01"), case["op"], case["mode"], int(case["effective"]),
        len(view), len(host), len(socket), len(stdout), len(stderr), int(case["op"] == 1 and case["status"] == 0), 0, 0
    ) + view + host + socket + stdout + stderr


def decode(raw):
    values = struct.unpack_from("<8Q", raw)
    assert values[0] == word("HPOSHP01") and values[1] in (0, 1) and values[2] in (0, 1)
    assert values[5] == len(raw)-64 and values[6:] == (0, 0)
    if values[2]:
        assert values[3] == len(raw)-64 and values[4] == 0
        return dict(ok=False, value=None, error=raw[64:].decode())
    assert values[3] == 0
    if values[1] == 1:
        assert len(raw) == 64 and values[4] == 0
        return dict(ok=True, value=None, error=None)
    args = []
    at = 64
    for _ in range(values[4]):
        n, = struct.unpack_from("<Q", raw, at); at += 8
        args.append(raw[at:at+n].decode()); at += n
    assert at == len(raw)
    return dict(ok=True, value=args, error=None)
