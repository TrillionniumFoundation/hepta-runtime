# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Stable identity checks, including the stock compiler for ordinary fallbacks."""
from hashlib import sha256
from pathlib import Path

SAMPLE = "74bbcc3a6e0ac0962ec32017f4d8c971c91bca0f53c3de7846d65de6194ce4ae"
TOOLS = {
    "stock":"a5857cc57b3e398422dcf724c66fe742f7ec1b8a16cfbee0d282327c28eca2ed",
    "mul":"0d61a2e644e6b90743fa9680c8d30150e6d617cc3ac888fac318026c443b32d0",
    "shift":"4cec96425b8e7a704ecc88227b5058b33ccf1acb6827fbb1d28134c641091139",
    "lowbyte":"3dca36153b2097a4f7f15f96f354e23b1364de6a6984821ed0e844fbc4ac2022",
}
ELFS = {
    "stock":"bc8d94563acf2e6f85b01f972c1dc9e5d4478ac294e46ccbc3ba9f59659a3683",
    "inline":"e2b38b53ac5edbaecd3737158f3e691f92b7c91e4cf041f02e808352c7bcf5ba",
    "mul":"9bd6d64662ff347e89398c5693339937c0fc9c612b49d62a0bebfa4da28dcaef",
    "shift":"5f2388d4c651a85f0dbfb79ef6664af28304ba6d8b59d046cdd25a6f0ad684f7",
    "lowbyte":"4575194709edb86c21b7b8ebb1842670c2ac78c4c47ef97124125d02702f7d87",
}
BENCH = {
    "driver.cpp":"54a39c0d8a218f9648abf0b7ae73f7c405437c5ef735969cbe2963fc2d88e90b",
    "native.rs":"6001cc2b42b90ed1e2c69d389d3092dc7c7633ba35425c6a9038b024d6d4314a",
    "native.cpp":"8fed53a163fd301b334495051a06aea58801bdafab90f65ffb054d056e34e742",
    "build.py":"02ff60dcea82a74e2faaa9fc204e49414a7aa9cfc09d4457dbd4dee625f88ad8",
}
MODES = ("mul","shift","lowbyte")
KINDS = ("stock","inline",*MODES,"rust","cpp")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path,expected):
    data = path.read_bytes()
    require(digest(data)==expected,"different artifact "+path.name)
    return data
