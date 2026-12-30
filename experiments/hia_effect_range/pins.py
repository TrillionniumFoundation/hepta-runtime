# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
from hashlib import sha256

TOOLS = {
    "indexed":"7fae6b73d3d4b00572ed6f858a9e2b927fa9cbf3910bb67f5cefbb5114a77a6c",
    "hybrid":"94d448b287a327a2f11e0ea4bc33b183f6ed09627ea60d400e802906e16fd33b",
}
ELFS = {
    "multi":{
        "word":"2acca03ad69d10723b4d0ad334ef99364d4c7e3f6172d7637fed322bf7d75d48",
        "indexed":"b73b031e92cf9c38cb14e014360827284e402e31149a797f8801200bff856419",
        "hybrid":"ea495cadc0c651502b6fbb8ac7c24b56a7c9fb1970b9acd24b416e9e4bcc9929",
    },
    "wire":{
        "word":"773a260e5c8186e6e1bcfd8cae5657153546440dacac954f8d1a7a47388e8c20",
        "indexed":"1afa1cf66ce1f999ff8cc7044485e3e0c3e7f33fcdbed739bfc197358c5c5345",
        "hybrid":"a8ed0cba3db5f6d826117205a422da0a5fafb6c3ef46792fec33a21275c01746",
    },
}
BENCH = {
    "driver.cpp":"54a39c0d8a218f9648abf0b7ae73f7c405437c5ef735969cbe2963fc2d88e90b",
    "native.rs":"6001cc2b42b90ed1e2c69d389d3092dc7c7633ba35425c6a9038b024d6d4314a",
    "native.cpp":"8fed53a163fd301b334495051a06aea58801bdafab90f65ffb054d056e34e742",
    "build.py":"02ff60dcea82a74e2faaa9fc204e49414a7aa9cfc09d4457dbd4dee625f88ad8",
}
PRIOR = {
    "multi":{"base":"917a5cf929602afc66faac1a289d425e8cde45274b4411c3a1a2c40050c1e45d",
             "bulk":"9eb30df4cc91aa6655720d8eee42d75c14cb2bf6e0abaa8c4010ada78e1898a8"},
    "wire":{"base":"d1c884b8d4158167101052eff24d8d4049a493f8f7f066d1376ddc2ef9166b2e",
            "bulk":"088f499b5d926c1e04e218cca8b03079d370fb47f594f387b0a1cf76a5ba61ec"},
}
KINDS = ("base","bulk","word","indexed","hybrid","rust","cpp")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def pinned(path,pin):
    raw = path.read_bytes()
    require(digest(raw)==pin,"identity "+path.name)
    return raw
