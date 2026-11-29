"""Byte-only derivation of the frozen Laya scorer3 packet; no tensor arithmetic."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import time
import zipfile

CONTEXT = [
    "9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204",
    "708a1840a029c7f1009d20297f2d75e4dc0d1b9cf7e4df0410d72fac8cf161d1",
    "12b62bed64b33afc5138f788c7aa8685924cbdae81753346880e5cce5711c2e1",
    "41ce2a721b4e244d93e9fc60fb38d3f7a6bc3410bec7888bf34ec84434a04071",
    "7a88ba443c14348024ef7d1e814a3579bb7be4f8b1af6fa809235274a9c19729",
    "105374c817c966a6d480de2d822eb8bbba056536a7562857f6cef7764fcb9ae5",
    "e52500864e1ec7d7981699ff88dafaee48fdfe1c9025589ca878f129915e1a2d",
    "52211b7707fe437309a07c5ada2ee13ef1fb84b7dade8362021add88d75874ac",
    "64bfa801f4d98c795f64d76fedea70c377b5b9225a26d73c426893e5338be29d",
    "cb531f2ffc75956ae165623ccd15267547aa791e97dd1eac8f386aa23c5a3da5"
]
CHUNKS = [
    {
        "start": 0,
        "member": "pocket4_audit/feature_chunks/features-0000.safetensors",
        "bytes": 1378040,
        "sha256": "dc41a776e793e55cd5315fac872dfd9d4e057daab872af6889727e9e90b8ebc5"
    },
    {
        "start": 32,
        "member": "pocket4_audit/feature_chunks/features-0032.safetensors",
        "bytes": 1378040,
        "sha256": "297500fd5805f9d266265b6b05f26bf654a06889c62b0ba505af38508c0af3ca"
    },
    {
        "start": 64,
        "member": "pocket4_audit/feature_chunks/features-0064.safetensors",
        "bytes": 1378040,
        "sha256": "8a8f85aa8dabf553819e17b22c8faf07bcaa2f88c2740508ed17fb5e8effc0ae"
    },
    {
        "start": 96,
        "member": "pocket4_audit/feature_chunks/features-0096.safetensors",
        "bytes": 1378040,
        "sha256": "b1b722f7eb7c6fe14e2850864f76e61cae901eceeade3db23dfa25271d441200"
    },
    {
        "start": 128,
        "member": "pocket4_audit/feature_chunks/features-0128.safetensors",
        "bytes": 1378040,
        "sha256": "f06d63ddd7e4d23c053696f3b2cb70f6041147f3e388c18fc02a4ca9df085952"
    },
    {
        "start": 160,
        "member": "pocket4_audit/feature_chunks/features-0160.safetensors",
        "bytes": 1378040,
        "sha256": "a27257a119f9bb4f2795cf694fc42a98ac7ae31365308fa92bb50bdf454d85e6"
    },
    {
        "start": 192,
        "member": "pocket4_audit/feature_chunks/features-0192.safetensors",
        "bytes": 1378040,
        "sha256": "ec6f6b4fff25bc8a2813238bb5aa6e379ff25144cd1a0bfd8f7640ca5250bc18"
    },
    {
        "start": 224,
        "member": "pocket4_audit/feature_chunks/features-0224.safetensors",
        "bytes": 1378040,
        "sha256": "5695ba63d5dc4cf5f17881c41ddedfb3e4c2b0b0a302587d4f6f998b1ce118d1"
    },
    {
        "start": 256,
        "member": "pocket4_audit/feature_chunks/features-0256.safetensors",
        "bytes": 1378040,
        "sha256": "5ea11cb2aa8547e9fecf712ac98901881471178b728142e6e1063bc4e2621a35"
    },
    {
        "start": 288,
        "member": "pocket4_audit/feature_chunks/features-0288.safetensors",
        "bytes": 1378040,
        "sha256": "30da82d85b7b6d0b95cdf4dc2ae3c62ec9b209e92b952e58a051f19b732d131e"
    },
    {
        "start": 320,
        "member": "pocket4_audit/feature_chunks/features-0320.safetensors",
        "bytes": 1378040,
        "sha256": "902e199a2089059cfc444723a4e2a325b98822e9656abd0f342345c6cb069ee0"
    },
    {
        "start": 352,
        "member": "pocket4_audit/feature_chunks/features-0352.safetensors",
        "bytes": 1378040,
        "sha256": "c8eabe26c3f7acd2e60337e84f9bf3236fa743be135d229429170963c8d55493"
    },
    {
        "start": 384,
        "member": "pocket4_audit/feature_chunks/features-0384.safetensors",
        "bytes": 1378040,
        "sha256": "13a7bc09b1ea1772462d54088191ee98bf2a18d72f3cf800042a1bd4f83d424c"
    },
    {
        "start": 416,
        "member": "pocket4_audit/feature_chunks/features-0416.safetensors",
        "bytes": 1378040,
        "sha256": "22fccfb932b890cc08596cc01e77f77a946508739030c0334c74698b0ee2c290"
    },
    {
        "start": 448,
        "member": "pocket4_audit/feature_chunks/features-0448.safetensors",
        "bytes": 1378040,
        "sha256": "4bb7fd782f8973dbe3a47848832fcced2263e258dc6bb6d0d5272d72e5612d0d"
    },
    {
        "start": 480,
        "member": "pocket4_audit/feature_chunks/features-0480.safetensors",
        "bytes": 1378040,
        "sha256": "2d06cae69e6d324cf3ff2815d7d9743353f5e3abdeca94ac5578ad91564c9570"
    }
]
SOURCES = [
    ("custody", 2467, "708a1840a029c7f1009d20297f2d75e4dc0d1b9cf7e4df0410d72fac8cf161d1"),
    ("weight", 1536, "239a0f9e248bae8a226ddacfe50d466fff87c538142f3fafdde0f8b46e3d5476"),
    ("bias", 2, "913ff7834221bb7056374f12c0971fa66884577980ee4b4aae2215f32e46b354"),
    ("parent", 9572, "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"),
    ("candidate", 9572, "ddc4dbbb17d14a33b468bb1282281455941f944d84b868a8bb49f22432e2246f"),
]


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(value):
    return (value.st_dev, value.st_ino, value.st_nlink, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)


def open_captured(name, cap):
    path = Path(name)
    require(path.is_absolute() and path.resolve() == path, "canonical source")
    before = path.stat(follow_symlinks=False)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        require(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1 and opened.st_size <= cap,
                "regular bounded source")
        require(identity(before) == identity(opened), "source changed on open")
        return os.fdopen(fd, "rb"), path, opened
    except BaseException:
        os.close(fd)
        raise


def finish_capture(stream, path, original):
    require(identity(os.fstat(stream.fileno())) == identity(original) ==
            identity(path.stat(follow_symlinks=False)), "source changed during capture")


def write_new(path, raw):
    path = Path(path)
    require(path.is_absolute() and path.parent.resolve() == path.parent, "canonical output parent")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--archive-sha256", required=True)
    for name, _size, _sha in SOURCES:
        parser.add_argument("--"+name, required=True)
    parser.add_argument("--expected-self-sha256", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--receipt", required=True)
    args = parser.parse_args()
    require(sha(Path(__file__).read_bytes()) == args.expected_self_sha256, "exporter source pin")
    require(len(args.archive_sha256) == 64 and all(v in "0123456789abcdef" for v in args.archive_sha256),
            "full original archive SHA")
    started = time.monotonic()
    result = {"schema":"hepta.laya.scorer3-byte-packet-derivation.v1", "status":"INCOMPLETE",
              "source_sha256":args.expected_self_sha256, "archive_sha256":args.archive_sha256,
              "source_sections":[], "numeric_decodes":0, "suffix_forwards":0,
              "encoder_forwards":0, "labels_read":0, "training_steps":0}
    try:
        raw = bytearray(b"LAYAS3P1"+struct.pack("<5I",1,512,7,768,16))
        for expected in CONTEXT:
            raw.extend(bytes.fromhex(expected))
        for name, size, expected in SOURCES:
            stream, path, original = open_captured(getattr(args,name), size)
            with stream:
                value = stream.read(size+1)
                require(len(value) == size and sha(value) == expected, "original "+name+" identity")
                finish_capture(stream,path,original)
            result["source_sections"].append({"role":name,"path":str(path),"bytes":size,
                                               "sha256":expected,"packet_offset":len(raw)})
            raw.extend(value)
        stream, path, original = open_captured(args.archive, 256000000)
        with stream:
            digest = hashlib.sha256()
            while value := stream.read(1048576):
                digest.update(value)
            require(digest.hexdigest() == args.archive_sha256, "complete original archive SHA")
            stream.seek(0)
            with zipfile.ZipFile(stream,"r") as archive:
                members = archive.infolist()
                for entry in CHUNKS:
                    matches = [m for m in members if m.filename == entry["member"]]
                    require(len(matches) == 1 and not matches[0].is_dir() and
                            matches[0].file_size == entry["bytes"], "unique bounded chunk member")
                    value = archive.read(matches[0])
                    require(len(value) == entry["bytes"] and sha(value) == entry["sha256"],
                            "complete original chunk bytes")
                    result["source_sections"].append({**entry,"packet_offset":len(raw)})
                    raw.extend(value)
            finish_capture(stream,path,original)
        require(len(raw) == 22072137, "fixed complete packet bytes")
        write_new(args.output, raw)
        result["packet"] = {"path":args.output,"bytes":len(raw),"sha256":sha(raw)}
        result["status"] = "PASS_BYTE_DERIVATION_ONLY_NO_MODEL_CALLS"
    except BaseException as error:
        result["status"] = "FAIL"
        result["error"] = {"type":type(error).__name__,"message":str(error)}
        raise
    finally:
        result["wall_seconds"] = time.monotonic()-started
        write_new(args.receipt,(json.dumps(result,indent=2,sort_keys=True)+"\n").encode())
        print(json.dumps({"status":result["status"],"packet":result.get("packet"),
                          "encoder_forwards":0,"suffix_forwards":0,"numeric_decodes":0}))


if __name__ == "__main__":
    main()
