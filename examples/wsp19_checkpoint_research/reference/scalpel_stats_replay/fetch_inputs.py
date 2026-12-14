"""Fetch only five published aggregate CSV/JSON inputs from one pinned commit.

The official files remain outside this analysis directory and are never part
of the publication allowlist. This downloader does not fetch source code,
models, prediction arrays, task datasets or model weights.
"""
import argparse
import hashlib
import json
from pathlib import Path
import urllib.request

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    output = args.out.resolve()
    if output.is_relative_to(HERE) or output.exists():
        raise ValueError("choose a new input directory outside the analysis package")
    identities = json.loads((HERE / "INPUT_IDENTITIES.json").read_bytes())
    output.mkdir(parents=True, exist_ok=False)
    for item in identities["inputs"]:
        url = "https://raw.githubusercontent.com/" + identities["repository"] + "/" + identities["commit"] + "/" + item["upstream_path"]
        request = urllib.request.Request(url, headers={"User-Agent": "pinned-aggregate-statistics-replay"})
        with urllib.request.urlopen(request, timeout=30) as response:
            data = response.read(65537)
        sha = hashlib.sha256(data).hexdigest()
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if (len(data), sha, blob) != (item["bytes"], item["sha256"], item["git_blob"]):
            raise ValueError("download identity mismatch: " + item["name"])
        with (output / item["name"]).open("xb") as stream:
            stream.write(data)
        print(json.dumps({"name": item["name"], "bytes": len(data), "sha256": sha}))


if __name__ == "__main__":
    main()

