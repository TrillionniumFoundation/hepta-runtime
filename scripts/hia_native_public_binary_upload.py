#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the complete upload helper from the current fixed HIA sources."""
import argparse
import json
from pathlib import Path
import shutil
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from hia_native_build import NativeBuild
from hia_native_public_read_dependencies import pin, require
from public_upload_build import build_upload_helper


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['hepta', 'bootstrap', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(sys.version_info[:2] == (3, 14), 'Qualified author requires CPython 3.14')
    output = args.output.absolute()
    require(not output.exists(), 'Upload build directory must be fresh')
    source = args.bootstrap.resolve(strict=True)
    require(pin(source / 'B3.image.bin')['sha256'] == 'bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0',
            'Verified B3 image differs')
    output.mkdir(parents=True)
    shutil.copytree(source, output / 'build/bootstrap')
    build = NativeBuild(args.hepta, output / 'build')
    build.bootstrap()
    binary, report = build_upload_helper(ROOT, build, output)
    (output / 'BUILD.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='UPLOAD_HELPER_BUILD_PASS', executable=pin(binary), path=str(binary)), sort_keys=True))


if __name__ == '__main__':
    main()
