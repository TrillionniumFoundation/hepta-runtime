#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind package-safe copies to the three complete unchanged canonical owners."""
from pathlib import Path
import argparse
import hashlib
import os

SOURCES = {
    'cursor': (25774, 'a61c991d171c0b37ac4f1b1a0f9bb48dc625111f89a073fa6edbe96bfd1ba452'),
    'render': (110728, '3176d6e6afe8acfbbf4d9422fc35b6a7e3043f48f3d331f8051175e38820c2bc'),
    'wire': (20334, '0aaa8c4d048dc2ee527ea890dda68f17e1f04a22bc306d042efbe6d3e9aa9b3a'),
}

def selected(root):
    result={}
    for name, expected in SOURCES.items():
        leaf='process_list_page_'+name+'_v1.hepta'
        raw=(root/'hia/native'/leaf).read_bytes()
        if (len(raw),hashlib.sha256(raw).hexdigest()) != expected:
            raise ValueError(name+' canonical HIA source differs from its exact existing owner')
        result[root/'src/mcp/runtime/fixtures/hia_process_list_page_v1'/leaf]=raw
    return result

def run(root, write):
    values=selected(root)
    for path,raw in values.items():
        if write:
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('wb') as stream:stream.write(raw)
            os.chmod(path,0o644)
        if not path.is_file() or path.read_bytes()!=raw:
            raise ValueError('package input differs from complete canonical HIA: '+str(path))
    return len(values)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[1])
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--write',action='store_true');mode.add_argument('--check',action='store_true')
    a=p.parse_args();print('complete canonical/package inputs:',run(a.source.resolve(strict=True),a.write))

if __name__=='__main__':main()
