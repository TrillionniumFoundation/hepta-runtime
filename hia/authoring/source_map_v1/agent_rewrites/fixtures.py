#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Recover only the pinned indexed reference fixtures for candidate checks."""
import argparse,hashlib,io,sys,tarfile
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("report-indexed-package","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    a.report_indexed_package=a.report_indexed_package.resolve(strict=True)
    a.output=a.output.resolve()
    a.output.mkdir(parents=True,exist_ok=False)
    compressed=b"".join((a.report_indexed_package/("evidence/fixtures.tar.gz.part-%03d"%n)).read_bytes() for n in range(5))
    need(PIN(compressed)=={"bytes":4944291,"sha256":"b07548690a29afa4fcaabd58c79c2db9dfa1f963cadfd5f83bc1b3de6ff40245"},"retained native/original fixture archive")
    fixtures=a.output/"fixtures";fixtures.mkdir();count=total=kept=0;seen=set()
    with tarfile.open(fileobj=io.BytesIO(compressed),mode="r:gz") as archive:
        for item in archive:
            need(item.isfile() and item.size>=0 and item.name not in seen,"archive member")
            count+=1;total+=item.size;seen.add(item.name);need(count<=920 and total<=557835447,"archive expansion")
            path=(fixtures/item.name).resolve();need(path.is_relative_to(fixtures) and path!=fixtures,"archive escape")
            parts=Path(item.name).parts
            if item.name=="RESULT.json" or len(parts)==2 and parts[1] in ("report-input.bin","original.stdout","original-report.json"):
                body=archive.extractfile(item).read();need(len(body)==item.size,"short fixture")
                path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(body);kept+=1
    need(count==920 and total==557835447,"archive inventory")
    need(kept>0,"missing report fixtures")

if __name__=="__main__":
    main()
