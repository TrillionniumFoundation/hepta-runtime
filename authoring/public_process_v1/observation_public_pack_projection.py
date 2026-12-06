#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add the fixed observation table to the complete original HIA pack driver.

The original linker, image packer, complete expected-byte comparison, capacities
and error checks stay byte-exact. This is a separate derived graph contract.
"""
import argparse
import hashlib
import json
from pathlib import Path

BASE = {"bytes": 6507, "sha256": "8e83ddc5348aac1373dc6bef16b2f61aee9ef8b5d6a095cc17a5d944bed35c49"}


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def derive(original):
    if identity(original) != BASE:
        raise ValueError("Complete original private pack driver differs")
    source = original.decode()
    old_signature = "*,create_images,body_images,authority_images,batch_images,extract_images):"
    new_signature = "*,create_images,body_images,authority_images,batch_images,extract_images,observation_images):"
    old_body = "    raw_images=[image.read_bytes() for image in ordered]\n"
    new_body = (
        "    if len(observation_images)!=82:raise ValueError('private observation table differs')\n"
        "    for slot,image in enumerate(observation_images):patches.append((1,256+symbols['observation_link_images']+slot*8,indices[image]))\n"
        + old_body)
    changes = [(old_signature, new_signature), (old_body, new_body)]
    changed = source
    for before, after in changes:
        if changed.count(before) != 1:
            raise ValueError("Original pack driver anchor differs")
        changed = changed.replace(before, after)
    inverse = changed
    for before, after in reversed(changes):
        if inverse.count(after) != 1:
            raise ValueError("Derived pack driver inverse is ambiguous")
        inverse = inverse.replace(after, before)
    if inverse != source:
        raise ValueError("Complete original pack driver inverse differs")
    return changed.encode(), dict(schema="hepta.runtime.observation-public-pack-projection.v3",
        baseline=BASE, derived=identity(changed.encode()), changes=changes,
        complete_original_source_inverse_exact=True, added_fixed_image_entries=82,
        original_hia_linker_packer_unchanged=True, original_buffer_formulas_unchanged=True,
        original_complete_expected_elf_comparison_unchanged=True,
        public_route_qualified=False, whole_runtime_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    original = args.original.read_bytes()
    derived, proof = derive(original)
    if args.original.read_bytes() != original:
        raise ValueError("Original pack driver changed")
    args.output.mkdir()
    (args.output / "observation_public_pack.py").write_bytes(derived)
    (args.output / "PROJECTION.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
