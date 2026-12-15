# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit one-way adapter for standalone pre-native_jobs HostConfig arrays."""
import argparse,json,sys

def lift_host(values):
    """Only call on a known old sequence. The current validator checks field types."""
    if type(values) is not list or not 6<=len(values)<=19:
        raise ValueError('a standalone legacy HostConfig sequence has 6 to 19 fields')
    if any(x is not None and type(x) is not str for x in values[:2]):
        raise ValueError('expected legacy checkpoint fields')
    if type(values[3]) is not str or type(values[5]) is not str:
        raise ValueError('missing required legacy host fields')
    return [None,*values]

def unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):
        raise ValueError('duplicate key')
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--from',dest='origin',choices=['pre-native-jobs-array'],required=True)
    p.parse_args()
    old=json.load(sys.stdin,object_pairs_hook=unique)
    print(json.dumps(lift_host(old),ensure_ascii=False,separators=(',',':'),allow_nan=False))
if __name__=='__main__':main()
