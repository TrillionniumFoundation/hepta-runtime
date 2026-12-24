#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Create a separate test crate from the exactly reviewed sidecar source."""
from pathlib import Path
import argparse,hashlib
p=argparse.ArgumentParser();p.add_argument('--source',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args()
raw=a.source.read_bytes()
# Original inner doc comments are ordinary comments only in the test copy.
copied=raw.decode().replace('//!','//',2)
checks=r"""
#[test]
fn exact_complete_response_wire_bound() {
    let mut v=json!({"jsonrpc":"2.0","id":1,"result":{"text":""}});
    let overhead=encoded(&v).unwrap().len();
    v["result"]["text"]=Value::String("x".repeat(MAX_OUT-overhead));
    assert_eq!(encoded(&v).unwrap().len(),65536);
    v["result"]["text"]=Value::String("x".repeat(MAX_OUT-overhead+1));
    assert!(encoded(&v).is_err());
}
#[test]
fn strict_wire_numbers_and_duplicate_keys() {
    assert!(strict(br#"{"x":"18446744073709551615"}"#).is_ok());
    assert!(strict(br#"{"x":1.0}"#).is_err());
    assert!(strict(br#"{"x":1e1}"#).is_err());
    assert!(strict(br#"{"x":{"a":1,"a":2}}"#).is_err());
    assert!(strict(br#"{"x":18446744073709551616}"#).is_err());
    assert!(valid_id(&json!(9007199254740991u64)));
    assert!(!valid_id(&json!(9007199254740992u64)));
    assert!(!valid_id(&json!(true)));
}
"""
a.output.open('x').write(copied+'\n'+checks)
print('original source sha256',hashlib.sha256(raw).hexdigest())
