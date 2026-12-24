#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact source extraction of original HIA owner physical prerequisites.

The full Runtime OwnerLock release trait, authority, policy/Audit/JobRecord
cannot be selected by this standalone catalog. Only the explicitly extracted
file/lock/read/create primitives with a local record trait are compiled.
"""
from pathlib import Path
import argparse,hashlib,json
p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);a=p.parse_args()
root=a.runtime;paths={'owner':'src/mcp/runtime/hia_release_owner.rs','provider':'src/mcp/hia_provider.rs','rea':'src/mcp/rea_provider.rs'}
source={k:(root/v).read_text() for k,v in paths.items()}
s=source['owner']
def cut(begin,end):return s[s.index(begin):s.index(end,s.index(begin))]
physical=cut('#[derive(Debug)]\npub(crate) struct OwnerLock','impl OwnerLock {')
verify=cut('\t#[cfg(unix)]\n\tfn verify(&self)', '\n\t#[cfg(not(unix))]\n\tfn verify')
read=cut('\t#[cfg(unix)]\n\tfn read_record_captured_with<T:', '\n\t#[cfg(not(unix))]\n\tfn read_captured_inner')
publish=cut('\t#[cfg(unix)]\n\tpub(crate) fn publish<T:', '\n\t#[cfg(unix)]\n\tpub(crate) fn publish_bound_lease')
provider=source['provider'];canonical=provider[provider.index('pub(crate) fn canonical('):provider.index('\nfn normalize_capture_path(')].strip()
rea=source['rea'];is_sha=rea[rea.index('pub(crate) fn is_sha256('):rea.index('\npub(crate) fn absolute_normal_path(')].strip()
parts={'physical':physical,'verify':verify,'read':read,'publish':publish,'canonical':canonical,'is_sha256':is_sha}
# Three explicit scope adaptations: new dedicated owner directory, local
# narrow record trait (not the production authority trait), local exact
# is_sha256 function reference. No physical condition is relaxed.
out='''// Extracted original physical owner primitives; original copyright and SPDX:
 // Copyright 2026 Muvon Un Limited
 // Copyright 2026 TrillionniumFoundation
 // SPDX-License-Identifier: Apache-2.0
use anyhow::{bail,Context,Result};
use std::{fs::File,path::{Path,PathBuf},io::{Read,Write}};
use serde::{Serialize,de::DeserializeOwned};
use serde_json::Value;
const OWNER_DIRECTORY:&str="hia-constant-plan-local-owners";
const MAX_OWNER_BYTES:u64=4 << 20;
pub(crate) trait LocalRecord: Serialize+DeserializeOwned {
 fn owner_key(&self)->&str;
 fn validate_original(&self)->Result<()>;
 fn validate_current(&self)->Result<()>;
}
fn sha256(raw:&[u8])->String{super::sha(raw)}
'''+canonical+'\n'+is_sha+'\n'+physical.replace('crate::mcp::rea_provider::is_sha256','is_sha256')+'\nimpl OwnerLock {\n'+verify+'\n'+read.replace('OriginalReleaseOwner','LocalRecord')+'\n'+publish.replace('OriginalReleaseOwner','LocalRecord')+'\n}\n'
a.output.write_text(out)
sha=lambda x:hashlib.sha256(x.encode()).hexdigest()
a.receipt.write_text(json.dumps({'source_paths':paths,'source_sha256':{k:sha(v) for k,v in source.items()},'original_section_sha256':{k:sha(v) for k,v in parts.items()},'generated_sha256':sha(out),'scope_adaptations':['dedicated OWNER_DIRECTORY','narrow local record trait not production authority','same original local is_sha256 reference']},sort_keys=True,separators=(',',':'))+'\n')
