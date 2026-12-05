function workflowInputs(before,pin){
 const PROFILE="hepta.runtime.regular-shell-real-os-esrch.v1", RUNTIME=".github/workflows/hia-runtime-native.yml", SHARD=".github/workflows/hia-runtime-original-shard.yml";
 function need(c,m){if(!c)throw Error(m);}
 function count(v,s){return v.split(s).length-1;}
 function apply(raw,changes,inverse=false){let value=raw;for(let[b,a,n]of(inverse?[...changes].reverse():changes)){if(inverse)[b,a]=[a,b];need(count(value,b)===n,"splice "+b.slice(0,80));value=value.split(b).join(a);}return value;}
 need(pin(before[RUNTIME]).git_blob==="3cac7f8774ffc4b3d1e6da34912bdef0e60306be","before runtime");
 need(pin(before[SHARD]).git_blob==="eced676fc198d6e1c2c15868b5c920b9f270cc2d","before shard");
 const triggerBefore="      - '.github/scripts/hia_native_prepare*'\n";
 const triggerAfter=triggerBefore+"      - '.github/scripts/hia_native_regular_shell_profile.py'\n"+"      - '.github/scripts/test_hia_native_regular_shell_profile.py'\n"+"      - '.github/scripts/hia_native_shell_real_os*.py'\n"+"      - '.github/scripts/hia_shell_process_observer*.py'\n";
 const shellBefore='          else\n            python3 -I -B "$HIA_QUALIFICATION_SOURCE"/scripts/hia_native_pipeline.py shard \\\n';
 const shellAfter=[
 '          elif [[ "$HIA_NATIVE_GROUP" == shell ]]; then',
 '            python3 -I -B runtime/.github/scripts/hia_native_regular_shell_profile.py \\',
 '              --profile '+PROFILE+' \\',
 '              --source "$HIA_QUALIFICATION_SOURCE" --entry native -- \\',
 '              "$HIA_QUALIFICATION_SOURCE"/scripts/hia_native_pipeline.py shard \\',
 '              --hepta "$GITHUB_WORKSPACE/compiler" \\',
 '              --output "$RUNNER_TEMP/hia-runtime-native" \\',
 '              --invocation "${{ needs.prepare.outputs.invocation }}" \\',
 '              --prepared-sha256 "${{ needs.prepare.outputs.prepared_sha256 }}" \\',
 '              --group "$HIA_NATIVE_GROUP" \\',
 '              --export "$RUNNER_TEMP/hia-native-shard"',
 ].join("\n")+"\n"+shellBefore;
 const changes={runtime:[[triggerBefore,triggerAfter,2],[shellBefore,shellAfter,1]],shard:[]};
 for(const [script,action,kind] of [["hia_native_pipeline.py","collect","native"],["hia_native_rust_pipeline.py","prepare","original"],["hia_native_rust_pipeline.py","collect","original"]]){
   const b='          python3 -I -B "$HIA_QUALIFICATION_SOURCE"/scripts/'+script+' '+action+' \\\n';
   const a=['          python3 -I -B runtime/.github/scripts/hia_native_regular_shell_profile.py \\','            --profile '+PROFILE+' \\','            --source "$HIA_QUALIFICATION_SOURCE" --entry '+kind+' -- \\','            "$HIA_QUALIFICATION_SOURCE"/scripts/'+script+' '+action+' \\'].join("\n")+"\n";
   changes.runtime.push([b,a,1]);
 }
 const shardBefore='          python3 -I -B "$HIA_QUALIFICATION_SOURCE"/scripts/hia_native_rust_pipeline.py shard \\\n';
 const shardAfter=['          python3 -I -B runtime/.github/scripts/hia_native_regular_shell_profile.py \\','            --profile '+PROFILE+' \\','            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\','            "$HIA_QUALIFICATION_SOURCE"/scripts/hia_native_rust_pipeline.py shard \\'].join("\n")+"\n";
 changes.shard.push([shardBefore,shardAfter,1]);
 const selected={runtime:apply(before[RUNTIME],changes.runtime),shard:apply(before[SHARD],changes.shard)};
 for(const[k,n]of[["runtime",RUNTIME],["shard",SHARD]])need(apply(selected[k],changes[k],true)===before[n],"whole workflow inverse");
 return {PROFILE,RUNTIME,SHARD,changes,selected,apply_source:apply.toString()};
}

function normalizerSuccessor(before,w,pin){
 const N=".github/scripts/hia_native_collector_workflow.py",C=".github/scripts/hia_current_native_ci.py";
 function apply(raw,changes,inverse=false){let value=raw;for(let[b,a,n]of(inverse?[...changes].reverse():changes)){if(inverse)[b,a]=[a,b];if(value.split(b).length-1!==n)throw Error("splice "+b.slice(0,80));value=value.split(b).join(a);}return value;}
 const base={runtime:["b4091144aa2af4400bf43140f94317d57f1d1aa76770b3f663dac5b626b9ba91","6202701435ded09274efea6a1be33e09a77d3b0be82d21a7923c279c19761095",pin(before[w.RUNTIME]).sha256],shard:[pin(before[w.SHARD]).sha256]};
 const constants="\n\n# Explicit regular-only real-OS observer: complete bytes precede normalization.\n"+
  "REGULAR_REAL_OS_PROFILE = "+JSON.stringify(w.PROFILE)+"\n"+
  "REGULAR_REAL_OS_CHANGES = "+JSON.stringify(w.changes)+"\n"+
  "REGULAR_REAL_OS_BASE_SHA256 = "+JSON.stringify(base)+"\n"+
  "REGULAR_REAL_OS_SELECTED_SHA256 = "+JSON.stringify(Object.fromEntries(Object.entries(w.selected).map(([k,v])=>[k,pin(v).sha256])))+"\n";
 const helper=[
 "","",
 "def regular_real_os_original(kind, raw):",
 '    """Recover all prior regular workflow bytes from one fixed explicit profile."""',
 '    if type(raw) is not bytes or kind not in REGULAR_REAL_OS_CHANGES:',
 '        raise ValueError("complete regular real-OS workflow selection is invalid")',
 '    actual = hashlib.sha256(raw).hexdigest()',
 '    if actual in REGULAR_REAL_OS_BASE_SHA256[kind]:',
 '        return raw',
 '    if actual != REGULAR_REAL_OS_SELECTED_SHA256[kind]:',
 '        raise ValueError("regular real-OS workflow is not one complete reviewed version")',
 '    restored = raw',
 '    for before, after, count in reversed(REGULAR_REAL_OS_CHANGES[kind]):',
 '        if restored.count(after.encode()) != count:',
 '            raise ValueError("complete regular real-OS inverse count differs")',
 '        restored = restored.replace(after.encode(), before.encode())',
 '    if hashlib.sha256(restored).hexdigest() != REGULAR_REAL_OS_BASE_SHA256[kind][-1]:',
 '        raise ValueError("complete regular real-OS prior workflow differs")',
 '    forward = restored',
 '    for before, after, count in REGULAR_REAL_OS_CHANGES[kind]:',
 '        if forward.count(before.encode()) != count:',
 '            raise ValueError("complete regular real-OS forward count differs")',
 '        forward = forward.replace(before.encode(), after.encode())',
 '    if forward != raw:',
 '        raise ValueError("complete regular real-OS forward bytes differ")',
 '    return restored',""].join("\n");
 const normalizer=before[N]+constants+helper;
 const ciChanges=[
  ["'"+pin(before[N]).sha256+"'","'"+pin(normalizer).sha256+"'",1],
  ['    original, regular_selection = namespace["regular_materializer_original"](original)\n','    original = namespace["regular_real_os_original"]("runtime", original)\n    original, regular_selection = namespace["regular_materializer_original"](original)\n',1],
  ['        require(actual["git_blob"] == ORIGINAL_SHARD_BLOB, "nested original shard workflow changed")\n','        original_shard = namespace["regular_real_os_original"]("shard", original_shard)\n        require(blob(original_shard) == ORIGINAL_SHARD_BLOB, "nested original shard workflow changed")\n',1],
  ['            "regular_workflow_selection": regular_selection,\n','            "regular_workflow_selection": regular_selection,\n            "regular_shell_observer_profile": (namespace["REGULAR_REAL_OS_PROFILE"]\n                if original_pin["sha256"] == namespace["REGULAR_REAL_OS_SELECTED_SHA256"]["runtime"] else None),\n',1]
 ];
 const ci=apply(before[C],ciChanges);
 if(apply(ci,ciChanges,true)!==before[C])throw Error("ci inverse");
 const fixture={
 ".github/scripts/test_hia_native_regular_materializer.py":[['w.regular_source_pair_original((ROOT / ci.ORIGINAL_WORKFLOW).read_bytes())','w.regular_source_pair_original(w.regular_real_os_original("runtime", (ROOT / ci.ORIGINAL_WORKFLOW).read_bytes()))',1]],
 ".github/scripts/test_hia_native_prepare_source_pair_workflow.py":[['self.regular = (ROOT / ci.ORIGINAL_WORKFLOW).read_bytes()','self.regular = w.regular_real_os_original("runtime", (ROOT / ci.ORIGINAL_WORKFLOW).read_bytes())',1]],
 ".github/scripts/test_hia_native_collector_workflow.py":[['w.regular_materializer_original((ROOT/ci.ORIGINAL_WORKFLOW).read_bytes())','w.regular_materializer_original(w.regular_real_os_original("runtime",(ROOT/ci.ORIGINAL_WORKFLOW).read_bytes()))',1],['(ROOT/ci.ORIGINAL_SHARD).read_bytes()','w.regular_real_os_original("shard",(ROOT/ci.ORIGINAL_SHARD).read_bytes())',2]]
 };
 const outputs={[N]:normalizer,[C]:ci},edits={[N]:{type:"append_exact",value:constants+helper},[C]:ciChanges};
 for(const[n,c]of Object.entries(fixture)){outputs[n]=apply(before[n],c);edits[n]=c;if(apply(outputs[n],c,true)!==before[n])throw Error("fixture inverse "+n);}
 return {outputs,edits,base};
}

function projectionAndSourceCI(before,w,n,pin){
 const P=".github/scripts/hia_native_prepare_projection.json",I=".github/workflows/hia-current-native-integration.yml";
 function require(x,m){if(!x)throw Error(m);}
 function sort(v){if(Array.isArray(v))return v.map(sort);if(v&&typeof v==="object")return Object.fromEntries(Object.keys(v).sort().map(k=>[k,sort(v[k])]));return v;}
 function encoded(v){return JSON.stringify(sort(v),null,2).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"))+"\n";}
 function count(v,s){return v.split(s).length-1;}
 function apply(raw,changes,inverse=false){let v=raw;for(let[b,a,c]of(inverse?[...changes].reverse():changes)){if(inverse)[b,a]=[a,b];require(count(v,b)===c,"count "+b.slice(0,70));v=v.split(b).join(a);}return v;}
 const oldProjection=JSON.parse(before[P]);require(encoded(oldProjection)===before[P],"old full projection encoding");
 const projection=JSON.parse(JSON.stringify(oldProjection)),proof={},rowsByFile={};
 for(const[k,path]of[["runtime",w.RUNTIME],["shard",w.SHARD]]){
  const added=w.changes[k].map(([old,current,count])=>({count,current,old}));
  projection.files[path].edits.push(...added);rowsByFile[path]=added;
  let value=w.selected[k],steps=[];
  for(const row of [...projection.files[path].edits].reverse()){require(count(value,row.current)===row.count,"projection inverse "+path+" "+row.current.slice(0,70));value=value.split(row.current).join(row.old);steps.push(pin(value));}
  const hist=pin(value),expected=projection.files[path].historical_input;
  require(Object.keys(hist).every(k=>hist[k]===expected[k]),"historical full pin");
  let forward=value;for(const row of projection.files[path].edits){require(count(forward,row.old)===row.count,"forward count");forward=forward.split(row.old).join(row.current);}
  require(forward===w.selected[k],"whole forward");
  proof[path]={edits:steps.length,full_inverse_steps:steps,historical_output:hist,forward_whole_equal:true};
 }
 const reverse=JSON.parse(JSON.stringify(projection));for(const[k,path]of[["runtime",w.RUNTIME],["shard",w.SHARD]])reverse.files[path].edits.splice(-w.changes[k].length);
 require(encoded(reverse)===before[P],"projection inverse full old JSON");
 for(const[name,row]of Object.entries(oldProjection.files))require(encoded(projection.files[name].historical_input)===encoded(row.historical_input),"nine old pins");
 const trigger="      - '.github/scripts/hia_native_shell_real_os*.py'\n";
 const command='          python3 -I -B control/.github/scripts/test_hia_native_filesystem_hex_profile.py -v \\\n';
 const replacement=['          timeout --signal=TERM --kill-after=3s 60s python3 -I -B control/.github/scripts/test_hia_native_regular_shell_profile.py \\','            --original-source control --original-pipeline control/scripts/hia_native_pipeline.py \\','            > "$RUNNER_TEMP/hia-current-source/regular-shell-profile-controls.stdout" \\','            2> "$RUNNER_TEMP/hia-current-source/regular-shell-profile-controls.stderr"'].join("\n")+"\n"+command;
 const integrationChanges=[[trigger,trigger+"      - '.github/scripts/hia_native_regular_shell_profile.py'\n      - '.github/scripts/test_hia_native_regular_shell_profile.py'\n",1],[command,replacement,1]];
 const integration=apply(before[I],integrationChanges);require(apply(integration,integrationChanges,true)===before[I],"integration inverse");
 return{outputs:{[P]:encoded(projection),[I]:integration},edits:{[P]:{type:"append_exact_projection_rows",rows:rowsByFile},[I]:integrationChanges},proof,encoded_source:encoded.toString()};
}
