function reviewFragmentSources(handoffRaw, originalReader, originalWorkflow, freshByGit) {
  const h = JSON.parse(handoffRaw);
  const files = Object.fromEntries(h.complete_files.map(row => [row.path, row]));
  function require(ok, message) { if (!ok) throw Error(message); }
  function size(text) {
    let n = 0;
    for (const ch of text) { const c=ch.codePointAt(0); n += c<128?1:c<2048?2:c<65536?3:4; }
    return n;
  }
  const inventory = [];
  for (const row of h.complete_files) {
    require(size(row.text) === row.bytes, "complete UTF-8 size: " + row.path);
    require(freshByGit[row.git_blob] === row.text, "fresh whole Git bytes: " + row.path);
    inventory.push({path:row.path,bytes:row.bytes,git_blob:row.git_blob,
      sha256_declared_in_pinned_handoff:row.sha256,whole_git_content_equals_handoff:true});
  }
  function apply(text, edits, inverse) {
    const ordered=inverse?[...edits].reverse():edits;
    for (const edit of ordered) {
      const a=inverse?edit.after:edit.before,b=inverse?edit.before:edit.after;
      require(text.split(a).length-1===edit.count,"exact replacement count");
      text=text.split(a).join(b);
    }
    return text;
  }
  const relation=JSON.parse(files["exact-successor.json"].text);
  const workflowRelation=JSON.parse(files["workflow-exact-successor.json"].text);
  const reader=files["read_fixed_bytes_fragments.py"].text;
  const workflow=files["read-r8-fixed-bytes-fragments.yml"].text;
  require(originalReader===files["read_fixed_bytes_inventory.py"].text,"whole original reader");
  require(relation.edits.length===13&&workflowRelation.edits.length===12,"13/12 edits");
  require(apply(originalReader,relation.edits,false)===reader,"whole reader forward");
  require(apply(reader,relation.edits,true)===originalReader,"whole reader inverse");
  require(apply(originalWorkflow,workflowRelation.edits,false)===workflow,"whole workflow forward");
  require(apply(workflow,workflowRelation.edits,true)===originalWorkflow,"whole workflow inverse");
  function definition(text,name) {
    const lines=text.split("\n");
    const first=lines.findIndex(line=>new RegExp("^(def "+name+"\\(|class "+name+"(?:\\(|:))").test(line));
    require(first>=0,"definition exists");
    let end=first+1;
    while(end<lines.length&&(!lines[end]||/^[ \t]/.test(lines[end])))end++;
    while(end>first&&!lines[end-1])end--;
    return lines.slice(first,end).join("\n");
  }
  const expected=["require","pin","stamp","read_source","load_helper","Budget","full_hash","read_member","verify_api","report_domain"];
  require(JSON.stringify(relation.unchanged_complete_definitions)===JSON.stringify(expected),"exact semantic definition set");
  for(const name of expected)require(definition(originalReader,name)===definition(reader,name),"whole definition "+name);
  const before=files["source-controls-v1/before.json"].text;
  const after=files["source-controls-v1/after.json"].text;
  require(before===after,"nine source full stat documents differ");
  const sourceRows=JSON.parse(before);
  require(Object.keys(sourceRows).length===9,"nine source files");
  for(const [name,row] of Object.entries(sourceRows)) {
    require(row.stat9.length===9,"stat field count");
    require(row.git_blob===files[name].git_blob&&row.bytes===files[name].bytes&&row.sha256===files[name].sha256,"captured source pin");
    require(files["source-controls-v1/source/"+name].text===files[name].text,"captured complete source");
  }
  const tests=files["test_fixed_bytes_fragments.py"].text;
  const expectedTests=[...tests.matchAll(/^    def (test_[a-z0-9_]+)\(/gm)].map(x=>x[1]).sort();
  const stderr=files["source-controls-v1/stderr"].text;
  const passed=[...stderr.matchAll(/^(test_[a-z0-9_]+) \(__main__\.FragmentControls\.\1\) \.\.\. ok$/gm)].map(x=>x[1]).sort();
  const actual=JSON.parse(files["source-controls-v1/report.json"].text);
  require(expectedTests.length===20&&new Set(expectedTests).size===20,"twenty source methods");
  require(JSON.stringify(passed)===JSON.stringify(expectedTests),"twenty original complete outcomes");
  require(JSON.stringify(actual.expected_methods)===JSON.stringify(expectedTests)&&JSON.stringify(actual.actual_success_methods)===JSON.stringify(expectedTests),"actual report method identities");
  require(/\nRan 20 tests in 3\.237s\n\nOK\n$/.test(stderr)&&files["source-controls-v1/stdout"].text==="","full original streams");
  require(actual.status==="PASS"&&actual.returncode===0&&!actual.timed_out&&actual.all_children_reaped_echild&&actual.group_absent,"source control terminal");
  require(actual.budget_seconds===60&&actual.cleanup_seconds===3&&actual.deadline_monotonic_ns-actual.started_monotonic_ns===60000000000,"original control budget");
  const stat=files["source-controls-v1/child-start.stat"].text;
  require(stat.startsWith(String(actual.pid)+" (")&&stat.slice(stat.lastIndexOf(")")+2).trim().split(/\s+/)[19]===actual.pid_starttime,"actual PID/starttime");
  const metadataBody=reader.slice(reader.indexOf("def final_retention_bound("),reader.indexOf("def final_receipt("));
  require(metadataBody.includes('identity = digest.finish()')&&metadataBody.includes('members.append({"name": name, **identity})'),"reviewed final metadata path");
  return {
    schema:"hepta.runtime.fixed-bytes-fragments.independent-source-review.v1",
    status:"HOLD_METADATA_CONTENT_IDENTITY_FENCE",
    source_only:true,
    candidate:h.candidate,
    pinned_handoff:"5219c604e116874e34c73c07399a123bce72106d",
    original_file_count:inventory.length,
    unique_complete_git_blobs:new Set(inventory.map(x=>x.git_blob)).size,
    original_full_file_bytes:inventory.reduce((n,x)=>n+x.bytes,0),
    full_file_inventory:inventory,
    whole_reader_forward_inverse:true,
    whole_workflow_forward_inverse:true,
    reader_edits:13,workflow_edits:12,
    unchanged_full_definitions:expected,
    source_stat_documents_compared_as_original_whole_strings:true,
    source_stat_large_integers_not_reencoded:true,
    actual_original_source_controls:{methods:expectedTests,unittest_elapsed_seconds_text:"3.237",owner_elapsed_ns:actual.elapsed_ns,
      budget_seconds:60,cleanup_seconds:3,pid:actual.pid,pid_starttime:actual.pid_starttime,returncode:0,
      echild:true,group_absent:true,nine_source_full_bytes_and_stat9_equal:true,rerun_by_reviewer:false},
    limits:h.budgets,
    verified_design:[
      "Exact original API run/attempt/head/tree/job/steps/artifact identity and original parent failure remain checked.",
      "All ZIP members are completely hashed with CRC/SHA/Git and exact namespace; unselected payload members remain checked.",
      "The fixed whole 74,295,073-byte root report is reconstructed completely and pinned before strict JSON parsing.",
      "All selected process streams and continuation JSON remain complete; one-frame gzip fragments reject truncated, trailing and concatenated data.",
      "Every ZIP and fragment decode pass shares the original 16 GiB meter and 300-second clock.",
      "The original 64 MiB plain reader is not relabelled passed; this is an explicit separate lossless transport successor.",
      "Final fragment reopening verifies exact owned namespace, full bytes and original identity; new runtime/installed/native qualification remains false."
    ],
    defect:{
      file:".github/scripts/read_fixed_bytes_fragments.py",
      function:"final_retention_bound",
      cause:"Retained metadata is hashed and charged after report publication but is not compared against its previously accepted or saved content pin.",
      examples:["fragment-index.json","complete-member-inventory.json","report.json","original-run.json","original-jobs.json","original-artifact.json","original-commit.json","the captured stderr files"],
      consequence:"A complete ordinary metadata file changed after initial validation and before the final loop can be counted under a new digest without making final_receipt fail.",
      reproduced_by_reviewer:false,
      author_acknowledged:true,
      required_fix:"Bind final full reads to the original inventory/index pins, saved report pin and original command stdout/stderr pins; preserve the earliest error and original limits.",
      required_new_control:"Actually save and then replace retained metadata bytes before final publication; require HOLD and preserve the first saved report/error."
    },
    candidate_tree_full_recursive_api_read_complete:false,
    candidate_tree_api_error_preserved:"Transport closed",
    local_executor_error_preserved:"HTTP 502 while trying to materialize review data; no source/native gate launched",
    native_or_archived_program_execution:false,
    workflow_dispatch_or_publication_performed:false,
    original_readback_300_second_pass_claimed:false
  };
}
