// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Offline companion for plan.py on Node.js 18+. Uses no Python, generated
// executable, external tool or general HIA loader. Only reads pinned sources.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

function need(condition, reason) {
  if (!condition) throw Error(reason);
}

const policy = {
  offline: true, peer_identity_verified: false, installed_worker_checked: false,
  execution_authorized: false, installation_authorized: false, deployment_authorized: false,
  app_delivery_qualified: false, network_used: false
};
const limit = 128 * 1024;
const pins = {
  evidence: "57bf63c69084ed24352a87172696ae373de2c47df88bf2cbecab68e2dbbcd71f",
  source: "8a23b17a79188f8b05b73c1eec2aac266c63ec59f6379bf9bd1338bebab23d0a",
  core: "8e87a8004581114b240ddbddba516a04767a07f5a3585c0630805981c34fc99b",
  manifest: "d1f042022fbbbc6d911d5045df3679785797e755f57649903b45a48cd002aab5",
  trace: "923f52b7e433bae3eee0f8b3652153193162124bd80212791d441449948e9c73",
  vectors: "a9a42fe93f3c945de391e846f847d387aa8fc61a1f15b09be2c628baeb722316"
};

function canonical(x) {
  if (x === null || typeof x !== "object") return x;
  if (Array.isArray(x)) return x.map(canonical);
  return Object.fromEntries(Object.keys(x).sort().map(k => [k,canonical(x[k])]));
}
const wire = x => JSON.stringify(canonical(x));
const object = x => x !== null && typeof x === "object" && !Array.isArray(x);
const exact = (x,keys) => object(x) && Object.keys(x).length === keys.length &&
    keys.every(k => Object.hasOwn(x,k));
const integer = (x,maximum) => Number.isInteger(x) && x >= 1 && x <= maximum;
const byteWidth = n => n.toString(2).split("1").length - 1;
const cmp = (a,b) => a < b ? -1 : a > b ? 1 : 0;

// JSON.parse supplies syntax validation. Scan the complete token stream
// as well to reject duplicate decoded keys and fractional numeric spellings
// before relying on the resulting object. Query fields only admit ASCII.
function decode(input) {
  need(typeof input === "string" && input.length > 0 && input.length <= limit, "size");
  const result = JSON.parse(input);
  const stack = [];
  const tokens = /"(?:[^"\\]|\\.)*"|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|[{}\[\]]/g;
  for (const match of input.matchAll(tokens)) {
    const t = match[0];
    if (t === "[" || t === "{") {
      stack.push(t === "{" ? new Set() : null);
      need(stack.length <= 16, "depth");
    } else if (t === "]" || t === "}") {
      stack.pop();
    } else if (t.startsWith('"')) {
      const s = JSON.parse(t);
      need(/^[\x20-\x7e]*$/.test(s), "ASCII");
      let i = match.index + t.length;
      while (i < input.length && /\s/.test(input[i])) ++i;
      if (input[i] === ":") {
        const keys = stack.at(-1);
        need(keys && !keys.has(s), "duplicate");
        keys.add(s);
      }
    } else {
      need(/^[0-9]+$/.test(t) && Number.isSafeInteger(+t), "integer");
    }
  }
  return result;
}

// Expand the exact two admitted v2 texts independently. No dynamic code
// generation. The Core digest must match before the interpreter can run.
function parseCore(source) {
  const names = s => s === "" ? [] : s.split(",");
  const params = s => names(s).map(x => {
    const [name,type] = x.split(":");
    return {name,type};
  });
  let doc, fn, block;
  for (const line of source.trim().split("\n")) {
    const t = line.trim();
    let m;
    if (!t || t.startsWith("#") || t === "end") continue;
    if ((m = t.match(/^hia-asm\.v2 (\S+) (\w+)$/))) {
      doc = {schema:m[1], module:m[2], functions:[]};
    } else if ((m = t.match(/^exports\((.*)\)$/))) {
      doc.exports = names(m[1]);
    } else if ((m = t.match(/^fn (\w+)\((.*)\) -> \((.*)\) effects\((.*)\) entry\((.*)\)$/))) {
      fn = {name:m[1], params:params(m[2]), returns:names(m[3]), effects:names(m[4]),
            entry:m[5], blocks:[]};
      doc.functions.push(fn);
    } else if ((m = t.match(/^block (\w+)\((.*)\)$/))) {
      block = {id:m[1], params:m[2] === "*" ? fn.params : params(m[2]), ops:[]};
      fn.blocks.push(block);
    } else if ((m = t.match(/^ret\((.*)\)$/))) {
      block.term = {op:"ret", values:names(m[1])};
    } else if ((m = t.match(/^jump (\w+)\((.*)\)$/))) {
      block.term = {op:"jump", target:m[1], args:names(m[2])};
    } else if ((m = t.match(/^branch (\w+) (\w+)\((.*)\) (\w+)\((.*)\)$/))) {
      block.term = {op:"branch", cond:m[1], then:{target:m[2],args:names(m[3])},
                    else:{target:m[4],args:names(m[5])}};
    } else if ((m = t.match(/^(\w+:\w+) = const (\d+)$/))) {
      block.ops.push({op:"const",out:params(m[1]),args:[],attrs:{value:+m[2]}});
    } else if ((m = t.match(/^(\w+:\w+) = call (\w+)\((.*)\)$/))) {
      block.ops.push({op:"call",out:params(m[1]),args:names(m[3]),attrs:{function:m[2]}});
    } else if ((m = t.match(/^(\w+:\w+) = ([\w.]+)\((.*)\)(?: (.*))?$/))) {
      block.ops.push({op:m[2],out:params(m[1]),args:names(m[3]),attrs:JSON.parse(m[4] || "{}")});
    } else {
      throw Error("unrecognized pinned line");
    }
  }
  return doc;
}

// Numbers are exact for this program. Only byte arithmetic wraps. The
// buffer can be at most 9 bytes here and the sole cast widens u8 to u32.
function interpreter(doc) {
  const functions = new Map(doc.functions.map(fn => [fn.name,fn]));
  function invoke(name, args) {
    const fn = functions.get(name);
    let label = fn.entry;
    for (let fuel = 1024; fuel > 0; --fuel) {
      const block = fn.blocks.find(b => b.id === label);
      need(block && block.params.length === args.length, "arity");
      const env = Object.create(null);
      block.params.forEach((p,i) => {env[p.name] = args[i];});
      const read = key => {
        need(Object.hasOwn(env,key), "operand");
        return env[key];
      };
      for (const ins of block.ops) {
        const xs = ins.args.map(read);
        const [a,b,c] = xs;
        let v;
        switch (ins.op) {
          case "buffer.len": v = a.length; break;
          case "buffer.load": need(b < a.length,"bounds"); v = a[b]; break;
          case "const": v = ins.attrs.value; break;
          case "int.cast": v = a; break;
          case "int.add.wrap": v = (a+b)&255; break;
          case "int.sub.wrap": v = (a-b)&255; break;
          case "bit.and": v = a&b; break;
          case "bool.and": v = a && b; break;
          case "compare.lt": v = a < b; break;
          case "compare.eq": v = a === b; break;
          case "compare.ne": v = a !== b; break;
          case "select": v = a ? b : c; break;
          case "call": v = invoke(ins.attrs.function,xs); break;
          default: throw Error("unsupported fixed opcode");
        }
        env[ins.out[0].name] = v;
      }
      const term = block.term;
      if (term.op === "ret") return read(term.values[0]);
      const edge = term.op === "jump" ? term : read(term.cond) ? term.then : term.else;
      label = edge.target;
      args = edge.args.map(read);
    }
    throw Error("unexpected control flow");
  }
  return {
    f0: bytes => invoke("f0",[Uint8Array.from(bytes),new Uint8Array(),new Uint8Array()]),
    size: value => invoke("size",[value])
  };
}

// An independent dynamic program enumerates distinct unions of one
// eligible bit per slot. It never enumerates all candidate masks directly.
function reference(masks) {
  let choices = new Set([0]);
  for (const mask of masks) {
    const next = new Set();
    for (const prior of choices)
      for (let bit = 1; bit < 256; bit *= 2)
        if (bit & mask) next.add(prior | bit);
    choices = next;
  }
  return [...choices].sort((a,b) => byteWidth(a)-byteWidth(b) || a-b)[0] ?? 0;
}

function createPlanner(read,hash) {
  const digest = x => hash(wire(x));
  function checked(key,sha) {
    const s = read(key);
    need(hash(s) === sha,"input pin " + key);
    return s;
  }
  const basis = JSON.parse(checked("evidence.json",pins.evidence));
  const doc = parseCore(checked("cover.hepta",pins.source));
  need(digest(doc) === pins.core,"kernel Core");
  const kernel = interpreter(doc);
  const inventory = basis.hepta_audit.source_sha256;
  const files = new Map(Object.entries(inventory).map(([key,sha]) => [key,checked(key,sha)]));
  const json = name => JSON.parse(files.get(name));
  const audit = "experiments/hia_agent_audit/";
  const pack = "experiments/hia_portable_agent/";
  const scalar = json(audit+"hia-device-selector-observation.json");
  const mix = json(pack+"observation.json");
  const rows = json(audit+"hia-platform-observation.json").common_programs;
  const workload = rows.map(({name,core_sha256,source_sha256,cases_sha256,logical_calls}) =>
    ({name,core_sha256,source_sha256,cases_sha256,logical_calls}));
  need(rows.length === 11 && rows.reduce((s,r) => s+r.logical_calls,0) === 868 &&
       scalar.manifest_sha256 === basis.scalar.manifest_sha256 &&
       scalar.workload_sha256 === basis.scalar.workload_sha256 &&
       digest(workload) === scalar.workload_sha256 && scalar.replayed_objects === 77,
       "scalar workloads");
  for (const [file,sha] of Object.entries(scalar.observation_sha256))
    need(inventory[audit+file] === sha,"selector reports");
  const session = mix.identical_session;
  const bundle = session.renamed.filter(row => row.bundle === session.mix);
  const record = bundle[0];
  need(bundle.length === 1 && mix.status === "PASS" && mix.generated_code_executed === false &&
       session.mix === basis.mix.bundle_sha256 && session.catalog === basis.mix.tool_catalog_sha256 &&
       record.plan === basis.mix.plan && record.reference === basis.mix.reference_core_sha256 &&
       record.source === basis.mix.source_sha256 && inventory[pack+"mix.hepta"] === record.source &&
       record.core === basis.mix.core_sha256 && digest(parseCore(files.get(pack+"mix.hepta"))) === record.core,
       "mix workload");
  const refs = {};
  for (const [family,path] of Object.entries(basis.mix.reference_reports)) {
    need(inventory[path] === mix.reports[family],"mix receipt");
    const matches = json(path).rows.filter(r => r.plan === record.plan && (r.mode ?? "fold") === "fold");
    need(matches.length === 1 && matches[0].core === record.reference,"reference Core");
    refs[family] = matches[0];
  }
  const order = ["linux-x64","linux-arm64","android-arm64","macos-arm64",
                 "ios-arm64","ios-simulator-arm64","windows-x64","windows-arm64"];
  const catalog = {
    schema:"hepta.runtime.offline-cover.v1", tables:{scalar:{},mix:{}},
    workload_sha256:{scalar:scalar.workload_sha256,mix:record.source},
    evidence_sha256:pins.evidence, algorithm_sha256:pins.source, algorithm_core_sha256:pins.core,
    mask_order:order, scopes:["recorded","main_object_label","audit_object_label","runtime_result_label"],
    thresholds:["artifact","target_native","application"], policy
  };
  function add(family,profile,row) {
    const {target,format,device,evidence,labels} = row;
    const profile_sha256 = digest([catalog.workload_sha256[family],profile,row]);
    const offer = {profile,target,format,...device,profile_sha256};
    catalog.tables[family][profile] = {offer,evidence,labels};
  }
  for (const r of scalar.profiles) {
    const p = r.profile;
    need(digest(p) === r.profile_sha256 && r.objects === 11 &&
         p.native_observation === (r.native_only_request === "matched"),"selector profile");
    const evidence = {
      level:p.evidence_level, target_native:p.native_observation,
      receipt_sha256:scalar.observation_sha256[p.evidence_file],
      selection_sha256:r.selection_sha256, selector_profile_sha256:r.profile_sha256
    };
    const labels = catalog.scopes.filter((_,i) =>
      !i || [null,basis.hepta_main,basis.hepta_audit,basis.runtime][i].labels.includes(p.target));
    add("scalar",r.name,{target:p.target,format:p.format,device:p.device,evidence,labels});
  }
  const products = [
    refs.x64.fold.object, refs.arm.fold.object_sha256, refs.android.library.sha256,
    ...["macos","ios","ios-simulator"].map(k => refs.apple.fold.targets[k].archive),
    refs.windows.x64.library, refs.windows.arm64.library
  ];
  const kinds = {
    x64:["ELF64 ET_REL","linux_native_reference"], arm:["ELF64 ET_REL","linux_qemu_reference"],
    android:["ELF64 JNI ET_DYN","ndk_and_linux_qemu"],
    apple:["Darwin ar / MH_OBJECT","cross_link_and_linux_qemu"],
    windows:["Windows LIB / COFF","pe_link_linux_caller"]
  };
  for (const [i,key] of order.entries()) {
    // Reuse only matching descriptor fields. Never transfer selector evidence.
    const base = catalog.tables.scalar[key === "windows-arm64" ? "windows-x64" : key].offer;
    let {target,profile,profile_sha256,format,...device} = base;
    if (key === "windows-arm64") {
      target = "aarch64-pc-windows-msvc";
      device.arch = "aarch64";
      device.abi = "msvc-arm64";
    }
    if (key === "android-arm64") device.target_version = "ndk-reference-api-26";
    const family = ["x64","arm","android","apple","apple","apple","windows","windows"][i];
    const evidence = {
      level:"verified_artifact_only", target_native:false, reference_scope:kinds[family][1],
      reference_product_sha256:products[i], reference_receipt_sha256:mix.reports[family],
      receipt_sha256:inventory[pack+"observation.json"]
    };
    add("mix",key,{target,format:kinds[family][0],device,evidence,labels:["recorded"]});
  }
  const manifest = digest(catalog);
  need(manifest === pins.manifest,"catalog disagreement");
  function solve(masks) {
    const padded = masks.concat(Array(8-masks.length).fill(255));
    const answer = kernel.f0(padded);
    need(answer === reference(masks),"cover disagrees with independent DP");
    return answer;
  }
  const query = "hepta.runtime.offline-cover-query.v1";
  function example(workload,groups) {
    const peers = groups.map((keys,i) => ({
      slot:i+1,offers:keys.map(key => ({...catalog.tables[workload][key].offer}))
    }));
    return {schema:query,manifest_sha256:manifest,workload,workload_sha256:catalog.workload_sha256[workload],
            scope:"recorded",threshold:"artifact",max_targets:8,peers};
  }
  function describe() {
    const scalar = example("scalar",[["linux-x64"],["macos-arm64"],["android-arm64"]]);
    const mix = example("mix",[order.slice(0,2),["linux-arm64"],["ios-arm64"],["windows-arm64"]]);
    return {manifest_sha256:manifest,catalog,examples:{scalar,mix}};
  }

  function plan(request) {
    need(exact(request,["schema","manifest_sha256","workload","workload_sha256","scope",
                        "threshold","max_targets","peers"]),"request");
    const {workload,workload_sha256,scope,threshold,max_targets} = request;
    need(request.schema === query && request.manifest_sha256 === manifest &&
         ["scalar","mix"].includes(workload) && workload_sha256 === catalog.workload_sha256[workload] &&
         catalog.scopes.includes(scope) && catalog.thresholds.includes(threshold) &&
         integer(max_targets,8) && Array.isArray(request.peers) && integer(request.peers.length,8),
         "invalid query");
    const table = catalog.tables[workload];
    const offerKeys = Object.keys(table["linux-x64"].offer);
    const seen = new Set();
    const peers = request.peers.map(peer => {
      need(exact(peer,["slot","offers"]) && integer(peer.slot,255) && !seen.has(peer.slot) &&
           Array.isArray(peer.offers) && integer(peer.offers.length,8),"slot");
      seen.add(peer.slot);
      const names = new Set();
      for (const claim of peer.offers) {
        need(exact(claim,offerKeys) && Object.values(claim).every(v =>
          typeof v === "string" && v.length >= 1 && v.length <= 128 && !/[^\x20-\x7e]/.test(v)) &&
          !names.has(claim.profile),"offer");
        names.add(claim.profile);
      }
      return {slot:peer.slot,offers:[...peer.offers].sort((a,b) => cmp(a.profile,b.profile))};
    }).sort((a,b) => a.slot-b.slot);
    const exclusions = [];
    const masks = peers.map(peer => {
      let mask = 0;
      for (const offer of peer.offers) {
        const row = Object.hasOwn(table,offer.profile) ? table[offer.profile] : undefined;
        let reason;
        if (!row) reason = "unknown_profile";
        else if (wire(row.offer) !== wire(offer)) reason = "profile_mismatch";
        else if (scope !== "recorded" && workload === "mix") reason = "different_artifact_family";
        else if (!row.labels.includes(scope)) reason = "absent_label";
        else if (threshold === "application") reason = "no_application_qualification";
        else if (threshold === "target_native" && !row.evidence.target_native)
          reason = "no_matching_native_observation";
        if (reason) exclusions.push({slot:peer.slot,offer_sha256:digest(offer),reason});
        else mask |= 1 << order.indexOf(offer.profile);
      }
      return mask;
    });
    exclusions.sort((a,b) => a.slot-b.slot || cmp(a.offer_sha256,b.offer_sha256));
    const choice = solve(masks);
    const keys = order.filter((_,i) => choice & (1 << i));
    const minimum_targets = keys.length || null;
    const uncovered_slots = peers.filter((_,i) => !masks[i]).map(p => p.slot);
    const reason = uncovered_slots.length ? "uncovered_slots" :
                   minimum_targets > max_targets ? "target_budget" : null;
    const selected = reason ? [] : keys.map(k => table[k]);
    const assignment = reason ? [] : peers.map(({slot},i) => {
      const profile = keys.find(k => masks[i] & (1 << order.indexOf(k)));
      return {slot,profile,profile_sha256:table[profile].offer.profile_sha256};
    });
    const result = {
      schema:"hepta.runtime.offline-cover-result.v1",manifest_sha256:manifest,
      request_sha256:digest({...request,peers}),workload,workload_sha256,scope,threshold,
      status:reason ? "retain" : "review",reason,minimum_targets,uncovered_slots,selected,
      assignment,exclusions,policy,algorithm_core_sha256:pins.core
    };
    return {...result,report_sha256:digest(result)};
  }
  function recheck(pair) {
    need(exact(pair,["request","report"]),"pair");
    const fresh = plan(pair.request);
    need(wire(fresh) === wire(pair.report),"report mismatch");
    return {status:"rechecked",report_sha256:fresh.report_sha256,policy};
  }
  function trial() {
    const decisions = {retain:0,review:0};
    const trace = [];
    const controls = [];
    function check(request) {
      const result = plan(decode(wire(request)));
      decisions[result.status]++;
      trace.push([result.request_sha256,result.report_sha256]);
      return result;
    }
    const native = ["linux-x64","android-arm64","macos-arm64"];
    for (const family of ["scalar","mix"]) {
      const singles = order.filter(k => Object.hasOwn(catalog.tables[family],k)).map(k => [k]);
      for (const one of singles) check(example(family,[one]));
      const full = example(family,singles);
      check(full);
      check({...full,max_targets:singles.length-1});
      for (const threshold of ["target_native","application"]) check({...full,threshold});
    }
    check({...example("scalar",native.map(k => [k])),threshold:"target_native"});
    for (const scope of catalog.scopes.slice(1)) {
      const every = order.slice(0,7);
      const labels = every.filter(k => catalog.tables.scalar[k].labels.includes(scope));
      check({...example("scalar",every.map(k => [k])),scope});
      check({...example("scalar",labels.map(k => [k])),scope});
      check({...example("mix",[[order[0]]]),scope});
    }
    const groups = [order.slice(0,2),order.slice(1,3),[order[1]],order.slice(4,6)];
    const shared = example("mix",groups);
    const best = check(shared);
    const simulator = example("mix",[...groups.slice(0,3),[order[5]]]);
    check(simulator);
    const reverse = example("mix",groups);
    reverse.peers.reverse().forEach(p => p.offers.reverse());
    need(wire(check(reverse)) === wire(best) && recheck({request:shared,report:best}).status === "rechecked",
         "stable replay");
    const mismatch = () => example("scalar",[["android-arm64"]]);
    const bad = {
      abi:"aapcs64-gnu",arch:"arm64",environment:"simulator",target:"aarch64-unknown-linux-gnu",
      target_version:"api-35",format:"COFF",profile_sha256:"0".repeat(64),profile:"unknown"
    };
    for (const [k,v] of Object.entries(bad)) {
      const request = mismatch();
      request.peers[0].offers[0][k] = v;
      check(request);
    }
    const wrong = mismatch();
    wrong.peers[0].offers[0] = catalog.tables.mix["android-arm64"].offer;
    check(wrong);
    function reject(label,fn) {
      try { fn(); } catch { controls.push(label); return; }
      throw Error("accepted " + label);
    }
    const changed = JSON.parse(wire(best));
    changed.policy.execution_authorized = true;
    delete changed.report_sha256;
    changed.report_sha256 = digest(changed);
    reject("rehashed authority", () => recheck({request:shared,report:changed}));
    reject("stale receipt", () => recheck({request:simulator,report:best}));
    reject("duplicate key", () => decode('{"a":1,"a":2}'));
    reject("size", () => decode(" ".repeat(limit+1)));
    const stale = {
      manifest_sha256:"0".repeat(64),workload_sha256:basis.scalar.workload_sha256,
      threshold:"auto",scope:"installed",max_targets:true,peers:[],deploy:true
    };
    for (const [field,v] of Object.entries(stale))
      reject(field,() => plan({...shared,[field]:v}));
    const malformed = {
      duplicate_slot:p => p.push(p[0]),
      duplicate_offer:p => p[0].offers.push(p[0].offers[0]),
      host_field:p => {p[0].host = "unused";},
      bool_slot:p => {p[0].slot = true;}
    };
    for (const [key,change] of Object.entries(malformed)) {
      const request = example("mix",groups);
      change(request.peers);
      reject(key,() => plan(request));
    }
    reject("escaped duplicate",() => decode('{"a":1,"\\u0061":2}'));
    reject("fraction",() => decode('{"slot":1.0}'));
    reject("exponent",() => decode('{"slot":1e0}'));
    for (let i = 0; i < 256; ++i) need(kernel.size(i) === byteWidth(i),"popcount");
    for (const length of [0,7,9]) need(kernel.f0(Array(length).fill(255)) === 0,"frame length");
    const vectors = [[0],[255],order.map((_,i) => 1 << i),[3,6,5],Array(8).fill(128)];
    let state = 4273;
    for (let i = 0; i < 32; ++i) vectors.push(order.map(() => {
      state = (1664525*state + 1013904223) >>> 0;
      return state >>> 24;
    }));
    const results = vectors.map(solve);
    const decision_trace_sha256 = digest(trace);
    const vector_sha256 = digest([vectors,results]);
    need(decision_trace_sha256 === pins.trace && vector_sha256 === pins.vectors,"reference drift");
    return {
      schema:"hepta.runtime.offline-cover-node-trial.v1",manifest_sha256:manifest,
      evidence_sha256:pins.evidence,algorithm_sha256:pins.source,algorithm_core_sha256:pins.core,
      verified_inputs:files.size,decisions,decision_trace_sha256,controls,
      vectors:vectors.length,vector_sha256,policy,
      byte_width_inputs:256,rejected_frame_sizes:[0,7,9],
      entry:"f0",reference:"distinct unions of eligible profile bits",
      python_used:false,native_code_executed:false
    };
  }
  return {describe,plan,recheck,trial};
}

async function main(args) {
  const [action,root] = args;
  need(args.length === 2 && ["describe","plan","recheck","trial"].includes(action),
       "expected replay.mjs describe|plan|recheck|trial HEPTA");
  const read = name => {
    const path = name.includes("/") ? resolve(root,name) : new URL(name,import.meta.url);
    need(lstatSync(path).isFile(),"regular file");
    const bytes = readFileSync(path);
    const text = bytes.toString("utf8");
    need(Buffer.from(text,"utf8").equals(bytes),"UTF-8");
    return text;
  };
  const hash = text => createHash("sha256").update(text,"utf8").digest("hex");
  const api = createPlanner(read,hash);
  if (action === "describe" || action === "trial") return api[action]();
  let input = "";
  for await (const chunk of process.stdin) {
    need(input.length + chunk.length <= limit,"size");
    input += chunk.toString("latin1");
  }
  // Every permitted request field and receipt is ASCII. Reject any raw
  // non-ASCII byte before parsing, including malformed UTF-8.
  need(!/[^\x00-\x7f]/.test(input),"ASCII");
  return api[action](decode(input));
}

try {
  console.log(wire(await main(process.argv.slice(2))));
} catch (err) {
  if (process.argv[2] === "trial") console.error(err.message);
  console.log(wire({status:"rejected",policy}));
  process.exitCode = 2;
}
