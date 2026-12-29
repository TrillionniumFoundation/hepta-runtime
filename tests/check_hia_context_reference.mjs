// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Local reference replay for Node 18+. No ELF is executed. Only the
// thirteen pinned programs below are translated to JavaScript. The scalar
// backend follows check_hia_source_execution.mjs with a separate source
// list. See HIA_CONTEXT_REFERENCE.md for modes and evidence boundaries.

const roles = {
  "request_scan_edit": {
    "source": "f5a6c541e0fbaef89c2d5df194c077ab94524deeea7602c0585e4071cdc89307",
    "renamed": "61be58fba06b87cab2cb3deda8244be9622e887d48ebae3048c67fa8b53335da",
    "flat": "0dacf9ce9715313c350bfba1cc21f7878dacf8152b4cd93a9539a90dd3646770"
  },
  "context_decision": {
    "source": "90dba95a410c0002700f08863e4b105573d6a2a92fa5082a8992b7d392e127c4",
    "renamed": "101638a0c19a6179a31c00f80af89ed257d4a51f8f77b256307de0366aa74e8f",
    "flat": "1b921b5ab73643c36c8850964ed811141b1c33197e3ade19f81174a243d780da"
  },
  "context_source": {
    "source": "9a4e7d0fd461fb62458adbc4cac24d1c02571b367c8f0147f048366a04f046bc",
    "renamed": "ab2fbe4ebf024fa331e7863663407da8dbc61c3637948d458e66c53b8e2c6532",
    "flat": "476e2eaa0d6cd697abb13ec6edfc850035a40658c0d68d157abe7411d41e4548"
  },
  "request_projection_edit": {
    "source": "2aa4c068e8517328e04ffb552b2fef231a16f8359793c6416db1a65ba6baa4f8",
    "renamed": "94c0d5b1399830ba9073d1e5e77b630ea36d6ef7be5caa90aea2357853583483",
    "flat": "c3a135ce5967b2116b4b74efded06d98587989f0881e1f6225ac89ffbe3617b9"
  },
  "consumer_costs": {
    "source": "c896172d2a98bd4a645917418a1ab548e103b8df5256ea0758073036ab0d18bb",
    "renamed": "cfd7ffaf61ee993dc1a168323b5b72607201ddc9b6ab5b9c913076037af4130a",
    "flat": "1ee93e93d3262cbcca712e75450b240b2f98e89dcf9efe723d3ef3702e3ae937"
  }
};

// Independent scalar backend for this fixed HIA source set. Do not accept unknown code.
function translate(source, hash, scanHelpers = false) {
  const allowed = [
    "61be58fba06b87cab2cb3deda8244be9622e887d48ebae3048c67fa8b53335da",
    "37bf3e82eb331493ed239df48e48e9a11c945d4692dcb3de7c7b9bdd340a5eac",
    "ef9a3980d0025299bddd42739472308ac8fea8a5c4cc0a233432a376d0bb09ad",
    "30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35",
    "8ec4824c04a47fb1594bd202674c1b39714486d58b531beb830f9a84836472b6",
    "31c073f9dbf2cfeca72b3468debeb08fceedfc7a5851e5184e305255675929b8",
    "e2283720b88f52068e0b82ca4741f6efff5f346848fc4fabadc523b1f2a9b569",
    "be3da5234d7c5058bb655f4a7be7a18ff96a2f8ecbb1eaab131e6ac8bf7175c9",
    "5e7ad470dc1e91784772cde0689ce8fee78945a9bfb189c2d0fc4b001f405a46",
    "101638a0c19a6179a31c00f80af89ed257d4a51f8f77b256307de0366aa74e8f",
    "ab2fbe4ebf024fa331e7863663407da8dbc61c3637948d458e66c53b8e2c6532",
    "94c0d5b1399830ba9073d1e5e77b630ea36d6ef7be5caa90aea2357853583483",
    "cfd7ffaf61ee993dc1a168323b5b72607201ddc9b6ab5b9c913076037af4130a"
  ];
  if (!allowed.includes(hash(source))) throw Error("unexpected input program");
  const operators = {
    "compare.lt":"<", "compare.le":"<=", "compare.gt":">", "compare.ge":">=",
    "compare.eq":"===", "compare.ne":"!==", "bool.and":"&&", "bool.or":"||",
    "bit.and":"&", "bit.or":"|", "bit.xor":"^"
  };
  function expression(op, type, args, attrs) {
    const [a,b,c,d] = args;
    if (Object.hasOwn(operators, op)) return a + operators[op] + b;
    const width = {u8:8, u32:32, u64:64, usize:64}[type];
    const wrap = v => "BigInt.asUintN(" + width + "," + v + ")";
    switch (op) {
    case "const": {
      if (type === "bool") {
        if (attrs === '{"value":true}') return "true";
        if (attrs === '{"value":false}') return "false";
        throw Error("invalid bool constant");
      }
      const match = /^\{"value":(\d+)\}$/.exec(attrs);
      if (!match || BigInt(match[1]) >= (1n << BigInt(width))) throw Error("invalid constant");
      return match[1] + "n";
    }
    case "call": {
      const match = /^\{"function":"(f\d+)"\}$/.exec(attrs);
      if (!match) throw Error("invalid callee");
      return match[1] + "(" + args.join(",") + ")";
    }
    case "int.cast":
      if (attrs !== '{"mode":"wrap"}') throw Error("invalid cast");
      return wrap(a);
    case "int.add.wrap": return wrap(a + "+" + b);
    case "int.sub.wrap": return wrap(a + "-" + b);
    case "int.div.checked": return a + "/" + b;
    case "int.rem.checked": return a + "%" + b;
    case "int.mul.wrap": return wrap(a + "*" + b);
    case "int.shr.checked": return a + ">>shift(" + b + "," + width + "n)";
    case "int.shl.checked": return wrap(a + "<<shift(" + b + "," + width + "n)");
    case "select": return a + "?" + b + ":" + c;
    case "buffer.len": return "BigInt(" + a + ".length)";
    case "buffer.load": return "BigInt(" + a + "[indexOf(" + a + "," + b + ",1)])";
    case "buffer.store": return a + "[indexOf(" + a + "," + b + ",1)]=Number(" + c + ")";
    case "buffer.fill_range": return a + ".fill(Number(" + d + "),indexOf(" + a + "," + b + ",Number(" + c + ")),Number(" + b + "+" + c + "))";
    case "buffer.load.u64.le": return a + ".view.getBigUint64(Number(" + b + "),true)";
    case "buffer.store.u64.le": return a + ".view.setBigUint64(Number(" + b + ")," + c + ",true)";
    default: throw Error("unsupported opcode " + op);
    }
  }

  function split(s) {
    return s === "" ? [] : s.split(",");
  }
  function identifiers(s) {
    return split(s).map(arg => {
      const match = /^(v\d+):(?:u8|u32|u64|usize|bool|readbuf|mutbuf)$/.exec(arg);
      if (!match) throw Error("invalid block parameter");
      return match[1];
    });
  }
  function functionBody(body) {
    const rows = body.split("\n");
    const signature = /^(f\d+)\(([^)]*)\) -> \((u32|u64|bool)\) effects\([^)]*\) entry\(b0\)$/.exec(rows.shift());
    if (!signature) throw Error("invalid signature " + body.split("\n",1)[0]);
    const params = identifiers(signature[2]);
    const locals = new Set();
    const blocks = new Map();
    for (const row of rows) {
      const label = /^block b(\d+)\(([^)]*)\)$/.exec(row);
      if (!label) continue;
      const names = identifiers(label[2]);
      names.forEach(v => locals.add(v));
      blocks.set(label[1], names);
    }
    if (params.join() !== blocks.get("0").join()) throw Error("invalid entry");
    function jump(target) {
      const match = /^b(\d+)\((v\d+(?:,v\d+)*)?\)$/.exec(target);
      if (!match) throw Error("invalid branch target " + target);
      const names = blocks.get(match[1]), values = split(match[2] || "");
      if (names.length !== values.length) throw Error("wrong arity");
      const hazard = names.some((name, i) => values.slice(i + 1).includes(name));
      const moves = hazard ? "[" + names + "]=[" + values + "];"
                           : names.map((name,i) => name + "=" + values[i] + ";").join("");
      return moves + "pc=" + match[1] + ";continue;";
    }
    const code = [];
    for (const row of rows) {
      let m;
      if ((m = /^block b(\d+)\(/.exec(row))) code.push("case " + m[1] + ":");
      else if ((m = /^  ret\((v\d+)\)$/.exec(row))) code.push("return " + m[1] + ";");
      else if ((m = /^  jump (\S+)$/.exec(row))) code.push(jump(m[1]));
      else if ((m = /^  branch (v\d+) (\S+) (\S+)$/.exec(row)))
        code.push("if(" + m[1] + "){" + jump(m[2]) + "}else{" + jump(m[3]) + "}");
      else if ((m = /^  (?:(v\d+):(\w+)|_) = ([\w.]+)\((v\d+(?:,v\d+)*)?\)(?: (.+))?$/.exec(row))) {
        if (m[1]) locals.add(m[1]);
        code.push((m[1] ? m[1] + "=" : "") + expression(m[3], m[2], split(m[4] || ""), m[5]) + ";");
      } else if (row !== "end" && row !== "") throw Error("invalid statement " + row);
    }
    params.forEach(v => locals.delete(v));
    return "function " + signature[1] + "(" + params + "){let pc=0" + (locals.size ? "," + [...locals].join(",") : "")
         + ";while(true){switch(pc){\n" + code.join("\n") + "\ndefault:throw Error('invalid block')}}}";
  }
  const functions = source.split("\nfn ").slice(1).map(functionBody);
  function indexOf(buffer, at, count) {
    const i = Number(at);
    if (i < 0 || i + count > buffer.length) throw RangeError("buffer");
    return i;
  }
  function shift(n, bits) {
    if (n >= bits) throw RangeError("shift");
    return n;
  }
  if (scanHelpers) need([
    "be3da5234d7c5058bb655f4a7be7a18ff96a2f8ecbb1eaab131e6ac8bf7175c9",
    "37bf3e82eb331493ed239df48e48e9a11c945d4692dcb3de7c7b9bdd340a5eac"
  ].includes(hash(source)), "different parser helpers");
  const selected = scanHelpers ? "return [f3,f22,f28,f37];" : "return f0;";
  const entry = new Function("indexOf", "shift", '"use strict";\n' + functions.join("\n") + "\n" + selected)(indexOf, shift);
  return (input, output, work) => {
    for (const buf of [input, output, work])
      if (!buf.view) buf.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    if (scanHelpers) return entry;
    return Number(entry(input, output, work));
  };
}
function latin(bytes) {
  const pieces = [];
  for (let i = 0; i < bytes.length; i += 8192)
    pieces.push(String.fromCharCode(...bytes.subarray(i, i + 8192)));
  return pieces.join("");
}
function binary(raw) {
  const buf = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; ++i) buf[i] = raw.charCodeAt(i);
  return buf;
}
function little(...words) {
  const out = new Uint8Array(words.length * 8);
  const view = new DataView(out.buffer);
  words.forEach((v,i) => view.setBigUint64(8*i,BigInt(v),true));
  return latin(out);
}
function scannerCases(sources, hash) {
  const helpers = sources.map(src => translate(src, hash, true));
  const work = [new Uint8Array(32768),new Uint8Array(32768)];
  const count = {whitespace:0, strings:0, skips:0, keys:0};
  function check(raw, key) {
    const input = binary(raw);
    const i = ["whitespace","strings","skips","keys"].indexOf(key);
    const values = helpers.map((entry,k) => {
      work[k].fill(0xa5);
      const fn = entry(input,new Uint8Array(1),work[k])[i];
      return i===3 ? fn(input,work[k],0n) : fn(input,0n);
    });
    need(values[0]===values[1],"different scanner result");
    if (i===3) need(work[0].every((v,p)=>work[1][p]===v),"different key scratch");
    count[key]++;
  }
  function strings(raw) {
    for (const key of ["strings","skips","keys"]) check(raw,key);
  }
  for (let byte=0;byte<256;byte++) {
    const c = String.fromCharCode(byte);
    check(c+"  test", "whitespace");
    for (let i=0;i<8;i++) strings('"'+"a".repeat(i)+c+"a".repeat(15-i)+'"');
  }
  for (let n=0;n<=112;n++)
    for (const suffix of ['"',"",'\\n"','\\"abc"','\\u0041"','\xf0\x9f\xa7\xa9"'])
      strings('"'+"a".repeat(n)+suffix);
  return count;
}


// Only these five v2 programs need readable labels renamed to numeric
// SSA names. Require both their renamed digests and identical assembled
// bytes before running the renamed programs.
function rename(expanded) {
  const [header, ...functions] = expanded.replace(/\bbounded\b/g,"f1")
      .replace(/\bcount_if\b/g,"f2").split("\nfn ");
  const bodies = functions.map(fn => {
    const blocks = [...fn.matchAll(/^block (\w+)\(/gm)].map(m => m[1]);
    const variables = [...new Set([...fn.matchAll(/\b(\w+):(?:readbuf|mutbuf|u8|u32|u64|usize|bool)\b/g)]
        .map(m => m[1]))];
    return fn.split("\n").map((row, i) => {
      const at = row.indexOf(" {"), attrs = at < 0 ? "" : row.slice(at);
      const code = at < 0 ? row : row.slice(0,at);
      const renamed = code.replace(/\b\w+\b/g, (s, pos) => {
        if (variables.includes(s)) return "v" + variables.indexOf(s);
        if (blocks.includes(s) && code[pos+s.length] !== ".") return "b" + blocks.indexOf(s);
        return s;
      });
      const indent = i > 0 && row && !row.startsWith("block ") && row !== "end";
      return (indent ? "  " : "") + renamed + attrs;
    }).join("\n");
  });
  return [header,...bodies].join("\nfn ");
}

function need(ok, label) {
  if (!ok) throw Error(label);
}

function bytes(hex) {
  need(/^[0-9a-f]{64}$/.test(hex),"digest");
  return hex.match(/../g).map(s => String.fromCharCode(parseInt(s,16))).join("");
}

function u64(raw) {
  const data = binary(raw);
  const view = new DataView(data.buffer);
  need(data.length % 8 === 0, "word alignment");
  return Array.from({length:data.length/8}, (_,i) => {
    const n = Number(view.getBigUint64(8*i,true));
    need(Number.isSafeInteger(n),"inexact output");
    return n;
  });
}

function invoke(image, data, capacity = 1<<20, work = new Uint8Array(1<<20)) {
  const output = new Uint8Array(capacity);
  const n = image(binary(data),output,work);
  need(n <= capacity,"unhandled native status " + n);
  return latin(output.subarray(0,n));
}

function directSource(rewrite) {
  const rows = [
    "hia-asm.v2 hepta.hia.program.v8 agent_qualification", "exports(transform)",
    "# Explicit wrapping arithmetic, typed constants and entry parameters.",
    "fn transform(x:u8) -> (u8) effects() entry(entry)", "block entry(*)"
  ];
  if (rewrite) {
    rows.push("  increment:u8 = const 7", "  answer:u8 = int.add.wrap(x,increment)");
  } else {
    rows.push("  left:u8 = const 6", "  right:u8 = const 1",
              "  increment:u8 = int.add.wrap(left,right)",
              "  initial_answer:u8 = int.add.wrap(x,increment)", "  zero:u8 = const 0");
    let value = "initial_answer";
    for (let i=0; i<128; ++i) {
      const next = i===127 ? "answer" : "same_value_"+i;
      rows.push("  "+next+":u8 = int.add.wrap("+value+",zero)");
      value = next;
    }
  }
  return rows.concat("  ret(answer)","end","").join("\n");
}

function replay(read, hash, extended = false) {
  const fixture = name => read("runtime",name);
  const core = name => read("hepta","examples/hia_bootstrap/"+name+".hepta");
  const expand = translate(core("assembly_v2_frontend"),hash);
  const assembler = translate(core("selfhost"),hash);
  const digest = translate(core("sha256_stream"),hash);
  const outputs = {}, compiled = {};
  function checkedDigest(raw) {
    const work = new Uint8Array(1184);
    need(invoke(digest,"\0",32,work) === "" && invoke(digest,"\x01"+raw,32,work) === "",
         "stream preparation");
    const out = invoke(digest,"\x02",32,work);
    need(out === bytes(hash(raw)), "digest disagreement");
    return out;
  }
  for (const [name,pin] of Object.entries(roles)) {
    const src = fixture(name+".hepta");
    need(hash(src)===pin.source, "source drift "+name);
    const plain = invoke(expand,src), normalized = rename(plain);
    const a = invoke(assembler,plain), b = invoke(assembler,normalized);
    need(a===b && hash(a)===pin.flat && hash(normalized)===pin.renamed, "assembly mismatch "+name);
    compiled[name] = translate(normalized,hash);
    outputs[name] = {flat_bytes:a.length,flat_sha256:pin.flat};
  }

  const raw = fixture("hia_native_sdk_decision.json");
  const actual = fixture("hia_native_sdk_consumers.json");
  need(hash(raw)==="3c12e9f5179ac9a517b0daa01d49c62aff11ce536a153a00760baaa22f4c9a23",
       "timing report");
  need(hash(actual)==="d609830f4d3ae056a1e04499645c6bc5a2e50d7f49ba6f70c4704468f4f9f7cc",
       "consumer report");
  const d = JSON.parse(raw), c = JSON.parse(actual);
  need(c.artifact_sha256.A===d.images_sha256[0] && c.artifact_sha256.B===d.images_sha256[1],
       "different SDK images");
  const calls = c.calls.flatMap(row => {
    const [a,b,c,d] = row.wall_ns;
    return row.order==="ABBA" ? [a,b,d,c] : [b,a,c,d];
  });
  const measured = "HIAUSE01"+little(c.wall_through_cleanup_ns,c.update_ns,c.rollback_ns,...calls);
  const receipt = u64(invoke(compiled.consumer_costs,measured,64));
  need(receipt.join()==="2815086005,2718461349,5000049069,15,1,1,0,0","consumer totals");

  const history = d.history.flatMap(r => [r.adopt_ns,r.rollback_ns]);
  const rows = d.blocks.flatMap(r => [r.ab_a_ns,r.ab_b_ns,r.ba_a_ns,r.ba_b_ns]);
  function packet(extra, demand) {
    return "HIACTX01"+little(d.wall_through_cleanup_ns+extra,demand,1,...history,...rows);
  }
  const A = directSource(false), B = directSource(true);
  const payload = "HIABIND1" + checkedDigest(raw) + d.images_sha256.map(bytes).join("") +
      checkedDigest(packet(0,d.forecast_calls)) + bytes(roles.context_decision.flat) +
      checkedDigest(A) + checkedDigest(B) + A + B;
  const binding = checkedDigest(payload);
  need(binding===bytes("7775ace40a7b84f49a2d722d50136acfd59d4cb474691a776c69f1afce559789"),
       "unknown source binding");
  const cases = [[0,1000000000,1],[39416086642,1000000000,1],[39416086643,1000000000,0],
                 [0,414133907,0],[0,414133908,1],[0,1,0]];
  const choices = [];
  for (const [extra,demand,expected] of cases) {
    const signal = invoke(compiled.context_decision,packet(extra,demand),8);
    need(signal===little(expected), "forecast");
    const [at,n] = u64(invoke(compiled.context_source,binding+signal,16));
    const selected = payload.slice(at,at+n);
    need(selected===(expected?B:A),"source selection");
    const object = invoke(assembler,invoke(expand,selected));
    need(hash(object)===(expected ?
      "de51b29487fecf36ef6de036d6e23913c1c75751dbd36e72e6ef3749224fe7b5" :
      "d3259a94baa57476fb0e147a7927d78a11a18098b42c4bb00bf549dd006a1c60"),
      "wrong scalar object");
    choices.push({extra_ns:extra,demand,object_bytes:object.length});
  }

  const source = core("mcp_sdk_request");
  const fragment = fixture("mcp_sdk_request_words.hepta.inc");
  const pair = source+fragment, pin = extended ? checkedDigest(pair) : bytes(hash(pair));
  need(pin===bytes("17784ce93d1f4328efb4d970eea92722c03ddaa2780b7b1fcec17e7858192c50"),
       "different parser edit inputs");
  const variants = [0,1].map(bit => invoke(compiled.request_projection_edit,
      "HIAEDIT1"+little(bit)+pin+pair,319256));
  need(variants[0]===source &&
       hash(variants[1])==="5e7ad470dc1e91784772cde0689ce8fee78945a9bfb189c2d0fc4b001f405a46",
       "parser edit");
  need(invoke(compiled.request_projection_edit,"HIAEDIT1"+little(2)+pin+pair,319256)==="",
       "invalid choice");
  const traffic = fixture("hia_request_workload.json");
  need(hash(traffic)==="5885c6d5bbe24220dd522bcfae9390237b90b36aad3772091a262a29dc3aceaf",
       "MCP trial identity");
  const trial = JSON.parse(traffic), recorded = {};
  for (const [label, samples, demand, reverse] of [
    ["one_trace",trial.training_blocks,trial.training.messages,false],
    ["sustained_forecast",trial.training_blocks,100000000,false],
    ["reverse_forecast",trial.training_blocks,100000000,true],
    ["holdout_projection",trial.holdout_blocks,100000000,false]
  ]) {
    const calibration = trial.adapter_history_ns.flatMap(([a,b])=>reverse?[b,a]:[a,b]);
    const observed = samples.flatMap(row=>{
      const arm = [row.ab_a_ns,row.ab_b_ns,row.ba_a_ns,row.ba_b_ns];
      return reverse ? arm.reverse() : arm;
    });
    const frame = "HIACTX01"+little(trial.wall_through_training_ns,demand,1,...calibration,...observed);
    need(hash(frame)===trial[label].frame_sha256, "different MCP timing frame");
    const bit = invoke(compiled.context_decision,frame,8);
    need(bit===little(0) && trial[label].signal==="keep_baseline", "different MCP timing decision");
    need(invoke(compiled.request_projection_edit,"HIAEDIT1"+bit+pin+pair,319256)===source,
         "unexpected parser source");
    recorded[label]=trial[label].signal;
  }
  const scanReport = fixture("hia_scan_workload.json");
  need(hash(scanReport)==="9f1291ae2233a4234084c1a226b21962471dddd83d120f3ea85a6f9df63be97c",
       "ASCII trial identity");
  const scans = JSON.parse(scanReport), scanResult = {};
  const scanPair = source + fixture("mcp_sdk_request_ascii.hepta.inc");
  const scanPin = extended ? checkedDigest(scanPair) : bytes(hash(scanPair));
  need(scanPin===bytes("fdb497fcfb0436dab0afdc1cfe79e7ba4037b2563a88f2c78fbaf179d7444c17"),
       "different ASCII edit inputs");
  for (const [label,samples,demand,reverse] of [
    ["one_trace",scans.training_blocks,scans.training.messages,false],
    ["sustained_forecast",scans.training_blocks,100000000,false],
    ["reverse_forecast",scans.training_blocks,100000000,true],
    ["holdout_projection",scans.holdout_blocks,100000000,false]
  ]) {
    const calibration = scans.adapter_history_ns.flatMap(([a,b])=>reverse?[b,a]:[a,b]);
    const observed = samples.flatMap(row=>{
      const arm = [row.ab_a_ns,row.ab_b_ns,row.ba_a_ns,row.ba_b_ns];
      return reverse ? arm.reverse() : arm;
    });
    const frame = "HIACTX01"+little(scans.wall_through_training_ns,demand,1,...calibration,...observed);
    need(hash(frame)===scans[label].frame_sha256, "different ASCII timing frame");
    const bit = invoke(compiled.context_decision,frame,8);
    const expected = ["sustained_forecast","holdout_projection"].includes(label);
    need(bit===little(expected?1:0) && scans[label].signal===(expected?"consider_rewrite":"keep_baseline"),
         "different ASCII timing decision");
    // A reverse comparison can only attest to an opposite-direction
    // signal. Source editing here is restricted to forward comparisons.
    if (!reverse) {
      const rendered = invoke(compiled.request_scan_edit,"HIAEDIT1"+bit+scanPin+scanPair,322271);
      need(hash(rendered)===scans.source_sha256[expected?1:0],"wrong scanner source");
      if (label==="sustained_forecast") variants.push(rendered);
    }
    scanResult[label]=scans[label].signal;
  }
  const parser = variants.map(s => translate(s,hash));
  const catalog = read("hepta","docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json");
  need(hash(catalog)==="e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9",
       "catalog drift");
  const requests = JSON.parse(catalog).tools.flatMap(({name},i) =>
    [{},{catalog_sha256:hash(catalog),request_key:"workload/1"},
     {value:Array.from({length:8},(_,j)=>123456*j)}].map(args =>
       JSON.stringify({id:i+1,jsonrpc:"2.0",method:"tools/call",params:{name,arguments:args}})));
  requests.push(JSON.stringify({id:1,jsonrpc:"2.0",method:"initialize",params:{}}),
    JSON.stringify({jsonrpc:"2.0",method:"notifications/initialized"}),"","{}",'{"jsonrpc":"2.0"}');
  const fields = ["", ...Array.from({length:25},(_,i)=>"a".repeat(i)), "\t","\r\n",
    'abc"defghijklmnopqrst',"abcdefghi\\123456789","abcdefghijklmnopqrstuvwxyz",
    "\x01\x1e\x1a","one two three","abc \x7f def","\xf0\x9f\xa7\xa9",
    "\xe8\xbe\x93\xe5\x85\xa5\xe8\xbe\x93\xe5\x87\xba",A];
  requests.push(...fields.map((text,i)=>JSON.stringify({id:i+2,jsonrpc:"2.0",method:"tools/call",
    params:{name:"hia_artifact",arguments:{text}}})));
  const status = {};
  for (const raw of requests) {
    const [left,right,third] = parser.map(fn => {
      const out = new Uint8Array(160), scratch = new Uint8Array(32768);
      return [fn(binary(raw),out,scratch),latin(out),latin(scratch)];
    });
    need(left.every((v,i)=>v===right[i] && v===third[i]), "parser differential");
    status[left[0]] = (status[left[0]]??0)+1;
  }
  const helper_cases = scannerCases([variants[0], variants[2]], hash);
  const built = [];
  if (extended) {
    const wide = name => translate(read("hepta","experiments/hia_wide_direct/"+name+".hepta"),hash);
    const select = wide("selector"), bounded = wide("bounded");
    const expected = [
      ["82d0f66ecb2bf7b485b9fb55e16b47b4a1e8318d9c77765a5624f264fc771c54",
       "fc57563512c29202c9b07869bdfaa0014efc030ae8fcef5a7742b0e24c67523e"],
      ["a19b3943e3a9a97e711869db2e05b97795bfefe0c51874745f0dcaef242f9d27",
       "d444d48de33412d2a77aa22bfad20e570300bfb4b4354749fd71f0e1f74e4f10"],
      ["f3bfe563380a6eb81e570b3f4482580a5e09b3cad1457ba30f6ddc2b0fcac4ac",
       "f386ce2fddb9929a009cfe05338941dba8b41be47ca7ab2deaf2a619ce5539f3"]
    ];
    for (let i=0;i<3;i++) {
      for (const [k,mode] of ["F","O"].entries()) {
        const tagged = invoke(select,mode+variants[i]);
        need(tagged.startsWith("HBR1"),"missing recursion profile");
        const product = invoke(bounded,tagged,1<<20,new Uint8Array(3<<20));
        need(hash(product)===expected[i][k],"mismatched request component");
        built.push({index:i,mode,bytes:product.length,sha256:hash(product)});
      }
    }
  }
  return {schema:"hepta.audit.hia_context_reference.v1",outputs,choices,consumer_result:receipt,
          helper_cases,recorded_mcp:recorded,recorded_scan:scanResult,parser_descriptors:requests.length,status,parser_assemblies:built,
          executed_machine_code:false,started_worker:false};
}

if (typeof process!=="undefined" && process.versions?.node) {
  const {readFileSync} = await import("node:fs");
  const {createHash} = await import("node:crypto");
  const {fileURLToPath} = await import("node:url");
  const {dirname,resolve} = await import("node:path");
  const [, , root, mode] = process.argv;
  need(root && process.argv.length<=4 && (!mode || mode==="extended"),
       "supply ROOT [extended]");
  const roots = {runtime:dirname(fileURLToPath(import.meta.url)),hepta:resolve(root)};
  const read = (group,path) => readFileSync(resolve(roots[group],path),"latin1");
  const hash = raw => createHash("sha256").update(raw,"latin1").digest("hex");
  console.log(JSON.stringify(replay(read,hash,mode==="extended"),null,2));
}
