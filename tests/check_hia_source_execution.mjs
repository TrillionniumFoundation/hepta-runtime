// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Offline, development-only HIA source reference execution, Node.js 18+.
// Run node tests/check_hia_source_execution.mjs "$CURRENT" [hosted|mcp] from
// hepta-runtime, with Hepta 632c7a928a762b2de842fed56f4d658ad07ff675.
// Only the six pinned HIA programs can be translated into JS functions.
// The HIA assembler itself handles all remaining source inputs as byte data.
// All binary strings use Latin-1. Progress goes to stderr. Allow several
// minutes. No external program or emitted ELF is started by this check.

// Independent scalar backend for this fixed HIA source set. Do not accept unknown code.
function translate(source, hash) {
  const allowed = [
    "31c073f9dbf2cfeca72b3468debeb08fceedfc7a5851e5184e305255675929b8",
    "e2283720b88f52068e0b82ca4741f6efff5f346848fc4fabadc523b1f2a9b569",
    "30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35",
    "6068463ef08e946eee926b8f2c57af48945dfeb2d28460f84c63b6ff55610de7",
    "b34817be433bbefa521c8ca345f1660c50e9ababc38eba21021ec1d787f3c813",
    "6191120f95706f3c8555a6850f251471673a071421ff0c90d2a94dab61e9039a"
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
    const signature = /^(f\d+)\(([^)]*)\) -> \((u32|u64)\) effects\([^)]*\) entry\(b0\)$/.exec(rows.shift());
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
    return "function " + signature[1] + "(" + params + "){let pc=0," + [...locals].join(",")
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
  const entry = new Function("indexOf", "shift", '"use strict";\n' + functions.join("\n") + "\nreturn f0;")(indexOf, shift);
  return (input, output, work) => {
    for (const buf of [input, output, work])
      if (!buf.view) buf.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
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

function sourceKits(sources, hash, progress) {
  function checked(value, reason) { if (!value) throw Error(reason); }
  const compiler = translate(sources.selfhost, hash);
  const packer = translate(sources.source_build_packer, hash);
  const policy = translate(sources.source_build_policy, hash);
  const flat = {};
  const image = new Uint8Array(1 << 20);
  const scratch = new Uint8Array(1 << 20);
  function compile(program) {
    image.fill(0);
    scratch.fill(0);
    const n = compiler(program, image, scratch);
    checked(n > 0 && n <= image.length, "compiler refused source");
    return image.subarray(0,n);
  }

  // Match the phase boundaries of the native source-build transport.
  function drive(operation, raw, expected) {
    const wire = binary(raw);
    const output = new Uint8Array(4 << 20);
    const work = new Uint8Array(65536 + image.length);
    const state = new DataView(work.buffer);
    const get = at => Number(state.getBigUint64(at, true));
    const put = (at, n) => state.setBigUint64(at, BigInt(n), true);
    function step(phase, data) {
      put(0, phase);
      return policy(data, output, work);
    }
    const argv = binary(little(1, operation.length) + operation);
    checked(step(0, argv) === 0, "builder argument refusal");
    let rc = step(1, wire);
    let count = 0;
    while (rc === 0) {
      rc = step(2, wire);
      if (rc !== 1) break;
      checked(count < expected.length && get(56) + get(64) <= wire.length, "invalid selection");
      const selected = wire.subarray(get(56), get(56) + get(64));
      const name = expected[count++];
      checked(latin(selected) === sources[name], "source selection drift");
      const bytes = compile(selected);
      if (operation === "build") {
        if (flat[name]) checked(flat[name] === latin(bytes), "unstable code generation");
        flat[name] = latin(bytes);
      } else checked(flat[name] === latin(bytes), "recompilation drift");
      work.set(bytes, 65536);
      put(72, bytes.length);
      rc = step(3, wire);
    }
    if (rc === 2) {
      checked(operation === "pack" && step(4, wire) === 0, "packer not selected");
      checked(get(80) <= output.length, "bad packer input limit");
      const frame = output.slice(0, get(80));
      scratch.fill(0);
      output.fill(0);
      const n = packer(frame, output, scratch);
      checked(n > 0 && n <= output.length, "packer refusal");
      put(72, n);
      rc = step(5, wire);
    } else if (rc === 3) {
      checked(operation === "build", "unexpected completed build");
      rc = 0;
    }
    if (rc !== 0) return {rc, count};
    checked(count === expected.length && get(88) > 0 && get(88) <= output.length, "bad result extent");
    return {rc, count, bytes: latin(output.subarray(0, get(88)))};
  }

  const names = ["source_build_policy", "selfhost", "source_build_packer"];
  const pins = {
    source_build_policy: [
      "f9098329da8898855d994213bc226bb97033cf9c1f875c2793805157a36f7729",
      "1f30858f2246faa0b379277af6c64c1bd8c3c41498322f3237221dcec4bc43ac",
      "66a21421954541ebb16582ea24b36e67fcd0942173c177d7216a0a970c540cf1"
    ],
    hosted_worker_manifest_v2: [
      "a7eb089ebab2cc80a85ce1a10e24d833004e198594bdaa3a9ec3ba4340265233",
      "c65480f018b61f7416254175275f6055b9def6bf6222cf626886cdc94599b4cb",
      "57cf9b730580114af902d99499216cffaff5af3b94f470f59984bb570c6a6b42"
    ]
  };
  const kits = [];
  for (const [first, [sourcePin, kitPin, elfPin]] of Object.entries(pins)) {
    const expected = [first, names[1], names[2]];
    // The transport always calls its first role source_build_policy.hepta.
    const source = "HIAREL01" + little(3,0) + names.map((base, i) => {
      const filename = base + ".hepta";
      const raw = sources[expected[i]];
      return little(filename.length, 256, raw.length) + filename + raw;
    }).join("");
    checked(hash(source) === sourcePin, "source envelope drift");
    const bad = drive("build", source.slice(0, -1), expected);
    checked(bad.rc === 16 && bad.count === 0, "truncation accepted");
    const built = drive("build", source, expected);
    checked(built.rc === 0 && hash(built.bytes) === kitPin, "compiled envelope drift");
    progress(first, built.bytes.length, "build");
    const packed = drive("pack", built.bytes, expected);
    checked(packed.rc === 0 && hash(packed.bytes) === elfPin, "packed ELF drift");
    progress(first, packed.bytes.length, "pack");
    const i = built.bytes.indexOf("source_build_policy.hepta.bin") + "source_build_policy.hepta.bin".length;
    checked(i > 29, "missing policy image");
    const changed = built.bytes.slice(0,i) + String.fromCharCode(built.bytes.charCodeAt(i) ^ 1) + built.bytes.slice(i+1);
    const mismatch = drive("pack", changed, expected);
    checked(mismatch.rc === 19 && mismatch.count === 1, "wrong policy bytes accepted");
    kits.push({policy: first, source_sha256: sourcePin, kit_sha256: kitPin, elf_sha256: elfPin,
               elf_bytes: packed.bytes.length, truncated_refused: true, changed_image_refused: true});
  }
  const compilerPin = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96";
  checked(hash(flat.selfhost) === compilerPin, "wrong self-assembly image");
  return {kits, compilerPin, compile, flat};
}

function manifestCheck(policy, table, helpers, compiler, inventory, hash, progress) {
  function checked(ok, msg) { if (!ok) throw Error(msg); }
  const output = new Uint8Array(1 << 20);
  const work = new Uint8Array(65536 + output.length);
  const state = new DataView(work.buffer);
  const command = binary(little(1, 5) + "build");
  const results = [];
  let refused = 0;
  function run(name, mode, role, values) {
    function call(wire, status) {
      work.fill(0);
      output.fill(0);
      checked(policy(command, output, work) === 0, "argument refusal");
      state.setBigUint64(0, 1n, true);
      const data = binary(wire);
      const rc = policy(data, output, work);
      checked(rc === status, "wrong disposition for " + name + " expected " + status + " got " + rc);
      const n = Number(state.getBigUint64(88, true));
      if (status === 16) {
        checked(n === 0, "unexpected result length");
        refused++;
        return;
      }
      checked(n > 0 && n <= output.length, "length out of range");
      state.setBigUint64(0, 2n, true);
      checked(policy(data, output, work) === 3, "no final result");
      return latin(output.subarray(0, n));
    }
    function frame(parts) {
      return "HIAHMF02" + little(mode, role, parts.length + 1)
             + [...parts, table].map(s => little(s.length) + s).join("");
    }
    const wire = frame(values);
    const result = call(wire, 0);
    checked(hash(result) === inventory[name], "manifest drift " + name);
    results.push(result);
    call(wire.slice(0,-1) + String.fromCharCode(wire.charCodeAt(wire.length-1) ^ 1), 16);
    call("HIAWMF03" + wire.slice(8), 16);
    for (const [i, value] of values.entries()) {
      const copy = values.slice();
      copy[i] = String.fromCharCode(value.charCodeAt(0) ^ 1) + value.slice(1);
      call(frame(copy), 16);
    }
    progress(name, result.length, refused);
  }
  for (const [stem, parts] of Object.entries(helpers))
    run(stem + ".json", 1, results.length + 1, [parts.source, parts.flat, compiler]);
  run("helpers_bundle.json", 2, 0, results.slice(0,10));
  run("report_bundle.json", 3, 0, results.slice(10,12));
  run("worker-bundle.json", 4, 0, results.slice(12,14));
  checked(results.length === 15 && refused === 80, "wrong counts");
  return {manifests: results.length, refused, native_helpers_sha256: hash(results.at(-1))};
}

function wideCheck(sources, entries, hash, progress) {
  function checked(value, reason) { if (!value) throw Error(reason); }
  const select = translate(sources.selector, hash), assemble = translate(sources.bounded, hash);
  const output = new Uint8Array(1 << 20), scratch = new Uint8Array(3 << 20);
  function run(f, data) {
    output.fill(0);
    scratch.fill(0);
    const n = f(binary(data), output, scratch);
    if (n === 0xffffffff) return null;
    checked(n > 0 && n <= output.length, "unexpected code " + n);
    return latin(output.subarray(0,n));
  }
  const results = [];
  for (const [name, profile, sourcePin, flatPin, objectPin] of entries) {
    const src = sources[name];
    checked(hash(src) === sourcePin, name + " source differs");
    const tagged = profile === "HBR1";
    if (tagged) checked(run(assemble, src) === null, name + " accepted without HBR1");
    else checked(profile === "ordinary", "unknown profile");
    let pair = [];
    for (let [mode, pin] of [[tagged ? "F":"f", flatPin], [tagged ? "O":"o",objectPin]]) {
      const request = run(select, mode + src);
      checked(request !== null, "selector refused " + name);
      if (tagged) checked(request.startsWith("HBR1"), "missing HBR1");
      if (mode === "f") checked(request === src, "altered source");
      const image = run(assemble, request);
      checked(image !== null && hash(image) === pin, name + " image differs " + mode);
      pair.push(image);
      progress(name, mode, image.length);
    }
    const [flat,obj] = pair;
    checked(obj.startsWith("\x7fELF\x02\x01") && obj.slice(16,20) === "\x01\x00\x3e\x00", "wrong ELF");
    const view = new DataView(binary(obj).buffer);
    const get64 = k => Number(view.getBigUint64(k, true));
    const shoff = get64(40), entsize = view.getUint16(58, true), count = view.getUint16(60, true);
    checked(entsize === 64 && shoff + count * 64 <= obj.length, "wrong section extent");
    const code = [];
    for (let i=0; i<count; i++) {
      const at = shoff + entsize*i;
      if ((get64(at + 8) & 4) === 0) continue;
      const start = get64(at + 24), size = get64(at + 32);
      checked(start + size <= obj.length, "invalid code extent");
      code.push(obj.slice(start,start+size));
    }
    checked(code.length === 1 && code[0] === flat, "ELF code section differs");
    results.push({name,profile,flat_bytes:flat.length,elf_bytes:obj.length});
  }
  return results;
}

function verifyMcpSources(read, hash, progress) {
  function checked(ok, reason) { if (!ok) throw Error(reason); }
  const folder = "experiments/hia_wide_direct/";
  const listing = read("current", folder + "native.list");
  const pin = "f8cf254f984ac241abe9e12f7c1121a51418eccd9416b1f2c7aeb923b28497d0";
  checked(hash(listing) === pin, "unknown MCP source set");
  const entries = listing.trimEnd().split("\n").map(row => row.split(" "));
  const names = new Set(entries.map(([name]) => name));
  const tagged = entries.filter(row => row[1] === "HBR1").length;
  checked(entries.length === 62 && names.size === 62 && tagged === 3, "wrong MCP coverage");
  const sources = {
    bounded: read("current", folder + "bounded.hepta"),
    selector: read("current", folder + "selector.hepta")
  };
  for (const name of names)
    sources[name] = read("current","examples/hia_bootstrap/" + name + ".hepta");
  const images = wideCheck(sources, entries, hash, progress);
  const flat = images.reduce((n,row) => n + row.flat_bytes, 0);
  const obj = images.reduce((n,row) => n + row.elf_bytes, 0);
  checked(flat === 9339872 && obj === 9375768, "wrong size totals");
  return {
    schema: "hepta.audit.hia.mcp_reference_execution.v1",
    hepta: "632c7a928a762b2de842fed56f4d658ad07ff675",
    input_list_sha256: pin, flat_bytes: flat, elf_bytes: obj, images,
    code_sections_equal: images.length, untagged_recursion_refused: tagged,
    elf_execution: false, worker_started: false
  };
}

function verifySources(read, hash, progress) {
  function checked(ok, msg) { if (!ok) throw Error(msg); }
  const reference = read("runtime", "tests/hia_collection_prepare.py");
  const accepted = [
    "3066be681d5004cdd25a3f070535626204af07409815f6b7afc6b71bad34eaed",
    "a4c071e91e2294d3d4370aa16e57d31785541cf961f9183d1bbf3a631430fa1c"
  ];
  checked(accepted.includes(hash(reference)), "unknown reference pins");
  const data = reference.split("INVENTORY = {")[1].split("}")[0];
  const inventory = Object.fromEntries(Array.from(
    data.matchAll(/"([^"]+)": "([a-f0-9]{64})"/g), ([, name, digest]) => [name, digest]
  ));
  checked(Object.keys(inventory).length === 29, "wrong inventory extent");
  const catalogName = "HIA_AGENT_NATIVE_TOOL_CATALOG.json";
  const catalog = read("current", "docs/" + catalogName);
  checked(hash(catalog) === inventory[catalogName] && JSON.parse(catalog).tools.length === 12,
          "catalog mismatch");
  const raw = read("runtime", "tests/hosted_worker_manifest_v2.hiastd.hex")
    .split("\n").filter(line => !line.startsWith("#")).join("");
  checked(/^(?:[a-f0-9]{2}){13690}$/.test(raw), "bad table encoding");
  const table = raw.match(/../g).map(v => String.fromCharCode(parseInt(v, 16))).join("");
  checked(hash(table) === "25fe807f90da61c98ab4a2b50ed291064283df0ac287ad54a49515c2e3c9af1f",
          "table digest mismatch");
  const source = name => read("current", "examples/hia_bootstrap/" + name + ".hepta");
  const sources = {
    selfhost: source("selfhost"),
    source_build_policy: source("source_build_policy"),
    source_build_packer: source("source_build_packer"),
    hosted_worker_manifest_v2: read("runtime", "tests/hosted_worker_manifest_v2.hepta")
  };
  const binder = translate(sources.hosted_worker_manifest_v2, hash);
  const names = [
    "agent_binary64_format", "agent_binary64", "agent_data_json", "agent_identity",
    "execution_budget", "owned_lease_transition", "retirement_state", "slot_ledger",
    "slot_result", "worker_request", "worker_report", "json_wire"
  ];
  const inputs = names.map(stem => source(stem === "slot_result" ? "slot_status_result" : stem));
  const {kits, compilerPin, compile, flat} = sourceKits(sources, hash, progress);
  const helpers = {};
  for (const [i, stem] of names.entries()) {
    const text = inputs[i];
    const image = latin(compile(binary(text)));
    const name = stem.replaceAll("_","-") + ".image.bin";
    checked(hash(image) === inventory[name], "helper image changed " + name);
    helpers[stem] = {source: text, flat: image};
    progress(name, image.length, "assembled");
  }
  const manifests = manifestCheck(binder, table, helpers, flat.selfhost, inventory, hash, progress);
  return {
    schema: "hepta.audit.hia.hosted_manifest_source_execution.v1",
    hepta: "632c7a928a762b2de842fed56f4d658ad07ff675",
    compiler_sha256: compilerPin, source_kits: kits,
    images: names.length, ...manifests,
    elf_execution: false, worker_started: false
  };
}

if (typeof process !== "undefined" && process.versions?.node) {
  const {readFileSync} = await import("node:fs");
  const {resolve} = await import("node:path");
  const {createHash} = await import("node:crypto");
  const mode = process.argv[3] ?? "hosted";
  if (![3,4].includes(process.argv.length) || !["hosted","mcp"].includes(mode))
    throw Error("supply the current Hepta checkout root followed by hosted or mcp");
  const roots = {runtime: process.cwd(), current: resolve(process.argv[2])};
  const read = (domain, path) => readFileSync(resolve(roots[domain], path), "latin1");
  const hash = value => createHash("sha256").update(value, "latin1").digest("hex");
  const run = mode === "hosted" ? verifySources : verifyMcpSources;
  const report = run(read, hash, (...args) => console.error(...args));
  console.log(JSON.stringify(report, null, 2));
}
