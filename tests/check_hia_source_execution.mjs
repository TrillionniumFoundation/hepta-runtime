// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Offline, development-only HIA source reference execution, Node.js 18+.
// Run node tests/check_hia_source_execution.mjs "$CURRENT" MODE from
// hepta-runtime, with Hepta 632c7a928a762b2de842fed56f4d658ad07ff675.
// Only the twenty pinned HIA programs can be translated into JS functions.
// The HIA assembler itself handles all remaining source inputs as byte data.
// All binary strings use Latin-1. Progress goes to stderr. Allow several
// minutes. No external program or emitted ELF is started by this check.

// Independent scalar backend for this fixed HIA source set. Do not accept unknown code.
function translate(source, hash) {
  const allowed = [
    "b7528ad3cc768fdf6489a177f5c5a8c01b9bc96e80bce39610958e44aa4801c0",
    "70e70308df2dd9951549c5528ba97a800f0961288f37f97048b318961d7d0795",
    "1f270bf6c5cb28c25c4916a046b3f962643364a56906fa0b2b7b499916e04647",
    "96a27de1e09405d1893adf46980e473dc369e37350d6cf52035b25f673629bca",
    "fbd8e74c95458534c61bdd06ce90dfc1a0fb46950df366846b29c3670a8359b9",
    "874a149513cb364c4716bef05d97f1b32d274cf574a101c8a740052243f60194",
    "be3da5234d7c5058bb655f4a7be7a18ff96a2f8ecbb1eaab131e6ac8bf7175c9",
    "cb6210211f478512f3c76a997da494cfe95786fafdf7f3ea01ced37d4f544fdd",
    "1b7bc5b1a266d88a814f7d4e73e92528b2e64574d35d076641662353ae62c56d",
    "914aa705293e06be3dfded735aa44a07219600186b9d800fa9beb6c0f74dea6c",
    "ac37402323cc1ff67db14db206eadf9109adec3f1a60e479f78b124479d12709",
    "f1e80804e135fadd74e6fb4ee6f63f6b7359bf21ad28fccd9ca7ff356cc2be2a",
    "ad6354b753fadae807153084199f325274b67a2896df96415d2873d993cdd396",
    "b1149bb77c6cfe31b344ae220eae888ff8a93dcb73f75981932d28a697967226",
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


function composeMcp(sources, images, lineage, admissible, hash, progress, capture) {
  function need(ok, reason) { if (!ok) throw Error(reason); }
  const specs = {
    bridge: ["HIAJBP01", 8 << 20, 4096],
    audit: ["HIARAU05", 16 << 20, 4096],
    service: ["HIAMSP03", admissible.products.service.size, 65536]
  };
  need(Object.keys(images).length === 62 && Object.keys(lineage.roles).length === 64,
       "incomplete MCP source inventory");
  const paths = new Set(), roles = new Set();
  const products = {}, result = {};
  function unhex(s) {
    need(/^[a-f0-9]{64}$/.test(s), "invalid image digest");
    return s.match(/../g).map(v => String.fromCharCode(parseInt(v,16))).join("");
  }
  let calls = 0;
  for (const [family, [magic, capacity, workBytes]] of Object.entries(specs)) {
    const reference = admissible.products[family];
    function component(role) {
      const key = family + ":" + role;
      const file = lineage.roles[key];
      const match = /^examples\/hia_bootstrap\/([a-z0-9_]+)\.hepta$/.exec(file);
      need(match && !roles.has(key), "missing or repeated role " + key);
      const body = images[match[1]];
      need(body && hash(body) === lineage.bodies[file], "wrong MCP body " + key);
      paths.add(file);
      roles.add(key);
      return {bytes: body, source: sources[match[1]]};
    }
    const packer = component("packer");
    need(hash(packer.bytes) === reference.packer, "packer image drift");
    const run = translate(packer.source, hash);
    const parts = reference.roles.map(role => family === "service" && Object.hasOwn(products,role)
      ? products[role] : component(role).bytes);
    const pins = family === "service" ? unhex(hash(products.bridge)) + unhex(hash(products.audit)) : "";
    const body = parts.join("");
    const packet = magic + little(...parts.map(p => p.length)) + pins + body;
    need(hash(packet) === reference.packet, family + " input drift");
    const output = new Uint8Array(capacity), work = new Uint8Array(workBytes);
    const seen = new Set();
    function invoke(name, data, expected) {
      need(Object.hasOwn(reference.cases,name) && !seen.has(name), "unknown case " + name);
      seen.add(name);
      output.fill(0);
      work.fill(0);
      const n = run(binary(data), output, work);
      need(n === expected, family + "/" + name + " returned " + n + " expected " + expected);
      calls++;
    }
    invoke("complete", packet, reference.size);
    const image = latin(output.subarray(0,reference.size));
    need(image.startsWith("\x7fELF\x02\x01") && image.slice(16,20) === "\x02\x00\x3e\x00",
         "expected Linux x86-64 executable");
    need(image.endsWith(body) && hash(image) === reference.product, family + " executable drift");
    products[family] = image;
    invoke("truncated", packet.slice(0,-1), 0xffffffff);
    invoke("trailing", packet + "\0", 0xffffffff);
    invoke("wrong-magic", little(0) + packet.slice(8), 0xffffffff);
    if (family === "audit") {
      invoke("empty", "", 0xffffffff);
      invoke("old-composition-version", "HIARAU01" + packet.slice(8), 0xffffffff);
      for (const [i,role] of reference.roles.entries()) {
        const offset = 8 + 8*i;
        invoke("empty-" + role, packet.slice(0,offset) + little(0) + packet.slice(offset+8), 0xffffffff);
      }
    }
    need(seen.size === Object.keys(reference.cases).length, "incomplete control set");
    result[family] = {bytes:image.length, sha256:hash(image), cases:seen.size};
    progress(family,image.length,seen.size);
  }
  need(paths.size === 62 && roles.size === 64 && calls === 35, "incomplete packaging coverage");
  if (capture) capture({"hia-mcp-job-bridge":products.bridge, "hia-mcp-request-audit":products.audit,
                        "hia-mcp-service":products.service});
  return {products:result, distinct_sources:paths.size, roles:roles.size, calls, refusals:calls-3};
}

function verifyMcpPackage(read, hash, progress, capture) {
  function need(ok, reason) { if (!ok) throw Error(reason); }
  const folder = "experiments/hia_wide_direct/";
  function pinned(name, pin) {
    const raw = read("current", folder + name);
    need(hash(raw) === pin, name + " differs");
    return raw;
  }
  const listing = pinned("native.list","f8cf254f984ac241abe9e12f7c1121a51418eccd9416b1f2c7aeb923b28497d0");
  const records = JSON.parse(pinned("package.json","bdb1ed8b5c4cadd150f18b0042a92d84febd65f144c649a6ef831f68f078129b"));
  const lineage = JSON.parse(pinned("lineage.json", records.lineage));
  const entries = listing.trimEnd().split("\n").map(v => v.split(" "));
  const select = translate(read("current", folder + "selector.hepta"),hash);
  const assemble = translate(read("current", folder + "bounded.hepta"),hash);
  const output = new Uint8Array(1<<20), scratch = new Uint8Array(3<<20);
  function run(program, input) {
    output.fill(0);
    scratch.fill(0);
    const n = program(binary(input), output, scratch);
    need(n > 0 && n <= output.length, "assembly refused");
    return latin(output.subarray(0,n));
  }
  const sources = {}, images = {};
  for (const [name,profile,pin,flat] of entries) {
    const raw = read("current","examples/hia_bootstrap/" + name + ".hepta");
    need(hash(raw) === pin && ["ordinary","HBR1"].includes(profile), "unknown source " + name);
    const request = run(select, (profile === "HBR1" ? "F" : "f") + raw);
    const image = run(assemble, request);
    need(hash(image) === flat, "wrong flat image " + name);
    images[name] = image;
    sources[name] = raw;
    progress(name,image.length,"flat");
  }
  return {
    schema:"hepta.audit.hia.mcp_reference_packaging.v1",
    hepta:"632c7a928a762b2de842fed56f4d658ad07ff675",
    reference_checkout:lineage.checkout,
    ...composeMcp(sources, images, lineage, records, hash, progress, capture),
    elf_execution:false, worker_started:false
  };
}

function sessionHarness(sources,hash) {
  const sdk = translate(sources.mcp_sdk_request,hash);
  const session = translate(sources.mcp_service_session,hash);
  const start = 64 + 262144*72 + (8<<20);
  const frame = new Uint8Array(160), scratch = new Uint8Array(32768);
  const work = new Uint8Array(start+256), state = new DataView(work.buffer);
  const output = new Uint8Array((16<<20)+512);
  const desc = new DataView(output.buffer);
  const field = at => Number(desc.getBigUint64(at,true));
  return request => {
    const raw = JSON.stringify({jsonrpc:"2.0",...request});
    const data = binary(raw);
    scratch.fill(0); frame.fill(0);
    const n = sdk(data,frame,scratch);
    state.setBigUint64(start+8,BigInt(n),true);
    work.set(frame,start+16);
    const status = session(data,output,work);
    const phase = Number(state.getBigUint64(start,true));
    if(status===0xffffffeb) return {
      n, status, phase, magic:latin(output.subarray(0,8)), action:field(8), role:field(32),
      id:raw.slice(field(16),field(16)+field(24)), args:raw.slice(field(40),field(40)+field(48)),
      modern:field(56)
    };
    return {n,status,phase,wire:status<=output.length?latin(output.subarray(0,status)):null};
  }
}

function verifySlot(read, hash, progress) {
  function need(ok, reason) { if (!ok) throw Error(reason); }
  const current = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9";
  const archived = "5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68";
  const active = read("current","docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json");
  const legacy = read("runtime","src/mcp/hia_tool_catalog_c703_native_v1.json");
  need(hash(active) === current && hash(legacy) === archived, "unexpected catalogs");
  const readProgram = name => read("current","examples/hia_bootstrap/" + name + ".hepta");
  const program = name => translate(readProgram(name),hash);
  const refusals = [];
  function refused(ok, name) {
    need(ok, "expected refusal " + name);
    refusals.push(name);
  }

  // Keep the original numeric tokens, including 18446744073709551615.
  const tools = JSON.parse(active).tools.map(t => t.name);
  const rows = active.match(/^    \{\n[\s\S]*?^    \}/gm);
  need(rows.length === 12 && rows.length === tools.length, "wrong public tool inventory");
  const expectedRows = rows.map((row, i) => {
    const compact = row.replace(/"(?:\\.|[^"\\])*"|[ \t\r\n]+/g, t => t.startsWith('"') ? t : "");
    const title = tools[i].replaceAll("_"," ").toUpperCase();
    return '{"title":' + JSON.stringify(title) + "," + compact.slice(1);
  });
  const expectedCatalog = '{"tools":[' + expectedRows.join(",") + "]}\n";
  const work = new Uint8Array(32<<20), output = new Uint8Array((16<<20)+512);
  const catalog = program("mcp_catalog_wire");
  function project(data) {
    output.fill(0); work.fill(0);
    return catalog(binary(data),output.subarray(0,8<<20),work);
  }
  const size = project(active);
  const projection = latin(output.subarray(0,size));
  need(size === expectedCatalog.length && projection === expectedCatalog, "catalog emission drift");
  refused(project(legacy) === 0xfffffff0, "legacy_tool_set");
  refused(project(active.replace('"hia_describe"','"hia_rollback"')) === 0xfffffff0, "wrong_order");
  progress("projected tools",tools.length,size);

  const request = sessionHarness({
    mcp_sdk_request:readProgram("mcp_sdk_request"),
    mcp_service_session:readProgram("mcp_service_session")
  },hash);
  const initialized = request({id:1,method:"initialize",params:{
    protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"reference",version:"1"}
  }});
  need(initialized.n === 160 && initialized.phase === 1 &&
       JSON.parse(initialized.wire).result.protocolVersion === "2025-06-18", "initialization failed");
  const ack = request({method:"notifications/initialized"});
  need(ack.phase === 1 && ack.status === 0, "initialization notification refused");
  const descriptor = request({id:2,method:"tools/list",params:{}});
  need(descriptor.magic === "HIAMSQ01" && descriptor.action === 1 &&
       descriptor.id === "2" && descriptor.modern === 0, "tools/list descriptor drift");

  const reply = program("mcp_service_reply");
  function response(id,kind,data) {
    const raw = '{"id":' + id + ',"kind":' + kind + ',"modern":false,"uri":null,"payload":' + data + "}";
    output.fill(0); work.fill(0);
    const count = reply(binary(raw),output.subarray(0,(8<<20)+512),
                        work.subarray(0,64+262144*72+(9<<20)));
    need(count > 0 && count <= (8<<20)+512, "reply framing failed");
    return latin(output.subarray(0,count));
  }
  const listed = response(2,1,projection.trimEnd());
  need(listed === '{"jsonrpc":"2.0","id":2,"result":' + projection.trimEnd() + "}\n",
       "catalog reply differs");

  // Probe only the routes of the other tools. The private ordinal 12 is
  // reserved for resource reads and the three administrative routes follow.
  const routes = {};
  for (const [i,name] of [...tools,"request_history","request_archive","usage_stats"].entries()) {
    const routed = request({id:i+20,method:"tools/call",params:{name,arguments:{}}});
    const role = name === "hia_slot_status" ? 16 : i+1;
    need(routed.magic === "HIAMSQ01" && routed.action === 2 &&
         routed.role === role && routed.args === "{}", "wrong route " + name);
    routes[name] = role;
  }
  const unknown = request({id:39,method:"tools/call",params:{name:"unknown_tool",arguments:{}}});
  refused(JSON.parse(unknown.wire).error.code === -32602,"unknown_tool");

  // All inputs here describe a private, deterministic empty slot fixture.
  const args = {catalog_sha256:current,request_key:"source-test1",target_slot:"slot1"};
  const routed = request({id:7,method:"tools/call",params:{name:"hia_slot_status",arguments:args}});
  need(routed.role === 16 && routed.id === "7" && routed.args === JSON.stringify(args),
       "slot arguments changed in transit");

  const diagnose = program("mcp_input_diagnostic"), admit = program("mcp_service_admission");
  function selectSchema(role) {
    work.fill(0); output.fill(0);
    work.set(binary(little(role) + current));
  }
  function diagnostic(raw, ordinal) {
    selectSchema(2**32 + ordinal);
    return diagnose(binary(raw),output.subarray(0,(8<<20)+512),work);
  }
  const publicRole = tools.indexOf("hia_slot_status") + 1;
  need(publicRole === 12 && diagnostic(routed.args,publicRole) === 0, "input diagnostics failed");
  refused(diagnostic(routed.args,routed.role) === 0xfffffffd, "private_ordinal_as_schema");
  const bad = diagnostic('{"target_slot":"slot1"}',publicRole);
  refused(bad > 0 && bad < 4096 && JSON.parse(latin(output.subarray(0,bad))).code === -32602,
          "incomplete_arguments");
  function admission(role, pin) {
    const bytes = JSON.stringify({context:{profile:{catalog_sha256:pin},host:{}},
                                  arguments:JSON.parse(routed.args),tool:role});
    work.fill(0); output.fill(0);
    return admit(binary(bytes),output.subarray(0,512<<10),work.subarray(0,64+262144*72+(8<<20)));
  }
  refused(admission(routed.role,archived) === 4294967265, "wrong_context_catalog");
  refused(admission(publicRole,current) === 4294967267, "schema_ordinal_as_dispatch");
  const n = admission(routed.role,current);
  need(n === routed.args.length && latin(output.subarray(0,n)) === routed.args, "slot admission failed");

  const worker = program("worker_request");
  // This isolated reference profile has no installation or execution rights.
  const body = {arguments:JSON.parse(routed.args),catalog_sha256:current,
                profile_sha256:hash("isolated-reference-hia"),
                schema:"hia-agent-worker-request-v1",tool:"hia_slot_status"};
  const canonical = JSON.stringify(body);
  const requestDigest = hash(canonical);
  function workerRequest(digest) {
    work.fill(0); output.fill(0);
    work.set(binary(little(1,0)));
    work.set(binary(current),work.length-16384+64);
    return worker(binary(JSON.stringify({...body,request_sha256:digest})),output,work);
  }
  refused(workerRequest("0".repeat(64)) === 4294967273,"wrong_worker_digest");
  const count = workerRequest(requestDigest);
  need(count === canonical.length && latin(output.subarray(0,count)) === canonical, "request binding drift");
  progress("admitted slot request",count);

  // Compile the ledger from source independently of the reference execution.
  const assembler = program("selfhost");
  const src = readProgram("slot_ledger");
  const ledger = translate(src,hash);
  const image = new Uint8Array(1<<20);
  const bytes = assembler(binary(src),image,new Uint8Array(1<<20));
  const imagePin = hash(latin(image.subarray(0,bytes)));
  need(bytes > 0 && bytes <= image.length &&
       imagePin === "c91d34c14ee556599cc777d66bd15f1b70e0279fc36e32ab0e9ad13bd5938b98",
       "ledger assembly drift");
  const metadata = {
    compiler_sha256:"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96",
    image_path:"slot-ledger.image.bin", image_sha256:imagePin,
    schema:"hepta.hia.slot-ledger-native.v1", source_sha256:hash(src)
  };
  const manifest = hash(JSON.stringify(metadata,null,2)+"\n");
  need(manifest === "3d20b991f02f47e5216094a04384a078d62e30d676905a560caa4eb26a2a9142",
       "ledger manifest drift");
  const packet = "HIASLRQ1" + little(2) + "\0".repeat(112);
  const slotOutput = new Uint8Array(64);
  const receiptBytes = ledger(binary(packet),slotOutput,new Uint8Array(128));
  need(receiptBytes === 64 && latin(slotOutput) === "HIASLRS1" + little(0,0,0,0,0,0,2),
       "wrong empty ledger result");
  const receipt = Array.from(slotOutput,v => v.toString(16).padStart(2,"0")).join("");
  const sample = {
    arguments:body.arguments,
    snapshot:{target_slot:args.target_slot,current:{generation:"0",epoch:"0"},active_artifact:null,
              context:null,in_flight_leases:0,snapshot_is_adoption_authority:false},
    present:false, ledger_receipt:receipt,
    ledger_identity:{manifest_sha256:manifest,source_sha256:metadata.source_sha256,image_sha256:imagePin},
    catalog_sha256:current
  };

  const result = program("slot_status_result");
  function render(item) {
    work.fill(0); output.fill(0);
    return result(binary(JSON.stringify(item)),output,work);
  }
  refused(render({...sample,ledger_receipt:"00"+receipt.slice(2)}) === 4294967248,
          "changed_ledger_receipt");
  refused(render({...sample,snapshot:{...sample.snapshot,snapshot_is_adoption_authority:true}}) === 4294967241,
          "unauthorized_snapshot");
  const length = render(sample);
  need(length > 0 && length < 8192, "slot result refused");
  const value = JSON.parse(latin(output.subarray(0,length)));
  const observation = value.native_observation;
  need(value.present === false && value.target_slot === args.target_slot &&
       value.snapshot_is_adoption_authority === false &&
       observation.execution_authority_granted === false && observation.is_formal_proof === false &&
       observation.slot_ledger.receipt_sha256 === hash(latin(slotOutput)), "slot observation drift");
  const payload = {contract_version:"hepta.hia.agent-native.v1",request_id:args.request_key,
                   status:"completed",result:value};
  const validate = program("agent_response_schema");
  function valid(envelope) {
    selectSchema(publicRole);
    return validate(binary(JSON.stringify(envelope)),output,work);
  }
  need(valid(payload) === 0, "slot response failed schema");
  refused(valid({...payload,result:{...value,snapshot_is_adoption_authority:true}}) === 1,
          "response_authority");
  const wire = response(7,2,JSON.stringify(payload));
  const parsed = JSON.parse(wire);
  need(parsed.id === 7 && parsed.result.isError === false &&
       JSON.stringify(parsed.result.structuredContent) === JSON.stringify(payload) &&
       parsed.result.content[0].text === JSON.stringify(payload), "slot wire drift");
  progress("slot status reply",wire.length);
  return {
    schema:"hepta.audit.hia.slot_reference_execution.v1",
    hepta:"632c7a928a762b2de842fed56f4d658ad07ff675",
    projected_catalog_sha256:hash(projection), tools:tools.length, routes,
    request_bytes:count, request_sha256:requestDigest,
    ledger_receipt_sha256:hash(latin(slotOutput)), result_bytes:length,
    wire_bytes:wire.length, wire_sha256:hash(wire), refused:refusals,
    test_state:"isolated_empty_slot", sqlite_opened:false,
    elf_execution:false, worker_started:false
  };
}

function verifySeed(read,hash,progress,capture) {
  function need(ok, reason) { if (!ok) throw Error(reason); }
  const source = read("current","examples/hia_bootstrap/selfhost.hepta");
  const framing = read("current","experiments/hia_agent_rebuild/agent_rebuild.hepta");
  const frame = translate(framing,hash), assemble = translate(source,hash);
  const output = new Uint8Array(1<<20), work = new Uint8Array(1<<20);
  function checked(program, raw) {
    output.fill(0); work.fill(0);
    const n = program(binary(raw),output,work);
    need(n > 0 && n <= output.length, "compiler framing or assembly refused");
    return latin(output.subarray(0,n));
  }
  const frameElf = checked(assemble,framing);
  need(hash(frameElf) === "285d3740d8593cfd7f3ceb967d266bb48dbb902d09d6ae2a67f7d9ef43d251ea",
       "frame executable differs");
  const ready = checked(frame, "S" + source);
  need(ready === source.replace(" selfhost\n"," selfhost_exec\n"), "frame differs");
  const compiler = checked(assemble,ready);
  const pin = "763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60";
  need(hash(compiler) === pin, "standalone compiler differs");
  progress("compiler",compiler.length,pin);
  if (capture) capture({compiler});
  return {schema:"hepta.audit.hia.reference_seed.v1",
          hepta:"632c7a928a762b2de842fed56f4d658ad07ff675",
          compiler_bytes:compiler.length, compiler_sha256:pin,
          frame_sha256:hash(frameElf), elf_execution:false, worker_started:false};
}

function runCheck(argv, read, hash, progress, publish) {
  const mode = argv[1] ?? "hosted";
  const tests = {hosted:verifySources, mcp:verifyMcpSources, "mcp-package":verifyMcpPackage,
                 slot:verifySlot, seed:verifySeed};
  if (argv.length < 1 || argv.length > 3 || !Object.hasOwn(tests,mode) ||
      (argv.length === 3 && !["mcp-package","seed"].includes(mode)))
    throw Error("supply a Hepta root, mode hosted|mcp|mcp-package|slot|seed and optional new export directory for mcp-package or seed");
  let artifacts;
  const report = tests[mode](read,hash,progress,files => {artifacts=files;});
  if (argv.length === 3) {
    if (!artifacts) throw Error("missing verified files");
    publish(argv[2],artifacts);
    report.exported = Object.keys(artifacts);
  }
  return report;
}

if (typeof process !== "undefined" && process.versions?.node) {
  const {readFileSync,mkdirSync,writeFileSync} = await import("node:fs");
  const {resolve} = await import("node:path");
  const {createHash} = await import("node:crypto");
  const roots = {runtime:process.cwd(), current:resolve(process.argv[2] ?? ".")};
  const read = (domain,path) => readFileSync(resolve(roots[domain],path),"latin1");
  const hash = value => createHash("sha256").update(value,"latin1").digest("hex");
  function publish(path,files) {
    if (process.platform === "win32") throw Error("private export requires POSIX modes");
    const root = resolve(path);
    mkdirSync(root,{mode:0o700});
    for (const [name,bytes] of Object.entries(files)) {
      const target = resolve(root,name);
      writeFileSync(target,bytes,{flag:"wx",mode:0o400,encoding:"latin1"});
      if (readFileSync(target,"latin1") !== bytes) throw Error("export verification failed " + name);
    }
  }
  const report = runCheck(process.argv.slice(2), read, hash, (...args) => console.error(...args), publish);
  console.log(JSON.stringify(report,null,2));
}
