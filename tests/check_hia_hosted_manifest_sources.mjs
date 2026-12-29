// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Offline source and table reconstruction with Node.js 18 or newer.
// Run node tests/check_hia_hosted_manifest_sources.mjs "$ARCHIVE" "$CURRENT"
// from the Runtime checkout. Supply trusted Hepta checkouts at
// 33c3a026adbe7e2c163dce1897e73e898da5aade and 632c7a928a762b2de842fed56f4d658ad07ff675.
// This comparison uses already measured helper image pins. No program is
// compiled, installed, selected or launched by this reference check.

function verify(read, hash) {
  function require(ok, reason) {
    if (!ok) throw new Error(reason);
  }

  // Use Latin-1 as a one-byte representation throughout this file.
  const bytes = hex => {
    require(/^(?:[a-f0-9]{2})+$/.test(hex), "invalid hex");
    return hex.match(/../g).map(v => String.fromCharCode(parseInt(v, 16))).join("");
  };
  const hex = s => Array.from(s, ch => ch.charCodeAt(0).toString(16).padStart(2, "0")).join("");
  const words = (...numbers) => numbers.map(k => {
    require(Number.isSafeInteger(k) && k >= 0, "invalid table field");
    return String.fromCharCode(...Array.from({length: 8}, (_, i) => Math.floor(k / 2 ** (8 * i)) & 255));
  }).join("");
  const canonical = record => JSON.stringify(record, null, 2) + "\n";

  // The d458514 and a1cba58 references share all 28 non-wheel file pins.
  const reference = read("runtime", "tests/hia_collection_prepare.py");
  const accepted = [
    "3066be681d5004cdd25a3f070535626204af07409815f6b7afc6b71bad34eaed",
    "a4c071e91e2294d3d4370aa16e57d31785541cf961f9183d1bbf3a631430fa1c"
  ];
  require(accepted.includes(hash(reference)), "unknown reference inventory");
  const data = reference.split("INVENTORY = {")[1].split("}")[0];
  const inventory = Object.fromEntries(Array.from(
    data.matchAll(/"([^"]+)": "([a-f0-9]{64})"/g), ([, name, digest]) => [name, digest]
  ));
  require(Object.keys(inventory).length === 29, "wrong inventory extent");
  const catalogName = "HIA_AGENT_NATIVE_TOOL_CATALOG.json";
  const catalog = read("current", "docs/" + catalogName);
  require(hash(catalog) === inventory[catalogName] && JSON.parse(catalog).tools.length === 12,
          "catalog differs");

  const names = [
    "agent_binary64_format", "agent_binary64", "agent_data_json", "agent_identity",
    "execution_budget", "owned_lease_transition", "retirement_state", "slot_ledger",
    "slot_result", "worker_request", "worker_report", "json_wire"
  ];
  const records = [];
  const children = [];
  const compiler = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96";
  for (const [i, stem] of names.entries()) {
    const base = stem === "slot_result" ? "slot_status_result" : stem;
    const source = read("current", "examples/hia_bootstrap/" + base + ".hepta");
    const role = stem.replaceAll("_", "-");
    const image = role + ".image.bin";
    const name = stem + ".json";
    const row = {
      compiler_sha256: compiler, image_path: image, image_sha256: inventory[image],
      schema: "hepta.hia." + role + "-native.v1", source_sha256: hash(source)
    };
    records.push({name, row, mode: 1, role: i + 1});
    children.push({
      manifest_path: name, manifest_sha256: inventory[name],
      selector: "HEPTA_HIA_" + stem.toUpperCase() + "_MANIFEST"
    });
  }
  const abi = "hia-byte-six-argument-v1";
  const target = "linux-x86_64-lp64";
  records.push({
    name: "helpers_bundle.json", mode: 2, role: 0, inputs: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    row: {abi, helpers: children.slice(0, 10), schema: "hepta.hia.native-helpers.v1", target}
  });
  records.push({
    name: "report_bundle.json", mode: 3, role: 0, inputs: [10, 11],
    row: {
      policy_manifest: "worker_report.json", policy_manifest_sha256: inventory["worker_report.json"],
      schema: "hepta.hia.worker-report-bundle.v1", wire_manifest: "json_wire.json",
      wire_manifest_sha256: inventory["json_wire.json"]
    }
  });
  records.push({
    name: "worker-bundle.json", mode: 4, role: 0, inputs: [12, 13],
    row: {
      abi, helpers_bundle: "helpers_bundle.json", helpers_bundle_sha256: inventory["helpers_bundle.json"],
      report_bundle: "report_bundle.json", report_bundle_sha256: inventory["report_bundle.json"],
      schema: "hepta.hia.native-helpers.v2", target
    }
  });

  let operationCount = 0;
  let validatorCount = 0;
  function encode({name, row, mode, role, inputs}) {
    let text = canonical(row);
    require(hash(text) === inventory[name], "manifest differs " + name);
    const controls = [];
    let slots;
    if (mode === 1) {
      const pins = [row.source_sha256, row.image_sha256, row.compiler_sha256];
      slots = [2, 1, 0];
      slots.forEach((n, i) => { text = text.replace(pins[n], "%" + i + "%"); });
      pins.forEach((_, i) => controls.push(words(1, i, 1, 1048576, 0)));
      pins.forEach((pin, i) => controls.push(words(2, i, 0, 0, 32) + bytes(pin)));
    } else {
      slots = inputs.map((_, i) => i);
      inputs.forEach((child, i) => {
        const record = records[child];
        const pin = inventory[record.name];
        text = text.replace(pin, "%" + i + "%");
        controls.push(words(3, i, record.mode, record.role, 0));
        controls.push(words(2, i, 0, 0, 32) + bytes(pin));
      });
    }
    // JSON literals and references to the independently computed digest fields.
    let pos = 0;
    const ops = [];
    for (const match of text.matchAll(/%([0-9]+)%/g)) {
      const literal = text.slice(pos, match.index);
      if (literal) ops.push(words(0, literal.length) + literal);
      ops.push(words(1, Number(match[1])));
      pos = match.index + match[0].length;
    }
    if (pos < text.length) ops.push(words(0, text.length - pos) + text.slice(pos));
    operationCount += ops.length;
    validatorCount += controls.length;
    const body = slots.map(i => words(1, i, 0)).join("") + ops.join("") + controls.join("");
    return words(mode, role, slots.length, slots.length, ops.length, controls.length,
                 64 + body.length, mode === 1 ? 1 : 0) + body;
  }
  const payload = records.map(encode).join("");
  const table = "HIAHMT02" + words(1, records.length, 32 + payload.length) + payload;
  const pin = hash(table);
  require(pin === "25fe807f90da61c98ab4a2b50ed291064283df0ac287ad54a49515c2e3c9af1f",
          "table identity differs");
  const stored = read("runtime", "tests/hosted_worker_manifest_v2.hiastd.hex")
    .split("\n").filter(line => !line.startsWith("#")).join("");
  require(bytes(stored) === table && operationCount === 115 && validatorCount === 100,
          "table reconstruction differs");

  // Reproduce the source independently of the Python authoring machinery.
  const little = digits => BigInt("0x" + digits.match(/../g).reverse().join("")).toString();
  const tag = name => little(hex(name));
  const oldPin = "ffe408b2baf863ad42fc353f902d00be02452add390305e667548650da0b1c14";
  let program = read("archive", "examples/hia_bootstrap/source_worker_manifest_default.hepta");
  require(hash(program) === "8f3a827f429b49649e5642c4851d3b0a0db1cf87b8bceab9581cae52828c1fc0",
          "archive source differs");
  const replacements = [
    ["source_worker_manifest_default", "hosted_worker_manifest_v2"],
    [tag("HIAWMF03"), tag("HIAHMF02")], [tag("HIAWMT03"), tag("HIAHMT02")]
  ];
  for (let at = 0; at < 64; at += 16) {
    replacements.push([little(oldPin.slice(at, at + 16)), little(pin.slice(at, at + 16))]);
  }
  for (const [before, after] of replacements) {
    require(program.split(before).length === 2, "ambiguous assembly constant");
    program = program.replace(before, after);
  }
  require(hash(program) === "6191120f95706f3c8555a6850f251471673a071421ff0c90d2a94dab61e9039a" &&
          program === read("runtime", "tests/hosted_worker_manifest_v2.hepta"), "assembly reconstruction differs");
  return {helpers: names.length, manifests: records.length, operations: operationCount,
          validators: validatorCount, table_bytes: table.length, table_sha256: pin,
          assembly_bytes: program.length, assembly_sha256: hash(program)};
}

function checkSources(read, hash) {
  const report = verify(read, hash);
  const files = [
    ["runtime", "tests/hosted_worker_manifest_v2.hepta"],
    ["runtime", "tests/hosted_worker_manifest_v2.hiastd.hex"],
    ["current", "examples/hia_bootstrap/slot_status_result.hepta"],
    ["archive", "examples/hia_bootstrap/source_worker_manifest_default.hepta"]
  ];
  let refused = 0;
  for (const [which, filename] of files) {
    let measured = false;
    try {
      verify((domain, path) => {
        const raw = read(domain, path);
        if (domain !== which || path !== filename) return raw;
        measured = true;
        if (path.endsWith(".hex")) return raw.replace(/\n([0-9a-f])/, (_, c) => c === "0" ? "\n1" : "\n0");
        return raw.slice(0, -1) + (raw.endsWith("Z") ? "Y" : "Z");
      }, hash);
    } catch (error) {
      if (!measured || !/differs/.test(error.message)) throw error;
      refused++;
    }
  }
  if (refused !== files.length) throw new Error("missing negative control");
  return {...report, changed_inputs_refused: refused};
}

if (typeof process !== "undefined" && process.versions?.node) {
  const {readFileSync} = await import("node:fs");
  const {resolve} = await import("node:path");
  const {createHash} = await import("node:crypto");
  if (process.argv.length !== 4) throw new Error("supply the archived and current Hepta checkout roots");
  const roots = {runtime: process.cwd(), archive: resolve(process.argv[2]), current: resolve(process.argv[3])};
  const read = (domain, path) => readFileSync(resolve(roots[domain], path), "latin1");
  const hash = value => createHash("sha256").update(value, "latin1").digest("hex");
  console.log(JSON.stringify(checkSources(read, hash)));
}
