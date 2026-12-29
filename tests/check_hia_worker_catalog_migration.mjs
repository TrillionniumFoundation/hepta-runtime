// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Run node tests/check_hia_worker_catalog_migration.mjs "$ARCHIVE" "$CURRENT"
// from hepta-runtime. This only compares the published contract documents.
function compareCatalogs(read, hash) {
  function require(ok, message) { if (!ok) throw Error(message); }
  const archived = "5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68";
  const current = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9";
  function pair(which, filename, pin, count) {
    const raw = read(which, "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json");
    const rust = read("runtime", "src/mcp/" + filename);
    require(hash(raw) === pin && raw === rust, which + " contract mismatch");
    const tools = JSON.parse(raw).tools;
    const rows = new Map(tools.map(t => [t.name,t]));
    require(rows.size === count && tools.length === count, which + " inventory drift");
    return rows;
  }
  const old = pair("archive", "hia_tool_catalog_c703_native_v1.json", archived, 11);
  const next = pair("current", "hia_tool_catalog.json", current, 12);
  const equal = (a,b) => JSON.stringify(a) === JSON.stringify(b);
  const additions = [...next.keys()].filter(n => !old.has(n));
  require(equal(additions, ["hia_slot_status"]), "unexpected tool delta");
  const same = [], changed = {};
  for (const [name,a] of old) {
    const b = next.get(name);
    require(b, "missing tool " + name);
    if (equal(a,b)) same.push(name);
    else changed[name] = [...new Set([...Object.keys(a), ...Object.keys(b)])]
      .filter(field => !equal(a[field], b[field])).sort();
  }
  require(same.length === 5 && Object.keys(changed).length === 6, "wrong migration extent");
  function options(rows) {
    const schema = key => rows.get(key).inputSchema.properties;
    const choices = schema("hia_candidate").change.oneOf;
    const formats = choices.find(v => v.properties.kind.const === "import").properties.format.enum;
    const emit = schema("hia_emit");
    const codegen = emit.codegen.oneOf.map(v => v.properties.kind.const);
    return {formats, output_kinds: emit.output_kind.enum, codegen};
  }
  const from = options(old), to = options(next);
  require(!from.formats.includes("hia-asm.v2") && to.formats.includes("hia-asm.v2"),
          "expected a v2 import change");
  require(to.codegen.includes("explicit_scalar_leaf") && to.output_kinds.includes("executable"),
          "expected explicit scalar leaf and executable choices");
  return {archived, current, same, changed, additions, from, to};
}

function checkCatalogs(read, hash) {
  const result = compareCatalogs(read, hash);
  let refusals = 0;
  for (const which of ["archive", "current"]) {
    try {
      compareCatalogs((domain,path) => read(domain === which
        ? which === "archive" ? "current" : "archive" : domain, path), hash);
    } catch (err) {
      if (err.message !== which + " contract mismatch") throw err;
      refusals++;
    }
  }
  if (refusals !== 2) throw Error("cross-paired catalog accepted");
  return {...result, cross_pairs_refused: refusals};
}

if (typeof process !== "undefined" && process.versions?.node) {
  const {readFileSync} = await import("node:fs");
  const {resolve} = await import("node:path");
  const {createHash} = await import("node:crypto");
  if (process.argv.length !== 4) throw Error("supply the archived and current Hepta checkout roots");
  const roots = {runtime: process.cwd(), archive: resolve(process.argv[2]), current: resolve(process.argv[3])};
  const read = (domain, path) => readFileSync(resolve(roots[domain], path), "latin1");
  const hash = value => createHash("sha256").update(value, "latin1").digest("hex");
  console.log(JSON.stringify(checkCatalogs(read, hash), null, 2));
}
