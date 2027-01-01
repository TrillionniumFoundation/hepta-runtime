"""Author original HIA catalog, artifact-path and resource-URI admission.

The native owner supplies the authenticated administrative context and tool
ordinal. The caller's canonical arguments are preserved except the original
registered-SSH artifact-path normalization. Schema admission is a separate
mandatory stage before durable job submission.
"""
import ast
import re
from pathlib import Path
from hepta.hia_agent_assembly import render_assembly
from tools.generate_hia_worker_config_json import document
from tools.generate_hia_mcp_service_config import KEYS as CONFIG_KEYS, source_program as config_source
from tools.generate_hia_mcp_json_decode import source_program as decoder

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'examples/hia_bootstrap/mcp_service_admission.hepta'
LIMIT = 8 << 20
OUTPUT_BYTES = 512 << 10
WORKSPACE_BYTES = 64 + 262144 * 72 + LIMIT
KEYS = (*CONFIG_KEYS, 'context', 'arguments', 'tool', 'source', 'kind', 'path', 'uri', 'max_bytes')
FIELD = {key: i + 1 for i, key in enumerate(KEYS)}
REFUSED = 4294967264
CATALOG_CHANGED = REFUSED + 1
CAPTURE_REFUSED = REFUSED + 2
RESOURCE_REFUSED = REFUSED + 3

POLICY = '\ndef admission(s:readbuf, o:mutbuf, w:mutbuf) -> u32:\n    if length(s) > INPUT_CAP or length(o) != OUTPUT_CAP or length(w) != WORKSPACE_CAP:\n        return 4294967293\n    put(o, 48, 262144)\n    put(o, 56, 128)\n    result = widen(decode_json(s, w, o))\n    if result >= 4294967292:\n        return result\n    if get(w, 64) != 6 or get(w, 96) != 3:\n        return REFUSAL\n    context = lookup(w, 64, K_CONTEXT)\n    args = lookup(w, 64, K_ARGUMENTS)\n    role = unsigned_default(s, w, lookup(w, 64, K_TOOL), 0, 1, 16)\n    if object(w, context) == False or object(w, args) == False or role == 0 or role == NONE or (role >= 13 and role <= 15):\n        return REFUSAL\n    if get(w, args + 64) > OUTPUT_CAP:\n        return REFUSAL\n    profile = lookup(w, context, K_PROFILE)\n    host = lookup(w, context, K_HOST)\n    if object(w, profile) == False or object(w, host) == False:\n        return REFUSAL\n    if role != 1 and role != 12:\n        required = lookup(w, profile, K_CATALOG_SHA256)\n        observed = lookup(w, args, K_CATALOG_SHA256)\n        if string(w, required) == False or string(w, observed) == False:\n            return CATALOG_REFUSAL\n        if get(w, required + 32) != 64 or get(w, observed + 32) != 64 or same(w, get(w, required + 24), get(w, observed + 24), 64) == False:\n            return CATALOG_REFUSAL\n    if role == 12:\n        if resource(s, w, args) == False:\n            return RESOURCE_REFUSAL\n    if role != 2:\n        return copy_argument(s, o, w, args)\n    return artifact(s, o, w, context, args)\n\ndef resource(s:readbuf, w:mutbuf, args:u64) -> bool:\n    uri = lookup(w, args, K_URI)\n    if string(w, uri) == False:\n        return False\n    at = get(w, uri + 24)\n    size = get(w, uri + 32)\n    if size < 17 or size > 208 or match_word(w, at, 8) != URI_HEAD or match_word(w, at + 8, 8) != URI_TAIL:\n        return False\n    index = 16\n    while index < size:\n        ch = byte(w, at + index)\n        alnum = (ch >= 48 and ch <= 57) or (ch >= 65 and ch <= 90) or (ch >= 97 and ch <= 122)\n        if alnum == False and (index == 16 or (ch != 46 and ch != 95 and ch != 126 and ch != 45)):\n            return False\n        index = index + 1\n    if unsigned_default(s, w, lookup(w, args, K_MAX_BYTES), 65536, 512, 65536) == NONE:\n        return False\n    child = get(w, args + 24)\n    while child != NONE:\n        row = 64 + child * 72\n        key = key_id(w, get(w, row + 40), get(w, row + 48))\n        if key != K_URI and key != K_MAX_BYTES:\n            return False\n        child = get(w, row + 16)\n    return True\n\ndef artifact(s:readbuf, o:mutbuf, w:mutbuf, context:u64, args:u64) -> u32:\n    source = lookup(w, args, K_SOURCE)\n    if object(w, source) == False:\n        return CAPTURE_REFUSAL\n    kind = lookup(w, source, K_KIND)\n    if string(w, kind) == False:\n        return CAPTURE_REFUSAL\n    if get(w, kind + 32) != 4 or match_word(w, get(w, kind + 24), 4) != 1752457584:\n        return copy_argument(s, o, w, args)\n    path = lookup(w, source, K_PATH)\n    profile = lookup(w, context, K_PROFILE)\n    host = lookup(w, context, K_HOST)\n    if string(w, path) == False:\n        return CAPTURE_REFUSAL\n    put(w, 0, get(w, path + 24))\n    put(w, 8, get(w, path + 32))\n    selected = lookup(w, profile, K_HOST)\n    if string(w, selected) == False:\n        return REFUSAL\n    put(w, 16, get(w, selected + 24))\n    put(w, 24, get(w, selected + 32))\n    if resolve(w) == False or alias_allowed(w, lookup(w, context, K_ALIASES), selected) == False:\n        return CAPTURE_REFUSAL\n    # Replace only the private decoded string view for path policy. The raw\n    # original span stays intact for the final wire edit and original digest.\n    put(w, path + 24, get(w, 0))\n    put(w, path + 32, get(w, 8))\n    if normal_path(w, path, 1) == False or inside(w, path, lookup(w, profile, K_ARTIFACT_ROOTS)) == False:\n        return CAPTURE_REFUSAL\n    if inside(w, path, lookup(w, host, K_ALLOWED_READ_PATH_PREFIXES)) == False or inside(w, path, lookup(w, host, K_PROTECTED_PATH_PREFIXES)):\n        return CAPTURE_REFUSAL\n    put(w, 48, 0)\n    put(w, 56, 0)\n    copy(s, o, w, get(w, args + 56), get(w, path + 56) - get(w, args + 56))\n    quote(o, w, get(w, path + 24), get(w, path + 32))\n    after = get(w, path + 56) + get(w, path + 64)\n    copy(s, o, w, after, get(w, args + 56) + get(w, args + 64) - after)\n    return choose(get(w, 48) == 0, get(w, 56), REFUSAL)\n\ndef resolve(w:mutbuf) -> bool:\n    at = get(w, 0)\n    size = get(w, 8)\n    if size == 0:\n        return False\n    if byte(w, at) == 47:\n        return True\n    scheme = 0\n    if size >= 6 and match_word(w, at, 6) == SSH_SCHEME:\n        scheme = 6\n    if size >= 7 and match_word(w, at, 7) == SFTP_SCHEME:\n        scheme = 7\n    if scheme == 0:\n        return False\n    index = scheme\n    while index < size:\n        if byte(w, at + index) == 64:\n            return False\n        index = index + 1\n    end = scheme\n    while end < size and byte(w, at + end) != 47:\n        end = end + 1\n    if end == scheme:\n        return False\n    put(w, 16, at + scheme)\n    put(w, 24, end - scheme)\n    if end == size:\n        store(w, 32, 47)\n        store(w, 33, 126)\n        put(w, 0, 32)\n        put(w, 8, 2)\n    else:\n        put(w, 0, at + end)\n        put(w, 8, size - end)\n    return authority(w)\n\ndef authority(w:mutbuf) -> bool:\n    at = get(w, 16)\n    size = get(w, 24)\n    if byte(w, at) == 91:\n        index = 1\n        while index < size:\n            if byte(w, at + index) == 93:\n                if index + 1 < size and byte(w, at + index + 1) == 58:\n                    return False\n                put(w, 16, at + 1)\n                put(w, 24, index - 1)\n                return True\n            index = index + 1\n        return True\n    index = 0\n    while index < size:\n        if byte(w, at + index) == 58:\n            return False\n        index = index + 1\n    return True\n\ndef alias_allowed(w:mutbuf, aliases:u64, selected:u64) -> bool:\n    if aliases == NONE or get(w, aliases) != 5:\n        return False\n    item = get(w, aliases + 24)\n    best = NONE\n    while item != NONE:\n        pair = 64 + item * 72\n        if get(w, pair) != 5 or get(w, pair + 32) != 2:\n            return False\n        name = 64 + get(w, pair + 24) * 72\n        target = 64 + get(w, name + 16) * 72\n        if string(w, name) == False or string(w, target) == False:\n            return False\n        if matches_alias(w, name) or matches_alias(w, target):\n            if best == NONE or string_less(w, name, best):\n                best = name\n        item = get(w, pair + 16)\n    return best != NONE and get(w, best + 32) == get(w, selected + 32) and same(w, get(w, best + 24), get(w, selected + 24), get(w, best + 32))\n\ndef matches_alias(w:mutbuf, node:u64) -> bool:\n    return get(w, node + 32) == get(w, 24) and same(w, get(w, node + 24), get(w, 16), get(w, 24))\n\ndef string_less(w:mutbuf, a:u64, b:u64) -> bool:\n    size = choose(get(w, a + 32) < get(w, b + 32), get(w, a + 32), get(w, b + 32))\n    index = 0\n    while index < size:\n        left = byte(w, get(w, a + 24) + index)\n        right = byte(w, get(w, b + 24) + index)\n        if left != right:\n            return left < right\n        index = index + 1\n    return get(w, a + 32) < get(w, b + 32)\n\ndef copy_argument(s:readbuf, o:mutbuf, w:mutbuf, args:u64) -> u32:\n    put(w, 48, 0)\n    put(w, 56, 0)\n    copy(s, o, w, get(w, args + 56), get(w, args + 64))\n    return choose(get(w, 48) == 0, get(w, 56), REFUSAL)\n\ndef copy(s:readbuf, o:mutbuf, w:mutbuf, start:u64, size:u64) -> u64:\n    index = 0\n    while index < size:\n        emit_byte(o, w, byte(s, start + index))\n        index = index + 1\n    return 0\n\ndef quote(o:mutbuf, w:mutbuf, at:u64, size:u64) -> u64:\n    emit_byte(o, w, 34)\n    index = 0\n    while index < size:\n        ch = byte(w, at + index)\n        if ch == 34 or ch == 92:\n            emit_byte(o, w, 92)\n        if ch < 32:\n            emit_byte(o, w, 92)\n            escape = choose(ch == 8, 98, choose(ch == 9, 116, choose(ch == 10, 110, choose(ch == 12, 102, choose(ch == 13, 114, 0)))))\n            if escape != 0:\n                emit_byte(o, w, escape)\n            else:\n                emit_byte(o, w, 117)\n                emit_byte(o, w, 48)\n                emit_byte(o, w, 48)\n                emit_byte(o, w, digit(ch >> 4))\n                emit_byte(o, w, digit(ch & 15))\n        else:\n            emit_byte(o, w, ch)\n        index = index + 1\n    emit_byte(o, w, 34)\n    return 0\n\ndef digit(value:u64) -> u64:\n    return choose(value < 10, 48 + value, 87 + value)\n'


def source_program():
    imported = config_source()
    nodes = {node.name: node for node in ast.parse(imported).body}
    own = ast.parse(POLICY).body
    own_names = {node.name for node in own}
    required = set()
    pending = own[:]
    while pending:
        node = pending.pop()
        for call in ast.walk(node):
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name):
                name = call.func.id
                if name in nodes and name not in own_names and name not in required and name != 'key_id':
                    required.add(name)
                    pending.append(nodes[name])
    # Keep the independently generated decoder as one original unit below.
    decoder_names = {node.name for node in ast.parse(decoder(wire_spans=True)).body}
    required -= decoder_names
    source = POLICY + '\n' + '\n\n'.join(ast.get_source_segment(imported, nodes[name])
                                           for name in nodes if name in required)
    groups = {}
    for key, index in FIELD.items():
        groups.setdefault(len(key), []).append((key.encode(), index))
    source += '\ndef key_id(w:mutbuf, at:u64, extent:u64) -> u64:\n'
    for size, rows in groups.items():
        source += f'    if extent == {size}:\n'
        for raw, index in rows:
            words = [f'(match_word(w, at + {at}, {len(raw[at:at + 8])}) ^ {int.from_bytes(raw[at:at + 8], "little")})'
                     for at in range(0, len(raw), 8)]
            source += '        if (' + ' | '.join(words) + f') == 0:\n            return {index}\n'
    source += '    return 0\n'
    values = {'INPUT_CAP': LIMIT, 'OUTPUT_CAP': OUTPUT_BYTES, 'WORKSPACE_CAP': WORKSPACE_BYTES,
              'NONE': (1 << 64) - 1, 'REFUSAL': REFUSED, 'CATALOG_REFUSAL': CATALOG_CHANGED,
              'CAPTURE_REFUSAL': CAPTURE_REFUSED, 'RESOURCE_REFUSAL': RESOURCE_REFUSED,
              'SSH_SCHEME': int.from_bytes(b'ssh://', 'little'),
              'SFTP_SCHEME': int.from_bytes(b'sftp://', 'little'),
              'URI_HEAD': int.from_bytes(b'hia://ar', 'little'),
              'URI_TAIL': int.from_bytes(b'tifacts/', 'little'),
              **{'K_' + key.upper(): index for key, index in FIELD.items()}}
    for key in sorted(values, key=len, reverse=True):
        source = re.sub(r'\b' + key + r'\b', str(values[key]), source)
    return source + '\n' + decoder(wire_spans=True)


def render():
    return render_assembly(document(source_program(), 'mcp_service_admission'))


if __name__ == '__main__':
    (ROOT / SOURCE).write_text(render(), encoding='utf-8')
