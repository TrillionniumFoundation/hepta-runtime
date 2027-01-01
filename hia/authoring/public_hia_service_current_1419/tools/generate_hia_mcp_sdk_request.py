"""Author the native rmcp typed-envelope projection over validated raw JSON.

The SDK's Value grammar and the native HIA wire gate remain separate. This
projection retains spans and the few typed control fields only; unknown SDK
Value fields never consume the stricter HIA retained-node arena.
"""
from tools.hia_mcp_service_tool_ordinals import legacy_tool_names

KEYS = (
    'jsonrpc', 'method', 'id', 'params', 'result', 'error', '_meta',
    'name', 'arguments', 'inputResponses', 'requestState', 'uri',
    'protocolVersion', 'capabilities', 'clientInfo', 'cursor', 'requestId',
    'reason', 'experimental', 'extensions', 'roots', 'sampling', 'elicitation',
    'title', 'version', 'description', 'icons', 'websiteUrl', 'listChanged',
    'tools', 'context', 'form', 'url', 'schemaValidation', 'src', 'mimeType',
    'sizes', 'theme', 'code', 'message', 'data', 'ref', 'type', 'argument', 'value',
    'io.modelcontextprotocol/protocolVersion',
    'io.modelcontextprotocol/clientCapabilities',
)
METHODS = (
    'initialize', 'notifications/initialized', 'ping', 'tools/list', 'tools/call',
    'resources/list', 'resources/templates/list', 'resources/read',
    'notifications/cancelled', 'server/discover',
    'prompts/list', 'resources/subscribe', 'resources/unsubscribe', 'completion/complete',
)
STANDARD = (
    'prompts/get', 'subscriptions/listen', 'elicitation/create',
    'logging/setLevel', 'roots/list', 'sampling/createMessage',
    'notifications/message', 'notifications/progress',
    'notifications/prompts/list_changed', 'notifications/resources/list_changed',
    'notifications/resources/updated', 'notifications/roots/list_changed',
    'notifications/subscriptions/acknowledged', 'notifications/tools/list_changed',
)
VERSIONS = ('2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25', '2026-07-28')
# Atomic types: Value, string, bool, JsonObject, map<JsonObject>, strings,
# icons, IconTheme, RequestId, i32, map<string>, Reference, ReferenceTag.
# 100+N denotes a struct, 1000+T Option<T>. Reference retains the SDK's
# internally tagged object and exact tagged-sequence forms.
SCHEMAS = {
    1: (('_meta', 1004), ('name', 2), ('arguments', 1004), ('inputResponses', 1004), ('requestState', 1002)),
    2: (('_meta', 1004), ('uri', 2), ('inputResponses', 1004), ('requestState', 1002)),
    3: (('_meta', 1004), ('protocolVersion', 2), ('capabilities', 107), ('clientInfo', 108)),
    4: (('_meta', 1004), ('cursor', 1002)),
    5: (('requestId', 1009), ('reason', 1002), ('_meta', 1004)),
    6: (('_meta', 1004),),
    7: (('experimental', 1005), ('extensions', 1005), ('roots', 1109), ('sampling', 1110), ('elicitation', 1111)),
    8: (('name', 2), ('title', 1002), ('version', 2), ('description', 1002), ('icons', 1007), ('websiteUrl', 1002)),
    9: (('listChanged', 1003),),
    10: (('tools', 1004), ('context', 1004)),
    11: (('form', 1112), ('url', 1113)),
    12: (('schemaValidation', 1003),),
    13: (),
    14: (('src', 2), ('mimeType', 1002), ('sizes', 1006), ('theme', 1008)),
    15: (('code', 10), ('message', 2), ('data', 1001)),
    16: (('_meta', 1004), ('uri', 2)),
    17: (('_meta', 1004), ('ref', 12), ('argument', 118), ('context', 1119)),
    18: (('name', 2), ('value', 2)),
    19: (('arguments', 1011),),
    20: (('type', 13), ('uri', 2)),
    21: (('type', 13), ('name', 2), ('title', 1002)),
}

SOURCE = r'''
def sdk_message(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if widen(sdk_value(s, w)) != 1:
        return 0
    root = 0
    if length(s) >= 3 and byte(s, 0) == 239:
        root = 3
    root = whitespace(s, root)
    if byte(s, root) != 123:
        return 1
    version = sdk_find(s, w, root, K_jsonrpc)
    method = sdk_find(s, w, root, K_method)
    id = sdk_find(s, w, root, K_id)
    params = sdk_find(s, w, root, K_params)
    result = sdk_find(s, w, root, K_result)
    error = sdk_find(s, w, root, K_error)
    if version == 0 or version >> 63 != 0 or sdk_token(s, w, sdk_at(version)) != T_VERSION:
        return sdk_invalid(s, w, root)
    kind = 0
    if method != 0 and result == 0 and error == 0:
        kind = choose(id == 0, 2, 1)
        if method >> 63 != 0 or sdk_kind(s, method) != 34 or params >> 63 != 0:
            return sdk_invalid(s, w, root)
        if params != 0 and sdk_kind(s, params) != 110 and sdk_kind(s, params) != 123:
            return sdk_invalid(s, w, root)
    elif method == 0 and result != 0 and error == 0:
        kind = 3
        if result >> 63 != 0 or id == 0:
            return sdk_invalid(s, w, root)
    elif method == 0 and result == 0 and error != 0:
        kind = 4
        if error >> 63 != 0 or sdk_struct(s, w, error, 15, 0) == 0:
            return sdk_invalid(s, w, root)
    else:
        return sdk_invalid(s, w, root)
    idkind = 0
    idnumber = 0
    if id != 0 and (kind != 4 or sdk_kind(s, id) != 110):
        idkind = sdk_id(s, w, id)
        if id >> 63 != 0 or idkind == 0:
            return sdk_invalid(s, w, root)
        idnumber = get(w, 20144)
    elif id >> 63 != 0:
        return sdk_invalid(s, w, root)
    index = 0
    while index < 160:
        put(o, index, 0)
        index = index + 8
    put(o, 0, SDK_MAGIC)
    put(o, 8, kind)
    put(o, 24, id)
    put(o, 32, method)
    put(o, 40, params)
    put(o, 64, idkind)
    put(o, 72, idnumber)
    if kind == 3 or kind == 4:
        return 160
    meta = 0
    if sdk_kind(s, params) == 123:
        meta = sdk_find(s, w, sdk_at(params), K__meta)
        if meta >> 63 != 0 or (meta != 0 and sdk_kind(s, meta) != 110 and sdk_kind(s, meta) != 123):
            return sdk_invalid(s, w, root)
    put(o, 80, meta)
    role = sdk_role(sdk_token(s, w, sdk_at(method)))
    typed = 1
    if kind == 1:
        if role == 2 or role == 9:
            role = 0
        if role == 1:
            typed = sdk_struct(s, w, params, 3, 0)
        elif role == 5:
            typed = sdk_struct(s, w, params, 1, 0)
        elif role == 8:
            typed = sdk_struct(s, w, params, 2, 0)
        elif role == 4 or role == 6 or role == 7 or role == 11:
            typed = 1
        elif role == 10:
            typed = sdk_struct(s, w, params, 6, 0)
        elif role == 12 or role == 13:
            typed = sdk_struct(s, w, params, 16, 0)
        elif role == 14:
            typed = sdk_struct(s, w, params, 17, 0)
    else:
        if role == 9:
            if params != 0 and sdk_kind(s, params) != 110:
                typed = sdk_struct(s, w, params, 5, 0)
        elif role != 2:
            role = 0
    if typed == 0:
        role = 0
    put(o, 16, role)
    if role == 5:
        name = sdk_find(s, w, sdk_at(params), K_name)
        put(o, 56, sdk_tool(sdk_token(s, w, sdk_at(name))))
        args = sdk_find(s, w, sdk_at(params), K_arguments)
        if sdk_kind(s, args) == 110:
            args = 0
        put(o, 48, args)
    if role == 8:
        put(o, 48, sdk_find(s, w, sdk_at(params), K_uri))
    if role == 9 and sdk_kind(s, params) == 123:
        target = sdk_find(s, w, sdk_at(params), K_requestId)
        if target != 0 and sdk_kind(s, target) != 110:
            targetkind = sdk_id(s, w, target)
            put(o, 120, target)
            put(o, 128, targetkind)
            put(o, 136, get(w, 20144))
    missing = 3
    if sdk_kind(s, meta) == 123:
        protocol = sdk_find(s, w, sdk_at(meta), K_INLINE_VERSION) & 9223372036854775807
        capabilities = sdk_find(s, w, sdk_at(meta), K_INLINE_CAPS) & 9223372036854775807
        put(o, 88, protocol)
        put(o, 96, capabilities)
        if sdk_kind(s, protocol) == 34:
            missing = missing & 2
            put(o, 112, sdk_version(sdk_token(s, w, sdk_at(protocol))))
        if sdk_struct(s, w, capabilities, 7, 1) == 1:
            missing = missing & 1
    put(o, 104, missing)
    return 160

def sdk_invalid(s:readbuf, w:mutbuf, root:u64) -> u32:
    method = sdk_find(s, w, root, K_method) & 9223372036854775807
    if sdk_kind(s, method) != 34:
        return 1
    token = sdk_token(s, w, sdk_at(method))
    if sdk_standard(token) == 0:
        if sdk_find(s, w, root, K_id) == 0 or sdk_notification_prefix(s, sdk_at(method)) == 1:
            return 0
    return 1

def sdk_at(span:u64) -> u64:
    return (span & 16777215) - 1

def sdk_end(span:u64) -> u64:
    return (span >> 24) & 16777215

def sdk_kind(s:readbuf, span:u64) -> u64:
    if span == 0 or span >> 63 != 0:
        return 0
    return byte(s, sdk_at(span))

def sdk_skip(s:readbuf, at:u64) -> u64:
    first = byte(s, at)
    if first == 34:
        at = at + 1
        while at < length(s):
            ch = byte(s, at)
            at = at + 1
            if ch == 34:
                return at
            if ch == 92:
                at = at + 1
        return at
    if first == 91 or first == 123:
        depth = 1
        at = at + 1
        while depth != 0:
            ch = byte(s, at)
            if ch == 34:
                at = sdk_skip(s, at)
            else:
                if ch == 91 or ch == 123:
                    depth = depth + 1
                if ch == 93 or ch == 125:
                    depth = depth - 1
                at = at + 1
        return at
    while at < length(s):
        ch = byte(s, at)
        if ch == 32 or ch == 9 or ch == 10 or ch == 13 or ch == 44 or ch == 93 or ch == 125:
            return at
        at = at + 1
    return at

def sdk_find(s:readbuf, w:mutbuf, at:u64, field:u64) -> u64:
    if at >= length(s) or byte(s, at) != 123:
        return 0
    answer = 0
    at = whitespace(s, at + 1)
    while byte(s, at) != 125:
        token = sdk_token(s, w, at)
        at = whitespace(s, sdk_skip(s, at))
        at = whitespace(s, at + 1)
        end = sdk_skip(s, at)
        if token == field:
            answer = (end << 24) | (at + 1) | choose(answer != 0, 9223372036854775808, 0)
        at = whitespace(s, end)
        if byte(s, at) == 44:
            at = whitespace(s, at + 1)
    return answer

def sdk_id(s:readbuf, w:mutbuf, span:u64) -> u64:
    put(w, 20144, 0)
    if sdk_kind(s, span) == 34:
        return 2
    ch = sdk_kind(s, span)
    if ch != 45 and (ch < 48 or ch > 57):
        return 0
    at = sdk_at(span)
    end = sdk_end(span)
    negative = choose(ch == 45, 1, 0)
    if stored_integer(s, at, end - at) == 1:
        value = 0
        index = at + negative
        while index < end:
            value = value * 10 + byte(s, index) - 48
            index = index + 1
        if negative == 0 and value > 9223372036854775807:
            return 0
        put(w, 20144, choose(negative == 1, 0 - value, value))
        return 1
    if widen(decimal_convert(s, w, at, end - at)) != 8:
        return 0
    bits = decimal_get(w, 8000)
    magnitude = bits & 9223372036854775807
    if magnitude == 0:
        return 1
    exponent = (bits >> 52) & 2047
    if exponent < 1023 or exponent >= 1076:
        return 0
    shift = 1075 - exponent
    mantissa = (bits & 4503599627370495) | 4503599627370496
    if shift > 52 or (mantissa & ((1 << shift) - 1)) != 0:
        return 0
    value = mantissa >> shift
    put(w, 20144, choose(bits >> 63 == 1, 0 - value, value))
    return 1

def sdk_valid(s:readbuf, w:mutbuf, span:u64, shape:u64, normalized:u64) -> u64:
    if shape >= 1000:
        if span == 0 or sdk_kind(s, span) == 110:
            return 1
        shape = shape - 1000
    if span == 0 or span >> 63 != 0:
        return 0
    ch = sdk_kind(s, span)
    if shape == 1:
        return 1
    if shape == 2:
        return choose(ch == 34, 1, 0)
    if shape == 3:
        if ch == 116 or ch == 102:
            return 1
        return 0
    if shape == 4:
        return choose(ch == 123, 1, 0)
    if shape == 9:
        return choose(sdk_id(s, w, span) != 0, 1, 0)
    if shape == 10:
        if ch != 45 and (ch < 48 or ch > 57):
            return 0
        if stored_integer(s, sdk_at(span), sdk_end(span) - sdk_at(span)) == 0:
            return 0
        if sdk_id(s, w, span) == 0:
            return 0
        value = get(w, 20144)
        if value <= 2147483647 or value >= 18446744071562067968:
            return 1
        return 0
    if shape == 8:
        token = sdk_token(s, w, sdk_at(span))
        if token == T_LIGHT or token == T_DARK:
            return 1
        return 0
    if shape >= 100:
        return sdk_struct(s, w, span, shape - 100, normalized)
    if shape == 12:
        return sdk_reference(s, w, span, normalized)
    if shape == 13:
        return choose(sdk_reference_tag(s, w, span) != 0, 1, 0)
    mapping = choose(shape == 5 or shape == 11, 1, 0)
    if mapping == 1:
        if ch != 123:
            return 0
    elif ch != 91:
        return 0
    at = whitespace(s, sdk_at(span) + 1)
    while byte(s, at) != choose(mapping == 1, 125, 93):
        key = at
        if mapping == 1:
            at = whitespace(s, sdk_skip(s, at))
            at = whitespace(s, at + 1)
        end = sdk_skip(s, at)
        part = (end << 24) | (at + 1)
        child = choose(shape == 5, 4, choose(shape == 6 or shape == 11, 2, 114))
        if sdk_valid(s, w, part, child, normalized) == 0:
            if normalized == 0 or mapping == 0 or sdk_later_key(s, key, end) == 0:
                return 0
        at = whitespace(s, end)
        if byte(s, at) == 44:
            at = whitespace(s, at + 1)
    return 1

def sdk_reference_tag(s:readbuf, w:mutbuf, span:u64) -> u64:
    if span == 0 or span >> 63 != 0:
        return 0
    at = sdk_at(span)
    token = sdk_token(s, w, at)
    if token == T_REFERENCE_RESOURCE:
        return 1
    if token == T_REFERENCE_PROMPT:
        return 2
    if sdk_end(span) == at + 1:
        ch = byte(s, at)
        if ch == 48 or ch == 49:
            return ch - 47
    return 0

def sdk_reference(s:readbuf, w:mutbuf, span:u64, normalized:u64) -> u64:
    ch = sdk_kind(s, span)
    if ch == 123:
        tag = sdk_find(s, w, sdk_at(span), K_type)
    elif ch == 91:
        at = whitespace(s, sdk_at(span) + 1)
        tag = (sdk_skip(s, at) << 24) | (at + 1)
    else:
        return 0
    variant = sdk_reference_tag(s, w, tag)
    if variant == 0:
        return 0
    return sdk_struct(s, w, span, 19 + variant, normalized)

def sdk_struct(s:readbuf, w:mutbuf, span:u64, schema:u64, normalized:u64) -> u64:
    if span == 0 or span >> 63 != 0:
        return 0
    ch = sdk_kind(s, span)
    if ch != 123 and ch != 91:
        return 0
    if ch == 91 and schema <= 6:
        return 0
    info = sdk_schema_info(schema)
    count = info & 255
    seen = 0
    index = 0
    at = whitespace(s, sdk_at(span) + 1)
    while byte(s, at) != choose(ch == 123, 125, 93):
        token = 0
        if ch == 123:
            token = sdk_token(s, w, at)
            spec = sdk_field_spec(schema, token)
            at = whitespace(s, sdk_skip(s, at))
            at = whitespace(s, at + 1)
        else:
            if index >= count:
                return 0
            spec = sdk_sequence_spec(schema, index)
        end = sdk_skip(s, at)
        if spec != 0:
            slot = spec >> 32
            mask = 1 << (slot - 1)
            if normalized == 0 and (seen & mask) != 0:
                return 0
            seen = seen | mask
            part = (end << 24) | (at + 1)
            if normalized == 1 and ch == 123:
                part = sdk_find(s, w, sdk_at(span), token) & 9223372036854775807
            if sdk_valid(s, w, part, spec & 4294967295, normalized) == 0:
                return 0
        at = whitespace(s, end)
        if byte(s, at) == 44:
            at = whitespace(s, at + 1)
        index = index + 1
    if ch == 91:
        return choose(index == count, 1, 0)
    required = info >> 8
    return choose((seen & required) == required, 1, 0)

def sdk_later_key(s:readbuf, key:u64, end:u64) -> u64:
    at = whitespace(s, end)
    while byte(s, at) == 44:
        at = whitespace(s, at + 1)
        if sdk_same_key(s, key, at) == 1:
            return 1
        at = whitespace(s, sdk_skip(s, at))
        at = whitespace(s, at + 1)
        at = whitespace(s, sdk_skip(s, at))
    return 0

def sdk_same_key(s:readbuf, left:u64, right:u64) -> u64:
    left = left + 1
    right = right + 1
    while left < length(s) and right < length(s):
        a = decoded(s, left)
        b = decoded(s, right)
        if (a & 4294967295) != (b & 4294967295):
            return 0
        if (a & 4294967295) == 1114112:
            return 1
        left = a >> 32
        right = b >> 32
    return 0

def sdk_token(s:readbuf, w:mutbuf, at:u64) -> u64:
    if at >= length(s) or byte(s, at) != 34:
        return 0
    at = at + 1
    size = 0
    while at < length(s):
        unit = decoded(s, at)
        value = unit & 4294967295
        at = unit >> 32
        if value == 1114112:
            return sdk_tokens(w, size)
        if value >= 128 or size >= 96:
            return 0
        store(w, 22000 + size, value)
        size = size + 1
    return 0

def sdk_word(w:mutbuf, at:u64, size:u64) -> u64:
    value = 0
    index = 0
    while index < size:
        value = value | (byte(w, at + index) << (index * 8))
        index = index + 1
    return value

def sdk_id_text(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if widen(sdk_value(s, w)) != 1:
        return 4294967280
    start = whitespace(s, 0)
    end = sdk_skip(s, start)
    kind = sdk_id(s, w, (end << 24) | (start + 1))
    if kind == 0:
        return 4294967280
    at = 0
    if kind == 1:
        value = get(w, 20144)
        if value >> 63 == 1:
            store(o, at, 45)
            at = at + 1
            value = 0 - value
        digits = 1
        copy = value
        while copy >= 10:
            digits = digits + 1
            copy = sdk_divide_ten(copy)
        end = at + digits
        index = end
        while index > at:
            index = index - 1
            quotient = sdk_divide_ten(value)
            store(o, index, value - quotient * 10 + 48)
            value = quotient
        return end
    store(o, at, 34)
    at = at + 1
    start = start + 1
    while start < length(s):
        unit = decoded(s, start)
        cp = unit & 4294967295
        start = unit >> 32
        if cp == 1114112:
            store(o, at, 34)
            if at >= 8388608:
                return 4294967280
            return at + 1
        at = sdk_id_scalar(o, at, cp)
        if at > 8388608:
            return 4294967280
    return 4294967280

def sdk_id_scalar(o:mutbuf, at:u64, cp:u64) -> u64:
    if cp == 34 or cp == 92:
        store(o, at, 92)
        store(o, at + 1, cp)
        return at + 2
    if cp < 32:
        store(o, at, 92)
        code = 0
        if cp == 8:
            code = 98
        elif cp == 9:
            code = 116
        elif cp == 10:
            code = 110
        elif cp == 12:
            code = 102
        elif cp == 13:
            code = 114
        if code != 0:
            store(o, at + 1, code)
            return at + 2
        store(o, at + 1, 117)
        store(o, at + 2, 48)
        store(o, at + 3, 48)
        store(o, at + 4, (cp >> 4) + 48)
        low = cp & 15
        store(o, at + 5, choose(low < 10, low + 48, low + 87))
        return at + 6
    if cp < 128:
        store(o, at, cp)
        return at + 1
    if cp < 2048:
        store(o, at, 192 | (cp >> 6))
        store(o, at + 1, 128 | (cp & 63))
        return at + 2
    if cp < 65536:
        store(o, at, 224 | (cp >> 12))
        store(o, at + 1, 128 | ((cp >> 6) & 63))
        store(o, at + 2, 128 | (cp & 63))
        return at + 3
    store(o, at, 240 | (cp >> 18))
    store(o, at + 1, 128 | ((cp >> 12) & 63))
    store(o, at + 2, 128 | ((cp >> 6) & 63))
    store(o, at + 3, 128 | (cp & 63))
    return at + 4

def sdk_divide_ten(value:u64) -> u64:
    quotient = 0
    remainder = 0
    bit = 64
    while bit > 0:
        bit = bit - 1
        remainder = remainder * 2 + ((value >> bit) & 1)
        if remainder >= 10:
            remainder = remainder - 10
            quotient = quotient | (1 << bit)
    return quotient

def sdk_finite(s:readbuf, w:mutbuf, at:u64, size:u64) -> u64:
    end = at + size
    index = at
    if byte(s, index) == 45:
        index = index + 1
    integer_digits = 0
    leading = 0
    nonzero = 0
    fraction = 0
    going = 1
    while index < end and going == 1:
        ch = byte(s, index)
        if ch == 101 or ch == 69:
            going = 0
        else:
            if ch == 46:
                fraction = 1
            else:
                if fraction == 0:
                    integer_digits = integer_digits + 1
                if nonzero == 0:
                    if ch == 48:
                        leading = leading + 1
                    else:
                        nonzero = 1
            index = index + 1
    if nonzero == 0:
        return 1
    negative = 0
    exponent = 0
    if index < end:
        index = index + 1
        if byte(s, index) == 43 or byte(s, index) == 45:
            negative = choose(byte(s, index) == 45, 1, 0)
            index = index + 1
        while index < end:
            if exponent < 33554432:
                exponent = exponent * 10 + byte(s, index) - 48
                if exponent > 33554432:
                    exponent = 33554432
            index = index + 1
    order = 67108864 + integer_digits - leading - 1
    if negative == 1:
        order = order - exponent
    else:
        order = order + exponent
    if order < 67109172:
        return 1
    return choose(widen(decimal_convert(s, w, at, size)) == 8, 1, 0)
'''


# These AST fingerprints bind the finite-type projection to the unchanged
# recursive semantic oracle above. A change to that oracle needs its projection
# relation reviewed; it must not silently inherit the old specialization.
_SDK_PROJECTION_MODELS = {'sdk_skip': 'a05ce65531f57cdd772f3df9c9aaed97c4fc3536fb4abd8fbe5a5c8d997e2ecc', 'sdk_valid': '04c6ba481076626c7056198c91284ecb4ef4b03597b84dd827b5883c80570ddd', 'sdk_struct': 'a8f1494138f6e455772c2f1f52495a6992e212ded5c5eb75075ebacf27e42822', 'sdk_reference': '4d3214c92f513aee79ff6ff479605f16375dbb25935e685f941d913875310a78', 'sdk_reference_tag': '9f22884ee347330e69149c3b63c1500d56fba935c5285b41898719a224a84024'}


def _sdk_model_bytes(node):
    """Stable field encoding across Python AST dump presentation versions."""
    import ast
    import json

    def encode(value):
        if isinstance(value, ast.AST):
            return [type(value).__name__, [[key, encode(item)]
                    for key, item in ast.iter_fields(value)
                    if not (key == 'type_params' and item == [])]]
        if isinstance(value, list):
            return [encode(item) for item in value]
        return value

    return json.dumps(encode(node), ensure_ascii=True,
                      separators=(',', ':')).encode('ascii')


def _sdk_validation_levels(schemas):
    """Return type-DAG levels, not a bound on the input JSON's depth.

    A level-zero validator handles atoms. A struct/container level is one
    greater than every child validator it can call. Unknown struct numbers
    have the original empty schema; other unknown shapes retain the original
    icon-array fallback. Option removes exactly one 1000 prefix, as in SOURCE.
    The two Reference alternatives come from the separately bound oracle.
    """
    if any(type(key) is not int or not 1 <= key < 900 for key in schemas):
        raise ValueError('SDK struct number overlaps the Option encoding')
    for fields in schemas.values():
        if len(fields) > 56 or len({key for key, _ in fields}) != len(fields):
            raise ValueError('SDK schema fields do not fit the packed required-field mask')
        if any(type(shape) is not int or not 0 <= shape < (1 << 32)
               for _, shape in fields):
            raise ValueError('SDK schema shape does not fit its u32 field slot')
    cache = {}
    active = []

    def level(shape):
        if shape >= 1000:
            shape -= 1000
        if shape in cache:
            return cache[shape]
        if shape in active:
            raise ValueError('cyclic SDK schema types: ' + repr(active + [shape]))
        active.append(shape)
        if shape in (1, 2, 3, 4, 8, 9, 10, 13):
            result = 0
        elif shape >= 100:
            result = 1 + max((level(child) for _, child in
                              schemas.get(shape - 100, ())), default=0)
        elif shape == 12:
            result = max(level(120), level(121))
        else:
            child = 4 if shape == 5 else 2 if shape in (6, 11) else 114
            result = 1 + level(child)
        active.pop()
        cache[shape] = result
        return result

    field_level = max((level(shape) for fields in schemas.values()
                       for _, shape in fields), default=0)
    valid_level = max([level(0), level(5), level(6), level(11), level(12),
                       level(999)] + [level(100 + key) for key in schemas])
    return {'valid': valid_level, 'struct': field_level,
            'reference': level(12), 'shapes': dict(sorted(cache.items()))}


def _acyclic_sdk_source(source=SOURCE, schemas=None):
    """Deterministically specialize the fixed SDK type DAG to acyclic calls.

    SOURCE stays the semantic oracle. Every loop, short-circuit, buffer write,
    duplicate-key rule and failure return is copied in its original order.
    Only the call target changes between finite type levels. No stack arena,
    workspace field, runtime depth counter or new input limit is introduced.
    """
    import ast
    import copy
    import hashlib

    if schemas is None:
        schemas = SCHEMAS
    parsed = ast.parse(source)
    functions = {f.name: f for f in parsed.body if isinstance(f, ast.FunctionDef)}
    if len(functions) != len(parsed.body) or any(
            name.startswith('sdk_projection_') for name in functions):
        raise ValueError('SDK projection source has duplicate or reserved definitions')
    for name, expected in _SDK_PROJECTION_MODELS.items():
        fn = functions.get(name)
        if fn is None:
            raise ValueError('SDK projection oracle is missing: ' + name)
        actual = hashlib.sha256(_sdk_model_bytes(fn)).hexdigest()
        if actual != expected:
            raise ValueError('SDK projection oracle changed: ' + name)
    levels = _sdk_validation_levels(schemas)

    class Calls(ast.NodeTransformer):
        def __init__(self, replacements):
            self.replacements = replacements

        def visit_Call(self, node):
            self.generic_visit(node)
            if isinstance(node.func, ast.Name) and node.func.id in self.replacements:
                node.func.id = self.replacements[node.func.id]
            return node

    def clone(name, new_name, replacements=None):
        fn = copy.deepcopy(functions[name])
        fn.name = new_name
        return Calls(replacements or {}).visit(fn)

    def forward(name, target):
        fn = clone(name, name)
        fn.body = [ast.Return(value=ast.Call(
            func=ast.Name(id=target, ctx=ast.Load()),
            args=[ast.Name(id=a.arg, ctx=ast.Load()) for a in fn.args.args],
            keywords=[]))]
        return fn

    # The only sdk_skip self-call is guarded by the current byte being a
    # quote. Its child necessarily takes the nonrecursive string branch.
    skip = clone('sdk_skip', 'sdk_skip')
    string = clone('sdk_skip', 'sdk_projection_string')
    string.body = copy.deepcopy(skip.body[1].body)
    skip.body[1].body = [ast.parse('return sdk_projection_string(s, at)').body[0]]
    skip = Calls({'sdk_skip': 'sdk_projection_string'}).visit(skip)

    original_valid = functions['sdk_valid']
    prefix = original_valid.body[:3]
    atom_shapes = (1, 2, 3, 4, 9, 10, 8, 13)

    def is_atom(node):
        return (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name) and node.test.left.id == 'shape'
                and len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.Eq)
                and isinstance(node.test.comparators[0], ast.Constant)
                and node.test.comparators[0].value in atom_shapes)

    # Atomic dispatch is shared by all levels to keep the emitted instruction
    # inventory within the existing self-host compiler's 8192-operation limit.
    atom = clone('sdk_valid', 'sdk_projection_atom')
    atom.args.args[-1] = ast.arg(arg='ch', annotation=ast.Name(id='u64', ctx=ast.Load()))
    atom.body = [copy.deepcopy(n) for n in original_valid.body[3:] if is_atom(n)]
    atom.body.append(ast.Return(value=ast.Constant(value=2)))
    rest = [n for n in original_valid.body[3:] if not is_atom(n)]
    projected = [string, atom]
    for index in range(levels['valid'] + 1):
        fn = clone('sdk_valid', 'sdk_projection_valid_' + str(index))
        fn.body = copy.deepcopy(prefix)
        fn.body.extend(ast.parse('''answer = sdk_projection_atom(s, w, span, shape, ch)
if answer != 2:
    return answer
''').body)
        if index == 0:
            # A non-atomic call cannot reach level zero: its type level is
            # positive and every copied recursive edge strictly lowers it.
            fn.body.append(ast.Return(value=ast.Constant(value=0)))
        else:
            fn.body.extend(copy.deepcopy(rest))
            fn = Calls({'sdk_valid': 'sdk_projection_valid_' + str(index - 1),
                        'sdk_struct': 'sdk_projection_struct_' + str(index - 1),
                        'sdk_reference': 'sdk_projection_reference_' + str(index)}).visit(fn)
        projected.append(fn)
    struct_count = max(levels['valid'] - 1, levels['struct']) + 1
    for index in range(struct_count):
        projected.append(clone('sdk_struct', 'sdk_projection_struct_' + str(index),
                               {'sdk_valid': 'sdk_projection_valid_' + str(index)}))
    for index in range(1, levels['valid'] + 1):
        projected.append(clone('sdk_reference', 'sdk_projection_reference_' + str(index),
                               {'sdk_struct': 'sdk_projection_struct_' + str(index - 1)}))
    replacements = {
        'sdk_skip': skip,
        'sdk_valid': forward('sdk_valid', 'sdk_projection_valid_' + str(levels['valid'])),
        'sdk_struct': forward('sdk_struct', 'sdk_projection_struct_' + str(levels['struct'])),
        'sdk_reference': forward('sdk_reference', 'sdk_projection_reference_' + str(levels['reference'])),
    }
    parsed.body = [replacements.get(fn.name, fn) for fn in parsed.body] + projected
    ast.fix_missing_locations(parsed)
    return ast.unparse(parsed) + '\n'


def program():
    public_tools = (*legacy_tool_names(), 'request_history', 'request_archive', 'usage_stats', 'hia_slot_status')
    tokens = tuple(dict.fromkeys((*KEYS, *METHODS, *STANDARD, *public_tools, *VERSIONS, '2.0', 'light', 'dark', 'ref/resource', 'ref/prompt')))
    token = {name: i + 1 for i, name in enumerate(tokens)}
    source = _acyclic_sdk_source()
    replacements = {**{'K_' + k: token[k] for k in KEYS if '/' not in k},
                    'K_INLINE_VERSION': token['io.modelcontextprotocol/protocolVersion'],
                    'K_INLINE_CAPS': token['io.modelcontextprotocol/clientCapabilities'],
                    'T_VERSION': token['2.0'], 'T_LIGHT': token['light'], 'T_DARK': token['dark'],
                    'T_REFERENCE_RESOURCE': token['ref/resource'], 'T_REFERENCE_PROMPT': token['ref/prompt'],
                    'SDK_MAGIC': int.from_bytes(b'HIASDK01', 'little')}
    import re
    for key, value in sorted(replacements.items(), key=lambda kv: -len(kv[0])):
        source = re.sub(r'\b' + re.escape(key) + r'\b', str(value), source)
    tables = []
    dispatch = ['def sdk_tokens(w:mutbuf, size:u64) -> u64:']
    for bank in range((len(tokens) + 11) // 12):
        dispatch.extend((f'    value = sdk_tokens_{bank}(w, size)', '    if value != 0:', '        return value'))
        lines = [f'def sdk_tokens_{bank}(w:mutbuf, size:u64) -> u64:']
        for value in tokens[bank * 12:(bank + 1) * 12]:
            raw = value.encode('ascii')
            differences = []
            for at in range(0, len(raw), 8):
                part = raw[at:at+8]
                differences.append(f'(sdk_word(w, {22000 + at}, {len(part)}) ^ {int.from_bytes(part, "little")})')
            lines.extend((f'    if size == {len(raw)}:', '        difference = ' + ' | '.join(differences), '        if difference == 0:', f'            return {token[value]}'))
        lines.append('    return 0'); tables.append('\n'.join(lines))
    dispatch.append('    return 0'); tables.append('\n'.join(dispatch))
    for fn, values in [('sdk_role', METHODS), ('sdk_tool', public_tools), ('sdk_version', VERSIONS)]:
        lines = [f'def {fn}(value:u64) -> u64:']
        for index, value in enumerate(values, 1):
            lines.extend((f'    if value == {token[value]}:', f'        return {index}'))
        lines.append('    return 0'); tables.append('\n'.join(lines))
    values = [token[k] for k in (*METHODS, *STANDARD)]
    tables.append('def sdk_standard(value:u64) -> u64:\n    if ' + ' or '.join(f'value == {i}' for i in values) + ':\n        return 1\n    return 0')
    prefix = 'notifications/'
    lines = ['def sdk_notification_prefix(s:readbuf, at:u64) -> u64:', '    at = at + 1']
    for ch in prefix:
        lines.extend(('    unit = decoded(s, at)', f'    if (unit & 4294967295) != {ord(ch)}:', '        return 0', '    at = unit >> 32'))
    lines.append('    return 1'); tables.append('\n'.join(lines))
    # These tables contain only total scalar comparisons and constants. Each
    # schema/field or schema/index key is unique, so selecting the matching
    # value preserves the original early-return lookup, including unknown=0.
    # Keep them in one block each: finite type expansion must also fit the
    # unchanged self-host compiler's 1536-block module limit.
    info = ['def sdk_schema_info(schema:u64) -> u64:', '    value = 0']
    fields = ['def sdk_field_spec(schema:u64, field:u64) -> u64:', '    value = 0']
    seq = ['def sdk_sequence_spec(schema:u64, index:u64) -> u64:', '    value = 0']
    for schema, items in SCHEMAS.items():
        required = sum(1 << i for i, (_, shape) in enumerate(items) if shape < 1000)
        info.append(f'    value = choose(schema == {schema}, {len(items) | (required << 8)}, value)')
        for i, (key, shape) in enumerate(items):
            spec = ((i + 1) << 32) | shape
            fields.append(f'    value = choose(schema == {schema} and field == {token[key]}, {spec}, value)')
            seq.append(f'    value = choose(schema == {schema} and index == {i}, {spec}, value)')
    for lines in (info, fields, seq):
        lines.append('    return value'); tables.append('\n'.join(lines))
    return source + '\n' + '\n\n'.join(tables)


def standalone_program():
    import ast
    from tools.generate_hia_mcp_canonical import source_program
    parsed = ast.parse(source_program() + '\n' + program())
    functions = {f.name: f for f in parsed.body if isinstance(f, ast.FunctionDef)}
    for name, old, new in [('sdk_value', 'length(s) > 8388608', 'length(s) > 16777215'),
                           ('decimal_convert', 'n > 8388608', 'n > 16777215')]:
        text = ast.unparse(functions[name])
        functions[name] = ast.parse(text.replace(old, new)).body[0]
    text = ast.unparse(functions['sdk_value'])
    text = text.replace('widen(decimal_convert(s, w, at, end - at)) != 8', 'sdk_finite(s, w, at, end - at) == 0')
    functions['sdk_value'] = ast.parse(text).body[0]
    selected = {'sdk_message', 'sdk_id_text'}
    previous = set()
    while selected != previous:
        previous = set(selected)
        for name in previous:
            selected.update(n.func.id for n in ast.walk(functions[name])
                            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                            and n.func.id in functions)
    entry = '''def sdk_request(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(s) > 16777215 or length(w) != 32768:
        return 4294967293
    if length(o) == 8389120:
        return sdk_id_text(s, o, w)
    if length(o) != 160:
        return 4294967293
    return sdk_message(s, o, w)
'''
    return entry + '\n\n'.join(ast.unparse(f) for name, f in functions.items() if name in selected)


def render():
    from hepta.hia_agent_assembly import render_assembly
    from tools.generate_hia_worker_config_json import document
    return render_assembly(document(standalone_program(), 'mcp_sdk_request'))
