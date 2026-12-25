"""Small explicit interpreter for the generated effect-free primitive Core."""
MASK = (1 << 64) - 1


def interpret(core, p, fee, eta):
    if any(type(v) is not int or not 0 <= v <= MASK for v in (p, fee, eta)):
        raise ValueError('exact u64 words required')
    if core['schema'] != 'hepta.hia.program.v6' or len(core['functions']) != 1:
        raise ValueError('fixed Core shape')
    function = core['functions'][0]
    if function['effects'] != [] or len(function['blocks']) != 1:
        raise ValueError('effect-free acyclic block required')
    env = {'p': p, 'fee': fee, 'eta': eta}
    for row in function['blocks'][0]['ops']:
        op = row['op']; args = [env[name] for name in row['args']]
        if op == 'const': result = row['attrs']['value']
        elif op == 'int.add.wrap': result = (args[0] + args[1]) & MASK
        elif op == 'int.sub.wrap': result = (args[0] - args[1]) & MASK
        elif op == 'int.mul.wrap': result = (args[0] * args[1]) & MASK
        elif op == 'compare.gt': result = args[0] > args[1]
        elif op == 'compare.le': result = args[0] <= args[1]
        elif op == 'bool.and':
            if any(type(x) is not bool for x in args): raise ValueError('bool input sort')
            result = args[0] and args[1]
        elif op == 'select':
            if type(args[0]) is not bool: raise ValueError('select condition sort')
            result = args[1] if args[0] else args[2]
        else: raise ValueError('unsupported qualification opcode')
        output = row['out'][0]
        if output['name'] in env: raise ValueError('SSA name reused')
        if output['type'] == 'bool':
            if type(result) is not bool: raise ValueError('bool output sort')
        elif type(result) is not int or not 0 <= result <= MASK:
            raise ValueError('u64 output sort')
        env[output['name']] = result
    term = function['blocks'][0]['term']
    if term['op'] != 'ret' or len(term['values']) != 1:
        raise ValueError('fixed return shape')
    return env[term['values'][0]], env
