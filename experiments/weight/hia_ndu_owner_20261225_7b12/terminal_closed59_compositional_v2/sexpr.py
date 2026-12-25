"""Bounded parser for the frozen, unquoted SMT-LIB subject files."""
import re


def parse(text):
    if any(x in text for x in ('"', '|')):
        raise ValueError('quoted tokens outside fixed input format')
    tokens = re.findall(r'\(|\)|[^\s()]+', re.sub(r';[^\n]*', '', text))
    if len(tokens) > 100000:
        raise ValueError('token bound')
    root, stack = [], []
    current = root
    for token in tokens:
        if token == '(':
            if len(stack) >= 256:
                raise ValueError('depth bound')
            child = []
            current.append(child)
            stack.append(current)
            current = child
        elif token == ')':
            if not stack:
                raise ValueError('unbalanced close')
            current = stack.pop()
        else:
            current.append(token)
    if stack:
        raise ValueError('unbalanced open')
    return root


def render(value):
    return value if isinstance(value, str) else '(' + ' '.join(render(x) for x in value) + ')'


def let_groups(expr):
    groups, names = [], set()
    while isinstance(expr, list) and expr and expr[0] == 'let':
        if len(expr) != 3:
            raise ValueError('let arity')
        group = expr[1]
        for pair in group:
            if len(pair) != 2 or not isinstance(pair[0], str) or pair[0] in names:
                raise ValueError('invalid or shadowed binding')
            names.add(pair[0])
        groups.append(group)
        expr = expr[2]
    if not 1 <= len(names) <= 128:
        raise ValueError('bounded saved subject let names')
    return groups, expr


def wrap(groups, body):
    for group in reversed(groups):
        body = ['let', group, body]
    return body
