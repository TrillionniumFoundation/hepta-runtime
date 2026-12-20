"""Pinned scorer[1:4] replay only. No encoder, fitted candidate or GELU inverse."""
import ast
import copy
import hashlib


def original_gelu_expression(common_raw, common_sha256):
    if hashlib.sha256(common_raw).hexdigest() != common_sha256:
        raise ValueError('COMMON_SOURCE_PIN')
    tree = ast.parse(common_raw)
    classes = [x for x in tree.body if isinstance(x, ast.ClassDef) and x.name == 'DecisionModel']
    if len(classes) != 1:
        raise ValueError('ORIGINAL_DECISION_MODEL_UNIQUE')
    constructors = [x for x in classes[0].body if isinstance(x, ast.FunctionDef) and x.name == '__init__']
    if len(constructors) != 1:
        raise ValueError('ORIGINAL_CONSTRUCTOR_UNIQUE')
    assignments = [x for x in ast.walk(constructors[0]) if isinstance(x, ast.Assign)
                   and len(x.targets) == 1 and isinstance(x.targets[0], ast.Attribute)
                   and isinstance(x.targets[0].value, ast.Name)
                   and x.targets[0].value.id == 'self' and x.targets[0].attr == 'scorer']
    if len(assignments) != 1:
        raise ValueError('ORIGINAL_SCORER_UNIQUE')
    value = assignments[0].value
    expected = ast.parse('nn.Sequential(nn.LayerNorm(d), nn.Linear(d, d), nn.GELU(), nn.Linear(d, 1))', mode='eval').body
    if ast.dump(value, include_attributes=False) != ast.dump(expected, include_attributes=False):
        raise ValueError('ORIGINAL_SCORER_AST_CONTRACT')
    expression = ast.Expression(body=copy.deepcopy(value.args[2]))
    ast.fix_missing_locations(expression)
    return expression, {
        'common_sha256': common_sha256,
        'full_scorer_AST_sha256': hashlib.sha256(ast.dump(value, include_attributes=False).encode()).hexdigest(),
        'original_GELU_call_AST_sha256': hashlib.sha256(ast.dump(expression, include_attributes=False).encode()).hexdigest(),
        'GELU_call': 'nn.GELU()',
        'scorer1_input_is_saved_LayerNorm_output': True,
        'encoder_or_LayerNorm_instantiated': False,
        'GELU_inverse_used': False,
    }


def bind_original_gelu(common_raw, common_sha256):
    import torch
    expression, identity = original_gelu_expression(common_raw, common_sha256)
    module = eval(compile(expression, '<pinned_original_scorer_GELU>', 'eval'),
                  {'nn': torch.nn, '__builtins__': {}})
    if type(module) is not torch.nn.GELU or module.approximate != 'none':
        raise ValueError('ORIGINAL_GELU_DEFAULT_CHANGED')
    return module.requires_grad_(False).eval(), identity


def original_scorer_forward(context, gelu, saved_scorer1_input, counts):
    import torch
    from storage_and_replay import raw_f32
    if len(saved_scorer1_input) != 7 * 768 * 4:
        raise ValueError('ORIGINAL_SCORER1_INPUT_EXTENT')
    x = context['tensor'](saved_scorer1_input, (1, 7, 768))
    with torch.no_grad():
        counts['scorer1_unmerged_started'] += 1
        pre = context['adapters']['scorer.1'](x)
        counts['scorer1_unmerged_completed'] += 1
        counts['scorer_GELU_started'] += 1
        hidden = gelu(pre)
        counts['scorer_GELU_completed'] += 1
        counts['scorer3_unmerged_started'] += 1
        logits = context['adapters']['scorer.3'](hidden).squeeze(-1).float()
        counts['scorer3_unmerged_completed'] += 1
        # The pinned old72 loader verifies all seven saved marker-mask bytes are 1.
        mask = torch.ones((1, 7), dtype=torch.bool)
        logits = logits.masked_fill(~mask, -1e4)
        if tuple(pre.shape) != (1, 7, 768) or tuple(hidden.shape) != (1, 7, 768):
            raise ValueError('SCORER_INTERMEDIATE_SHAPE')
        if not all(bool(torch.isfinite(t).all()) for t in (pre, hidden, logits)):
            raise ValueError('SCORER_INTERMEDIATE_NONFINITE')
    return {'pre_GELU': raw_f32(pre), 'scorer3_input': raw_f32(hidden),
            'price_logits': raw_f32(logits)}


def parameter_word_identity(context):
    from storage_and_replay import raw_f32
    result = {}
    for path, wrapper in context['adapters'].items():
        for name, tensor in (('base.weight', wrapper.base.weight), ('base.bias', wrapper.base.bias),
                             ('A', wrapper.A), ('B', wrapper.B)):
            raw = raw_f32(tensor)
            result[path + '.' + name] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    return result
