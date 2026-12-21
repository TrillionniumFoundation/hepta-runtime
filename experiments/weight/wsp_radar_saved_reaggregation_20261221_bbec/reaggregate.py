"""Exact reaggregation of fixed public records; never loads or executes a model."""
import argparse, hashlib, importlib.util, itertools, json, math, pathlib, time
from fractions import Fraction as F

NAMES = {
 'full_base_think': (500, 2), 'full_base_nothink': (500, 2),
 'full_p50c_think': (500, 2), 'full_p50c_randdir_think': (500, 2),
 'full_claude1_think': (500, 2), 'full_claude2_think': (500, 2), 'full_claude3_think': (500, 2),
 'gsm_p50c_think': (440, 2), 'ife_base_budget4096': (271, 2), 'ife_p50c_think': (271, 2),
 'harness_base_nothink4k': (500, 4), 'harness_gsm_base_nothink4k': (440, 4), 'stack_p50c_think4': (500, 4),
}

def require(ok, message):
 if not ok: raise ValueError(message)

def digest(b): return hashlib.sha256(b).hexdigest()

def exact_agree(samples, k=4):
 """Independent indexed-prefix implementation with exact rational averaging."""
 accuracy, tokens, orders = F(0), F(0), 0
 for indices in itertools.permutations(range(len(samples))):
  prior, first_completed, selected, cost = [], None, False, 0
  for index in indices[:k]:
   sample = samples[index]; cost += sample['tokens']
   if sample['cut'] or sample['pred'] is None: continue
   if first_completed is None: first_completed = sample
   if sample['pred'] in prior:
    selected = bool(sample['correct']); break
   prior.append(sample['pred'])
  else: selected = bool(first_completed['correct']) if first_completed is not None else False
  accuracy += int(selected); tokens += cost; orders += 1
 return accuracy / orders, tokens / orders, orders

def statistics(values):
 values = list(values); n = len(values); require(n > 1, 'At least two problems')
 mean = sum(values, F(0)) / n
 variance = sum((x - mean) ** 2 for x in values) / ((n - 1) * n)
 return {'n_problems': n, 'mean_exact': str(mean), 'mean': float(mean),
         'se_squared_exact': str(variance), 'standard_error': math.sqrt(float(variance))}

def load_official(path):
 require(digest(path.read_bytes()) == '826a4ab426fdf85d7850720fb5bf90a2e06b34f47a34e1de1edd6d2e970ef292', 'Frozen official scorer')
 spec = importlib.util.spec_from_file_location('frozen_radar_harness_score', path)
 mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

def qualify(official):
 cases = [
  [{'cut': True, 'pred': 'x', 'tokens': 3, 'correct': True}] * 4,
  [{'cut': False, 'pred': None, 'tokens': 2, 'correct': True}] * 4,
  [{'cut': False, 'pred': p, 'tokens': j + 1, 'correct': p == 'x'} for j, p in enumerate(['x', 'x', 'y', 'z'])],
  [{'cut': False, 'pred': p, 'tokens': j + 1, 'correct': j == 0} for j, p in enumerate(['w', 'x', 'y', 'z'])],
  [{'cut': j == 0, 'pred': p, 'tokens': 10 + j, 'correct': p == 'x'} for j, p in enumerate(['x', 'x', 'x', 'z'])],
 ]; records = []
 for i, samples in enumerate(cases):
  for k in (2, 3, 4):
   a, t, n = exact_agree(samples, k); aa, tt = official.score([{'samples': samples}], official.agree, k)
   require(abs(float(a) - aa[0]) < 1e-14 and abs(float(t) - tt[0]) < 1e-12, 'Independent synthetic scoring')
   records.append({'case': i, 'k': k, 'accuracy_exact': str(a), 'tokens_exact': str(t), 'orders': n})
 require(exact_agree(cases[0])[0] == 0 and exact_agree(cases[1])[0] == 0, 'Unfinished answers never count')
 require(exact_agree(cases[3])[0] == F(1, 4), 'No-agreement fallback order is averaged')
 return records

def run(root, output, protocol_path):
 w, c = time.perf_counter(), time.process_time(); protocol = json.loads(protocol_path.read_bytes())
 require(protocol['model_calls'] == 0 and protocol['method'] == 'saved_record_reaggregation', 'Frozen scope')
 require(protocol['source_sha256'] == digest(pathlib.Path(__file__).read_bytes()), 'Frozen source')
 official = load_official(root / 'scripts/harness_score.py')
 require(not output.exists(), 'New immutable execution directory'); output.mkdir(parents=True)
 pins, metrics, per_problem, permutations = [], {}, {}, 0
 for name, (expected_n, expected_samples) in NAMES.items():
  raw = (root / 'results' / (name + '.json')).read_bytes(); pin = protocol['data_files'][name]
  require(len(raw) == pin['bytes'] and digest(raw) == pin['sha256'], 'Pinned input ' + name)
  document = json.loads(raw); problems = document['per_problem']
  require(len(problems) == expected_n, 'Declared problem count'); ids = [p['id'] for p in problems]
  require(len(set(ids)) == expected_n, 'Unique problem IDs')
  for p in problems:
   require(len(p['samples']) == expected_samples, 'Declared sample count')
   for s in p['samples']:
    require(type(s['tokens']) is int and s['tokens'] >= 0, 'Integer generated-token cost')
    require(type(s['cut']) is bool and s['correct'] in (False, True), 'Boolean grading/cut')
  accuracy = {p['id']: sum(F(int(s['correct'])) for s in p['samples']) / expected_samples for p in problems}
  tokens = {p['id']: sum(F(s['tokens']) for s in p['samples']) / expected_samples for p in problems}
  samples = [s for p in problems for s in p['samples']]
  metrics[name] = {'per_attempt_accuracy': statistics(accuracy.values()), 'per_attempt_generated_tokens': statistics(tokens.values()),
                   'cut_fraction_exact': str(F(sum(s['cut'] for s in samples), len(samples))), 'samples': len(samples), 'mode': 'single_attempt_mean'}
  if expected_samples == 4:
   scores = [exact_agree(p['samples']) for p in problems]; aa, tt = official.score(problems, official.agree, 4)
   require(all(abs(float(a) - x) < 1e-14 and abs(float(t) - y) < 1e-10 for (a, t, _), x, y in zip(scores, aa, tt)), 'All exact per-problem rows match official scorer')
   permutations += sum(row[2] for row in scores)
   accuracy = dict(zip(ids, (row[0] for row in scores))); tokens = dict(zip(ids, (row[1] for row in scores)))
   metrics[name].update({'agreement4_accuracy': statistics(accuracy.values()), 'agreement4_generated_tokens': statistics(tokens.values()),
                         'mode': 'offline_agreement4_all_permutations', 'official_all_rows_match': True})
  per_problem[name] = {'accuracy': accuracy, 'generated_tokens': tokens}; pins.append({'name': name, **pin})
 comparisons = [
  ('math_agreement_vs_released', 'harness_base_nothink4k', 'full_p50c_think'),
  ('gsm_agreement_vs_released', 'harness_gsm_base_nothink4k', 'gsm_p50c_think'),
  ('ife_budget_vs_released', 'ife_base_budget4096', 'ife_p50c_think'),
  ('released_agreement_vs_single', 'stack_p50c_think4', 'full_p50c_think'),
 ] + [('editor%d_vs_thinking_off' % i, 'full_claude%d_think' % i, 'full_base_nothink') for i in (1, 2, 3)]
 paired = {}
 for label, candidate, baseline in comparisons:
  ca, ba = per_problem[candidate], per_problem[baseline]
  require(ca['accuracy'].keys() == ba['accuracy'].keys(), 'Exactly paired problem IDs')
  paired[label] = {'candidate': candidate, 'baseline': baseline,
                   **{key: statistics(ca[key][i] - ba[key][i] for i in ca[key]) for key in ('accuracy', 'generated_tokens')}}
 result = {'schema': 'hepta.radar.saved-subset-reaggregation.v1', 'source_commit': protocol['source_commit'],
           'scope': 'Exact reaggregation of public saved outputs; no model replay', 'model_calls': 0,
           'new_training_or_edit_search': False, 'metrics': metrics, 'paired_comparisons': paired,
           'permutations_scored_independently': permutations, 'official_scorer_reexecuted': True,
           'CPU_seconds': time.process_time() - c, 'wall_seconds': time.perf_counter() - w,
           'input_pins': pins, 'protocol_sha256': digest(protocol_path.read_bytes()), 'limits': protocol['limits']}
 (output / 'RESULT.json').write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n')
 (output / 'PER_PROBLEM_EXACT.json').write_text(json.dumps(per_problem, default=str, ensure_ascii=False, sort_keys=True) + '\n')
 manifest = {p.name: {'bytes': p.stat().st_size, 'sha256': digest(p.read_bytes())} for p in sorted(output.iterdir())}
 (output / 'MANIFEST.json').write_text(json.dumps(manifest, indent=2) + '\n')
 print(json.dumps({'status': 'COMPLETE_SAVED_RECORD_REAGGREGATION', 'files': len(pins), 'model_calls': 0,
                   'CPU_seconds': result['CPU_seconds'], 'wall_seconds': result['wall_seconds']}))

if __name__ == '__main__':
 p = argparse.ArgumentParser(); p.add_argument('--root', type=pathlib.Path, required=True)
 p.add_argument('--output', type=pathlib.Path); p.add_argument('--protocol', type=pathlib.Path); p.add_argument('--qualify', action='store_true'); args = p.parse_args()
 if args.qualify: print(json.dumps({'qualification': qualify(load_official(args.root / 'scripts/harness_score.py')), 'actual_data_rows_read': 0}))
 else:
  require(args.output is not None and args.protocol is not None, 'Output and protocol required'); run(args.root, args.output, args.protocol)
