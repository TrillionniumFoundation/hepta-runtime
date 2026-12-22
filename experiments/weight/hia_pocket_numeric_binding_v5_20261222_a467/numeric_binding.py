# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind an original numerical qualification to a raw parent tensor, never to quality adoption."""
from dataclasses import dataclass
from hashlib import sha256
import json
import math
import re

class NumericBindingRejected(ValueError):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)

def require(ok, code, message):
    if not ok:
        raise NumericBindingRejected(code, message)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()

def parse(raw):
    require(type(raw) is bytes and len(raw) <= 262144, 'E_NUMERIC_INPUT', 'bounded immutable bytes required')
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, 'E_NUMERIC_JSON', 'duplicate JSON key')
            out[key] = value
        return out
    def nonfinite(_):
        raise NumericBindingRejected('E_NUMERIC_JSON', 'nonfinite JSON number')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)

@dataclass(frozen=True)
class Pins:
    descriptor_file_sha256: str
    contract_id: str
    qualification_file_sha256: str
    numeric_parent_anchor_id: str
    implementation_sha256: tuple

@dataclass(frozen=True)
class PinnedNumericalQualification:
    pins: Pins
    descriptor_canonical: bytes
    qualification_canonical: bytes

    @classmethod
    def load(cls, descriptor, qualification, implementation_sources, pins):
        require(type(pins) is Pins, 'E_NUMERIC_INPUT', 'explicit immutable pins required')
        digest_values = (pins.descriptor_file_sha256, pins.contract_id,
                         pins.qualification_file_sha256, pins.numeric_parent_anchor_id)
        require(all(type(x) is str and re.fullmatch('[0-9a-f]{64}', x) for x in digest_values),
                'E_NUMERIC_PIN', 'malformed pinned identity')
        require(type(descriptor) is bytes and type(qualification) is bytes,
                'E_NUMERIC_INPUT', 'caller-owned mutable byte arrays are forbidden')
        require(sha256(descriptor).hexdigest() == pins.descriptor_file_sha256
                and sha256(qualification).hexdigest() == pins.qualification_file_sha256,
                'E_NUMERIC_PIN', 'source receipt bytes differ from the selected original')
        desc, receipt = parse(descriptor), parse(qualification)
        require(sha256(canonical(desc)).hexdigest() == pins.contract_id
                and receipt.get('numeric_contract_id') == pins.contract_id
                and canonical(receipt.get('numeric_descriptor')) == canonical(desc),
                'E_NUMERIC_ID', 'canonical descriptor identity differs')
        sources = dict(pins.implementation_sha256)
        require(len(sources) == len(pins.implementation_sha256)
                and set(sources) == {'factor_numeric_v1.py', 'resident_numeric_v1.py'}
                and type(implementation_sources) is dict and set(implementation_sources) == set(sources),
                'E_NUMERIC_SOURCE_PIN', 'implementation closure differs')
        require(all(type(implementation_sources[n]) is bytes
                    and sha256(implementation_sources[n]).hexdigest() == h
                    for n, h in sources.items())
                and canonical(receipt.get('numeric_source_sha256')) == canonical(sources),
                'E_NUMERIC_SOURCE_PIN', 'implementation bytes differ')
        anchor = receipt.get('actual_parent_anchor_descriptor')
        require(type(anchor) is dict
                and sha256(canonical(anchor)).hexdigest() == pins.numeric_parent_anchor_id
                and receipt.get('numeric_parent_anchor_id') == pins.numeric_parent_anchor_id,
                'E_NUMERIC_ANCHOR_ID', 'complete parent anchor identity differs')
        require(anchor.get('schema') == 'heptatrader.original-parent-effective-anchor.v1'
                and anchor.get('source_kind') == 'ORIGINAL_TORCH_EFFECTIVE_NORM_ANCHOR'
                and desc.get('schema') == 'heptatrader.nested-factor-numeric-contract.v1'
                and desc.get('representation') == 'ORIGINAL_UNMERGED_F32_NESTED_FACTORS'
                and desc.get('full_inference_equivalence_attested') is False
                and desc.get('uniform_all_future_inputs_error_bound') is False,
                'E_NUMERIC_SCOPE', 'unsupported qualification scope')
        q, counts, epoch = receipt.get('qualification', {}), receipt.get('counts', {}), receipt.get('numeric_epoch', {})
        require(receipt.get('status') == 'PASSED_SOURCE_REPAIR_NOT_DEPLOYED'
                and q.get('passed') is True and type(q.get('rows')) is int and q['rows'] == 72
                and q.get('original32eps_unchanged') is True
                and q.get('all_A9_PRICE_and_ACT_words_equal') is True
                and all(type(q.get(n)) is int and q[n] == 0 for n in ('PRICE_answer_changes', 'ACT_recommendation_changes'))
                and all(type(counts.get(n)) is int and counts[n] == 0
                        for n in ('encoder_calls', 'optimizer_steps', 'fit_calls', 'scientific_candidates_written'))
                and epoch.get('torch') == '2.15.0+cpu' and epoch.get('numpy') == '2.3.5'
                and epoch.get('original_ROCm_GPU_executed') is False,
                'E_NUMERIC_SCOPE', 'original finite CPU qualification is not established')
        return cls(pins, canonical(desc), canonical(receipt))

    def tensor_binding(self, tensor_name, parent_bytes):
        require(type(parent_bytes) is bytes, 'E_NUMERIC_INPUT', 'immutable parent bytes required')
        desc, receipt = parse(self.descriptor_canonical), parse(self.qualification_canonical)
        anchor = receipt['actual_parent_anchor_descriptor']
        tensor = anchor['tensors'].get(tensor_name)
        require(type(tensor) is dict and tensor_name in desc['layers']
                and tensor.get('dtype') == 'float32-le'
                and type(tensor.get('shape')) is list
                and all(type(x) is int and x > 0 for x in tensor['shape'])
                and tensor['shape'] == desc['layers'][tensor_name]['shape'],
                'E_NUMERIC_ANCHOR', 'tensor does not belong to the complete parent anchor')
        digest = sha256(parent_bytes).hexdigest()
        require(digest == tensor['sha256'] and len(parent_bytes) == 4*math.prod(tensor['shape']),
                'E_NUMERIC_ANCHOR', 'base or another effective tensor cannot replace the exact parent')
        return {
            'dtype': 'f32le', 'shape': tensor['shape'], 'initial_sha256': digest,
            'tensor_name': tensor_name, 'source_role': 'original_torch_effective_norm_anchor',
            'inference_representation': 'nested_factor', 'inference_equivalence_attested': False,
            'parent_effective_anchor_sha256': digest,
            'numeric_contract_id': self.pins.contract_id,
            # Exact descriptor file bytes; contract_id separately binds canonical semantic JSON.
            'numeric_contract_sha256': self.pins.descriptor_file_sha256,
            'numeric_parent_anchor_id': self.pins.numeric_parent_anchor_id,
            'numeric_qualification_receipt_sha256': self.pins.qualification_file_sha256,
            'numeric_profile_id': 'heptatrader.laya-resident-numeric-profile.v1',
            'numeric_scope': 'original72_current94_CPU_point_only',
            'original_parent_id': anchor['parent_id'],
            'original_parent_adapter_sha256': anchor['parent_adapter_sha256'],
            'qualified_adapter_sha256': receipt['model_identity']['adapter_sha256'],
            'candidate_quality_admitted': False,
        }
