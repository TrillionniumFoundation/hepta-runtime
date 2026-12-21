"""Explicit narrow call wrappers. No global trace/profile and no changed arithmetic."""
from collections import Counter
import time
from exact_rounding import Arithmetic, need


class MeasuredArithmetic(Arithmetic):
    def __init__(self, cap, check):
        super().__init__(cap,check)
        self.context = None
        self.context_multiply = 0
        self.context_add = 0
        self.context_inverse = 0
        self.stage_counts = Counter()
        self.stage_cpu_ns = Counter()

    def multiply(self,left,right):
        need(self.context in ("fixed_Q_dot","variable_inverse"), "declared multiplication context")
        if self.context == "fixed_Q_dot":
            stage = "fixed_Q_products"
        else:
            stage = "variable_prefix_products" if self.context_multiply < 7 else "fixed_tail_products"
            need(self.context_multiply < 47, "seven prefix plus40 fixed-tail products")
        self.context_multiply += 1
        start = time.process_time_ns()
        try:
            result = super().multiply(left,right)
            self.stage_counts[stage] += 1
            return result
        finally:
            self.stage_cpu_ns[stage] += time.process_time_ns()-start

    def add(self,left,right):
        need(self.context in ("fixed_Q_dot","variable_inverse"), "declared addition context")
        stage = "fixed_Q_additions" if self.context == "fixed_Q_dot" else "variable_prefix_additions"
        if self.context == "variable_inverse":
            need(self.context_add < 7, "seven fixed prefix additions")
        self.context_add += 1
        start = time.process_time_ns()
        try:
            result = super().add(left,right)
            self.stage_counts[stage] += 1
            return result
        finally:
            self.stage_cpu_ns[stage] += time.process_time_ns()-start

    def inverse_add(self,threshold,constant):
        need(self.context == "variable_inverse" and self.context_inverse < 42,
             "fixed bias plus40 tail plus prefix inverse sequence")
        stage = ("inverse_bias_addition" if self.context_inverse == 0 else
                 "inverse_prefix_addition" if self.context_inverse == 41 else "inverse_tail_additions")
        self.context_inverse += 1
        start = time.process_time_ns()
        try:
            result = super().inverse_add(threshold,constant)
            self.stage_counts[stage] += 1
            return result
        finally:
            self.stage_cpu_ns[stage] += time.process_time_ns()-start


def install(module):
    """Exactly one wrapper per original function, each forwards once and returns unchanged."""
    original_dot, original_inverse, original_projection = module.full_dot, module.winning_interval, module.projected_cut

    def dot(weights,hidden,a):
        need(type(a) is MeasuredArithmetic and a.context is None, "non-nested original fixed dot")
        a.context = "fixed_Q_dot"
        a.context_multiply = a.context_add = a.context_inverse = 0
        started = time.process_time_ns()
        a.stage_counts["fixed_Q_dot_intents"] += 1
        try:
            result = original_dot(weights,hidden,a)
            need(a.context_multiply == 48 and a.context_add == 49, "actual original48+49 dot counts")
            a.stage_counts["fixed_Q_dot_completed"] += 1
            return result
        finally:
            a.stage_cpu_ns["fixed_Q_dot_inclusive"] += time.process_time_ns()-started
            a.context = None

    def inverse(weights,hidden,feature,threshold,a):
        need(type(a) is MeasuredArithmetic and a.context is None and feature == 7,
             "one fixed Q56 inverse source path")
        a.context = "variable_inverse"
        a.context_multiply = a.context_add = a.context_inverse = 0
        started = time.process_time_ns()
        a.stage_counts["variable_inverse_intents"] += 1
        try:
            result = original_inverse(weights,hidden,feature,threshold,a)
            need(a.context_multiply == 47 and a.context_add == 7 and a.context_inverse == 42,
                 "actual original prefix/tail/backward counts")
            a.stage_counts["variable_inverse_completed"] += 1
            return result
        finally:
            a.stage_cpu_ns["variable_inverse_inclusive"] += time.process_time_ns()-started
            a.context = None

    def projection(value,increasing,closed,a):
        need(type(a) is MeasuredArithmetic and a.context == "variable_inverse", "inverse exact affine F32 projection")
        started = time.process_time_ns()
        a.stage_counts["exact_F32_projection_intents"] += 1
        try:
            result = original_projection(value,increasing,closed,a)
            a.stage_counts["exact_F32_projection_completed"] += 1
            return result
        finally:
            a.stage_cpu_ns["exact_F32_projection"] += time.process_time_ns()-started

    module.full_dot, module.winning_interval, module.projected_cut = dot, inverse, projection
    return {"wrapper_installations":3,"global_sys_setprofile_or_trace":False,
            "original_function_bodies_changed":False,"extra_target_arithmetic":0,
            "inclusive_timer_categories_must_not_be_summed_with_their_subcategories":True}
