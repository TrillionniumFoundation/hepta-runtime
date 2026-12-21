"""Explicit reference-entry counters; no global event profiler or target work."""
import time


class ReferenceMeter:
    HELPERS = ("_real", "_integer", "_slot", "_unpack_interval", "_pack_interval",
               "_complement", "_local", "_accumulate")

    def __init__(self, module, need, deadline_ns):
        self.module, self.need, self.deadline_ns = module, need, deadline_ns
        self.intents = {name: 0 for name in self.HELPERS}
        self.returns = {name: 0 for name in self.HELPERS}
        self.calls = {"cut": 0, "aggregate": 0}
        self.call_returns = {"cut": 0, "aggregate": 0}
        self.max_normalized_fraction_numerator_bits = 0
        self.max_normalized_fraction_denominator_bits = 0
        self.max_observed_integer_bits = 0
        self.original = {name: getattr(module, name) for name in self.HELPERS}
        self.wrapped = {}
        for name, function in self.original.items():
            wrapper = self._wrapper(name, function)
            self.wrapped[name] = wrapper
            setattr(module, name, wrapper)

    def _observe(self, value):
        if isinstance(value, self.module.Fraction):
            nb, db = abs(value.numerator).bit_length(), value.denominator.bit_length()
            self.need(nb <= 4096 and db <= 4096, "bounded normalized reference Fraction")
            self.max_normalized_fraction_numerator_bits = max(
                nb, self.max_normalized_fraction_numerator_bits)
            self.max_normalized_fraction_denominator_bits = max(
                db, self.max_normalized_fraction_denominator_bits)
        elif type(value) is int:
            bits = abs(value).bit_length()
            self.need(bits <= 4096, "bounded observed reference integer")
            self.max_observed_integer_bits = max(bits, self.max_observed_integer_bits)

    def _wrapper(self, name, function):
        def measured(*args):
            self.need(time.monotonic_ns() <= self.deadline_ns, "reference cooperative deadline")
            self.need(self.intents[name] < 4096 and sum(self.intents.values()) < 8192,
                      "fixed reference helper caps")
            self.intents[name] += 1
            for value in args:
                self._observe(value)
            result = function(*args)
            self._observe(result)
            self.returns[name] += 1
            return result
        return measured

    def call(self, entry, raw, output_before, work_before):
        self.need(entry in self.calls, "known reference")
        cap = 24 if entry == "cut" else 16
        self.need(self.calls[entry] < cap, "24 cut /16 aggregate reference entries")
        self.calls[entry] += 1
        function = self.module.cut_reference if entry == "cut" else self.module.aggregate_reference
        result = function(raw, output_before, work_before)
        self.call_returns[entry] += 1
        return result

    def close(self):
        for name, wrapper in self.wrapped.items():
            self.need(getattr(self.module, name) is wrapper, "reference observer identity")
            setattr(self.module, name, self.original[name])
        self.wrapped.clear()

    def snapshot(self):
        return {"helper_intents": dict(self.intents), "helper_returns": dict(self.returns),
                "reference_intents": dict(self.calls), "reference_returns": dict(self.call_returns),
                "helper_total": sum(self.intents.values()),
                "max_normalized_fraction_numerator_bits":
                    self.max_normalized_fraction_numerator_bits,
                "max_normalized_fraction_denominator_bits":
                    self.max_normalized_fraction_denominator_bits,
                "max_observed_integer_bits": self.max_observed_integer_bits,
                "unreduced_fraction_temporaries_included": False,
                "helper_costs_are_nested_in_reference_costs": True}
