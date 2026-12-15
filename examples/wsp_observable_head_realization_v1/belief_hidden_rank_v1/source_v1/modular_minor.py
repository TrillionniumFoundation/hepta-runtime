"""Exact dyadic-to-prime rank witness. No NumPy, floats, model or optimizer."""
P = 65537
N = 48
POW2 = tuple(pow(2, k, P) for k in range(32))
MAG = (1 << 63) - 1
ONE = 0x3ff0000000000000

def need(ok, message):
    if not ok:
        raise ValueError(message)

def hidden_residue(word):
    """Exact ring map Z[1/2] -> F_65537, never a floating subtraction."""
    need(type(word) is int and 0 <= word < (1 << 64), "binary64 word")
    magnitude = word & MAG
    need(magnitude <= ONE, "finite hidden tanh word in [-1,1]")
    exponent = (magnitude >> 52) & 2047
    fraction = magnitude & ((1 << 52) - 1)
    if exponent:
        significand, e = (1 << 52) + fraction, exponent - 1075
    else:
        significand, e = fraction, -1074
    value = (significand % P) * POW2[e % 32] % P
    return (-value) % P if word >> 63 else value

class RankWitness:
    def __init__(self, width):
        need(type(width) is int and 0 < width <= N, "width")
        self.width = width
        self.basis = {}
        self.selected = []
        self.rows_examined = 0
        self.elimination_updates = 0

    def add(self, values, identity, check):
        need(len(values) == self.width and
             all(type(v) is int and 0 <= v < P for v in values), "field row")
        need(len(self.basis) < self.width, "no row consumption after full rank")
        self.rows_examined += 1
        row = list(values)
        for pivot in sorted(self.basis):
            check()
            factor = row[pivot]
            if factor:
                b = self.basis[pivot]
                for j in range(pivot, self.width):
                    row[j] = (row[j] - factor * b[j]) % P
                self.elimination_updates += self.width - pivot
        pivot = next((j for j, value in enumerate(row) if value), None)
        if pivot is None:
            return False
        divisor = row[pivot]
        inv = pow(divisor, -1, P)
        normalized = [(v * inv) % P for v in row]
        self.basis[pivot] = normalized
        self.selected.append({"identity": identity, "original_residues": list(values),
                              "pivot": pivot, "pivot_before_normalization": divisor,
                              "normalized_reduced_row": normalized})
        return True

    def certificate(self):
        pivots = [r["pivot"] for r in self.selected]
        parity = sum(pivots[i] > pivots[j] for i in range(len(pivots))
                     for j in range(i + 1, len(pivots))) % 2
        determinant = P - 1 if parity else 1
        for row in self.selected:
            determinant = determinant * row["pivot_before_normalization"] % P
        return {"prime": P, "width": self.width, "rank_lower_bound": len(pivots),
                "selected_rows": self.selected, "minor_columns": sorted(pivots),
                "row_permutation_parity": parity, "minor_determinant_mod_prime": determinant,
                "rows_examined": self.rows_examined,
                "elimination_coordinate_updates": self.elimination_updates,
                "empty_minor_is_one": not pivots}

def qualify(check):
    """Six fixed semantic cases, invoked only inside a future single run."""
    prime_checks = 0
    for d in [2] + list(range(3, 257, 2)):
        check()
        need(P % d != 0, "fixed prime trial division")
        prime_checks += 1
    need(prime_checks == 128 and 256 * 256 < P < 257 * 257, "prime coverage")
    need(hidden_residue(0) == hidden_residue(1 << 63) == 0 and
         hidden_residue(ONE) == 1 and hidden_residue(ONE | (1 << 63)) == P - 1 and
         hidden_residue(0x3fe0000000000000) == 32769 and
         hidden_residue(1) == 16384, "exact dyadic words")
    bad = False
    try:
        hidden_residue(0x7ff0000000000000)
    except ValueError:
        bad = True
    need(bad, "nonfinite rejected")
    w = RankWitness(2)
    w.add([0, 1], {"toy": 0}, check)
    w.add([1, 0], {"toy": 1}, check)
    c = w.certificate()
    need(c["rank_lower_bound"] == 2 and c["minor_determinant_mod_prime"] == P - 1,
         "nonmonotone pivot permutation determinant")
    w = RankWitness(2)
    w.add([1, 2], {"toy": 0}, check)
    w.add([2, 4], {"toy": 1}, check)
    need(w.certificate()["rank_lower_bound"] == 1, "dependent row")
    w = RankWitness(2)
    w.add([P % P, 0], {"toy": 0}, check)
    w.add([0, 1], {"toy": 1}, check)
    need(w.certificate()["rank_lower_bound"] == 1 and P != 0,
         "modular loss does not imply rational deficiency")
    return {"cases": 6, "prime_trial_divisions": prime_checks,
            "real_hidden_rows_consumed": 0, "second_prime": False}
