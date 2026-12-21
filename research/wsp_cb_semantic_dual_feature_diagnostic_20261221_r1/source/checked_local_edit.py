"""Prepared exact projection-witness checker; no solver, model, or I/O.

This separate interface is not called by the semantic-column diagnostic.
It checks a supplied projection witness before producing a closed-form
single-output equality edit. It proves no inequality safety or NDU claim.
"""
from fractions import Fraction


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def checked_projection_edit(protected_rows, target_row, residual, multipliers, delta,
                            maximum_bits=32768, maximum_dot_terms=1048576):
    """Verify P*v=0, h-v=P.T*lambda, then delta_w=delta*v/(v.T*v).

    Caller supplies all rational inputs; no pseudoinverse or support search
    occurs here. The returned edit is minimum Euclidean norm among edits
    satisfying P*dw=0 and h*dw=delta. Singular P is allowed.
    """
    require(type(protected_rows) is tuple and type(target_row) is tuple
            and type(residual) is tuple and type(multipliers) is tuple,
            "explicit immutable rational rows and witness")
    m, d = len(protected_rows), len(target_row)
    require(type(maximum_dot_terms) is int and 1 <= maximum_dot_terms <= 1048576,
            "fixed upper bound on exact dot-product terms")
    require(1 <= d <= 256 and m <= 8192 and len(residual) == d
            and len(multipliers) == m and 3*m*d + 3*d <= maximum_dot_terms,
            "bounded declared dimensions")
    require(type(maximum_bits) is int and 1 <= maximum_bits <= 32768,
            "bounded exact arithmetic")
    require(all(type(row) is tuple and len(row) == d for row in protected_rows),
            "rectangular protected rows")

    def checked(x):
        require(type(x) is Fraction, "no implicit float interpretation")
        require(max(abs(x.numerator).bit_length(), x.denominator.bit_length())
                <= maximum_bits, "integer growth bound")
        return x

    for row in protected_rows:
        for x in row:
            checked(x)
    for sequence in (target_row, residual, multipliers):
        for x in sequence:
            checked(x)
    checked(delta)

    def dot(left, right):
        out = Fraction(0)
        for a, b in zip(left, right):
            out = checked(out + checked(a*b))
        return out

    require(all(dot(row, residual) == 0 for row in protected_rows), "P*v exactly zero")
    for j in range(d):
        column = tuple(protected_rows[i][j] for i in range(m))
        require(checked(target_row[j] - residual[j]) == dot(column, multipliers),
                "h-v is exactly in the row space of P")
    norm_squared = dot(residual, residual)
    if not norm_squared:
        require(delta == 0, "nonzero requested change is excluded by this rigid equality protection")
        edit = tuple(Fraction(0) for _ in range(d))
    else:
        scale = checked(delta / norm_squared)
        edit = tuple(checked(scale*x) for x in residual)
    require(dot(target_row, edit) == delta, "exact requested output change")
    require(all(dot(row, edit) == 0 for row in protected_rows), "exact protected output preservation")
    return {"edit": edit, "projection_residual_norm_squared": norm_squared,
            "edit_norm_squared": dot(edit, edit), "projection_witness_verified": True,
            "minimum_norm_for_this_equality_problem": True,
            "inequality_safety_or_NDU_proven": False, "solver_calls": 0}
