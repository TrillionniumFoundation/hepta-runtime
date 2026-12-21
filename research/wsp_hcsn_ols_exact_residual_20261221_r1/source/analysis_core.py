"""Read-only exact normal-equation residuals for two existing linear heads."""
from fractions import Fraction as F
import math
import struct

N = 1495
D = 9
C = 10
MAX_BITS = 32768


def need(ok, message):
    if not ok:
        raise ValueError(message)


def bound(q):
    need(max(abs(q.numerator).bit_length(), q.denominator.bit_length()) <= MAX_BITS,
         "retained rational exceeds fixed bit limit")
    return q


def exact(x):
    need(math.isfinite(x), "finite stored word")
    return F.from_float(x)


def qjson(q):
    bound(q)
    return {"exact": [hex(q.numerator), hex(q.denominator)], "display": float(q)}


def heads(data):
    need(len(data) == 1526 and data[:8] == b"HCSNQ001", "fixed model magic and extent")
    v = [exact(x) for x in struct.unpack_from("<166d", data, 198)]
    return [[v[76+10*i+c] for c in range(C)] for i in range(8)] + [v[156:166]]


def collect(data, student, teacher, counts):
    need(len(data) == 24+N+N*14*18*8, "complete fixed DEV extent")
    need(data[:8] == b"HCSNC01\0" and struct.unpack_from(">4I", data, 8) == (N,14,8,10),
         "fixed DEV header")
    gram = [[F(0) for _ in range(D)] for _ in range(D)]
    normal = [[F(0) for _ in range(C)] for _ in range(D)]
    sse = [F(0) for _ in range(C)]
    offset = 24+N
    # Label bytes are hashed with the full file but never interpreted.
    for row in range(N):
        raw = offset + row*14*144
        donor, fitted = raw+2*144, raw+3*144
        for j in range(8):
            need(data[raw+8*j:raw+8*j+8] == data[fitted+8*j:fitted+8*j+8],
                 "raw and fixed OLS features differ")
            counts["feature_word_comparisons"] += 1
        x = [exact(v) for v in struct.unpack_from("<8d", data, raw)] + [F(1)]
        y = [exact(v) for v in struct.unpack_from("<8d", data, donor)] + [F(1)]
        residual = [bound(sum(x[j]*student[j][c]-y[j]*teacher[j][c]
                             for j in range(D))) for c in range(C)]
        counts["fixed_head_readout_rows"] += 2
        for j in range(D):
            for k in range(j,D):
                gram[j][k] = bound(gram[j][k]+x[j]*x[k])
                counts["gram_upper_row_products"] += 1
            for c in range(C):
                normal[j][c] = bound(normal[j][c]+x[j]*residual[c])
                counts["normal_residual_row_products"] += 1
        for c in range(C):
            sse[c] = bound(sse[c]+residual[c]*residual[c])
            counts["residual_squared_terms"] += 1
        counts["rows_completed"] += 1
    for j in range(D):
        for k in range(j):
            gram[j][k] = gram[k][j]
    return gram, normal, sse


def ldl(gram, counts):
    counts["LDL_factorizations_attempted"] += 1
    lower = [[F(int(i==j)) for j in range(D)] for i in range(D)]
    diag = []
    for j in range(D):
        pivot = bound(gram[j][j]-sum(lower[j][k]**2*diag[k] for k in range(j)))
        need(pivot > 0, "strict positive exact LDL pivot")
        diag.append(pivot)
        for i in range(j+1,D):
            lower[i][j] = bound((gram[i][j]-sum(
                lower[i][k]*lower[j][k]*diag[k] for k in range(j)))/pivot)
    for i in range(D):
        for j in range(D):
            reconstructed = bound(sum(lower[i][k]*diag[k]*lower[j][k] for k in range(D)))
            need(reconstructed == gram[i][j], "exact LDL reconstruction")
            counts["LDL_reconstruction_equations"] += 1
    counts["LDL_factorizations_completed"] += 1
    return lower, diag


def solve(lower, diag, gram, normal, counts):
    correction = [[F(0) for _ in range(C)] for _ in range(D)]
    for c in range(C):
        counts["right_hand_sides_attempted"] += 1
        intermediate = []
        for i in range(D):
            intermediate.append(bound(normal[i][c]-sum(
                lower[i][j]*intermediate[j] for j in range(i))))
        scaled = [bound(intermediate[i]/diag[i]) for i in range(D)]
        for i in reversed(range(D)):
            correction[i][c] = bound(scaled[i]-sum(
                lower[j][i]*correction[j][c] for j in range(i+1,D)))
        for i in range(D):
            need(bound(sum(gram[i][j]*correction[j][c] for j in range(D))) == normal[i][c],
                 "exact normal residual solve")
            counts["normal_equation_reconstruction_equations"] += 1
        counts["right_hand_sides_completed"] += 1
    return correction


def analyze(data, student_bytes, teacher_bytes, counts):
    gram, normal, sse = collect(data, heads(student_bytes), heads(teacher_bytes), counts)
    lower, diag = ldl(gram, counts)
    correction = solve(lower, diag, gram, normal, counts)
    gap = [[bound(sum(normal[k][i]*correction[k][j] for k in range(D)))
            for j in range(C)] for i in range(C)]
    for i in range(C):
        for j in range(C):
            need(gap[i][j] == gap[j][i], "exact gap matrix symmetry")
            counts["gap_matrix_symmetry_checks"] += 1
        need(0 <= gap[i][i] <= sse[i], "exact nonnegative class gap and optimal SSE")
    total_sse, total_gap = sum(sse), sum(gap[c][c] for c in range(C))
    need(total_sse > 0, "nonzero observed residual objective")
    return {
        "exact_design_rank": D,
        "exact_positive_LDL_pivots": [qjson(q) for q in diag],
        "class_current_SSE": [qjson(q) for q in sse],
        "class_optimal_SSE": [qjson(sse[c]-gap[c][c]) for c in range(C)],
        "gap_matrix": [[qjson(q) for q in row] for row in gap],
        "current_MSE_per_row_per_class": qjson(total_sse/(N*C)),
        "optimal_MSE_per_row_per_class": qjson((total_sse-total_gap)/(N*C)),
        "MSE_gap_per_row_per_class": qjson(total_gap/(N*C)),
        "relative_SSE_gap": qjson(total_gap/total_sse),
        "normal_residual_max_absolute": qjson(max(abs(q) for row in normal for q in row)),
        "implicit_correction_column_L1_norms": [qjson(sum(abs(correction[j][c]) for j in range(D)))
                                               for c in range(C)],
        "implicit_correction_parameters_written": False,
        "numeric_scope": "exact rational arithmetic on stored binary64 features and parameters; no original floating execution equivalence assumed",
    }
