"""Prepared streaming C_B matrix; original scaling, subset-specific extent."""
from array import array
import math
from saved_bytes_io import need

def compile_anchor_matrix(system, writer, counts, budget_check):
    need(array('i').itemsize == 4 and array('d').itemsize == 8 and array('h').itemsize == 2, 'fixed binary array ABI')
    data, indices, indptr, rhs, scales = array('d'), array('i'), array('i', [0]), array('d'), array('h')
    def stream():
        for index, row in enumerate(system.rows()):
            biggest = max([abs(row.rhs)] + [abs(x) for _, x in row.terms])
            bits = biggest.bit_length() if biggest else 1074
            denominator = 1 << bits
            exponent = 1074 - bits
            need(-32768 <= exponent <= 32767, 'bounded positive dyadic row scale')
            for column, coefficient in row.terms:
                value = coefficient / denominator
                need(math.isfinite(value), 'finite scaled numeric coefficient')
                if value == 0.:
                    counts['nonzero_exact_coefficients_rounded_to_zero'] += 1
                data.append(value)
                indices.append(column)
            indptr.append(len(data))
            rhs.append(row.rhs / denominator)
            scales.append(exponent)
            system.descriptors.extend(row.descriptor)
            counts['comparison_rows_compiled' if row.descriptor[0] >= 0 else 'normalization_rows_compiled'] += 1
            if row.descriptor[0] >= 0 and row.descriptor[3] < row.descriptor[2]:
                counts['strict_comparison_rows'] += 1
            if index % 1024 == 0:
                budget_check()
            yield {'index': index, 'row_id': row.row_id, 'descriptor': list(row.descriptor),
                   'positive_row_scale_power_of_two': exponent, 'exact_grid_denominator_power_of_two': 1074,
                   'nonzeros_before_numeric_rounding': len(row.terms)}
    order = writer.jsonlines('matrix/ROW_ORDER.private.jsonl', stream())
    expected = counts['anchor_unsafe_comparisons_expected']
    need(0 <= expected <= 210129 and counts['comparison_rows_compiled'] == expected
         and counts['normalization_rows_compiled'] == 299 and len(rhs) == expected + 299
         and len(data) <= 20803071, 'complete C_B subset and original upper bounds')
    blobs = {}
    for name, buffer, dtype in [('data', data, '<f8'), ('indices', indices, '<i4'), ('indptr', indptr, '<i4'),
                                ('rhs', rhs, '<f8'), ('scales', scales, '<i2'), ('descriptors', system.descriptors, '<i4')]:
        path = 'matrix/' + name + '.raw'
        blobs[name] = {'path': path, 'dtype': dtype, 'elements': len(buffer), **writer.raw_write(path, buffer.tobytes())}
    budget_check()
    counts['numeric_matrix_nonzeros'] = len(data)
    return {'shape': [len(rhs), 149], 'format': 'little-endian CSR raw buffers', 'blobs': blobs, 'row_order': order,
            'rounding_is_not_exact_feasibility': True, 'all_299_normalization_rows_explicit': True,
            'solver_variable_bounds': 'all variables unbounded; normalization is in the rows'}
