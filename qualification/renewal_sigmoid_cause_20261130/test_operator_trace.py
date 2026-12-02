# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Public manufactured operator controls; no model, checkpoint, or graph inputs."""
import struct
import unittest
import numpy as np
import operator_trace as trace


class OperatorControls(unittest.TestCase):
    def test_whole_nine_row_vector_preserves_stride_and_tail_shape(self):
        self.assertEqual(np.__version__, "2.3.5")
        raw = np.zeros((9, 4), dtype="<f8")
        raw[:, 3] = [0., -0., 701., -701., 1., -1., 0.1, -0.1, np.nextafter(0., 1.)]
        work = {}
        reference = trace.numpy_trace(np, raw, work)
        scalar = trace.math_trace(np, raw, work)
        self.assertEqual(reference["raw"].strides, (32,))
        self.assertEqual(reference["negative"].strides, (8,))
        self.assertEqual(work["numpy_exp_vector_calls_attempted"], 1)
        self.assertEqual(work["numpy_exp_vector_calls_completed"], 1)
        self.assertEqual(work["numpy_exp_completed_words"], 9)
        self.assertEqual(work["math_exp_completed_words"], 9)
        self.assertEqual(struct.pack("<d", reference["clipped"][1]), struct.pack("<d", -0.))
        self.assertEqual(reference["clipped"][2], 700.)
        self.assertEqual(reference["clipped"][3], -700.)
        for name in ("call", "put"):
            self.assertEqual(trace.words(np, reference[name][:2]), bytes(16))
            self.assertEqual(trace.words(np, scalar[name][:2]), bytes(16))
        request = trace.request(np, reference)
        self.assertEqual(len(request), 12 + 9 * 16)
        self.assertEqual(request[:12], b"HEXPSI01" + struct.pack("<I", 9))
        self.assertEqual(request[12:20], struct.pack("<d", raw[0, 3]))

    def test_wrong_shape_stride_nonfinite_refused_before_exp(self):
        for raw in [np.zeros((4, 9), dtype="<f8").T, np.zeros((0, 4), dtype="<f8"),
                    np.full((9, 4), np.nan, dtype="<f8")]:
            work = {}
            with self.assertRaises(ValueError):
                trace.numpy_trace(np, raw, work)
            self.assertEqual(work, {})


if __name__ == "__main__":
    unittest.main()
