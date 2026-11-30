# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain every observed timeout prefix without inventing missing output."""


def retain_timeout(exception, label, observations, save, stdout, stderr):
    record = {"label": label, "stdout_observed": exception.output is not None,
              "stderr_observed": exception.stderr is not None}
    for field, raw in (("STDOUT", exception.output), ("STDERR", exception.stderr)):
        if raw is not None:
            if type(raw) is not bytes:
                raise TypeError("binary child prefix required")
            record[field.lower()] = save(label + "_" + field + ".bin", raw)
    observations.append(record)
    return (stdout if exception.output is None else exception.output,
            stderr if exception.stderr is None else exception.stderr)
