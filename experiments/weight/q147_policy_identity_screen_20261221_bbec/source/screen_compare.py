"""Exact-word NOOP admission and complete-state policy comparison."""
from screen_cases import FIXED
from screen_io import need, pin, save, write_once


def differences(np, actual, expected):
    need(actual.shape == expected.shape, "comparison shape")
    a, e = actual.view("<u8"), expected.view("<u8")
    return [{"state": int(i), "column": int(j), "expected_word": "%016x" % int(e[i, j]),
             "actual_word": "%016x" % int(a[i, j])}
            for i, j in np.argwhere(a != e)]


def action_changes(actual, expected):
    need(len(actual) == len(expected), "complete state action extent")
    return [{"state": i, "e6": before, "actual": after}
            for i, (before, after) in enumerate(zip(expected, actual)) if before != after]


class GlobalNoopBarrier:
    def __init__(self, ordered_cases):
        self.expected = tuple(ordered_cases)
        need(len(set(self.expected)) == len(self.expected), "unique full case list")
        self.completed = []

    def record(self, case_id, word_equal, actions_equal):
        index = len(self.completed)
        need(index < len(self.expected) and case_id == self.expected[index],
             "NOOP original order, without omissions or duplicate rows")
        need(word_equal and actions_equal, "BASELINE_NOOP_OR_IDENTITY_FAILED")
        self.completed.append(case_id)

    def admit_endpoint(self):
        need(tuple(self.completed) == self.expected, "all-world NOOP barrier closed")


def compare_case(np, destination, case_id, actual, actions, saved, noop):
    actions = bytes(actions)
    expected = saved["expected"]
    word_diff = differences(np, actual, expected)
    changed = action_changes(actions, saved["actions"])
    fixed_equal = actual[:, FIXED].tobytes() == expected[:, FIXED].tobytes()
    result = {"case_id": case_id, "states": len(actions), "full50": pin(actual.tobytes()),
              "Q3": write_once(destination / "Q3.f64le", actual[:, 1:4].tobytes()),
              "actions": write_once(destination / "ACTIONS.u8", actions),
              "full50_word_mismatches": len(word_diff), "actions_changed": len(changed),
              "root_action_changed": bool(changed and changed[0]["state"] == 0),
              "fixed47_equal": fixed_equal, "noop": noop}
    save(destination / "ACTION_CHANGES.json", changed)
    if (noop and word_diff) or not fixed_equal:
        result["failure_full50"] = write_once(destination / "FAILED_FULL50.f64le", actual.tobytes())
        save(destination / "FAILED_WORD_DIFFERENCES.json", word_diff)
    save(destination / "COMPARISON.json", result)
    need(fixed_equal, "CANDIDATE_IDENTITY_OR_FIXED_OUTPUT_FAILED")
    return result
